//go:build linux

package netmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"v6node/internal/model"
)

// InfinityLifeTime is the Linux kernel IFA_CACHEINFO value for valid_lft forever (0xFFFFFFFF).
// On 64-bit Linux, int(0xFFFFFFFF) > 0, satisfying vishvananda/netlink's check so IFA_CACHEINFO
// is emitted with Valid=0xFFFFFFFF and Prefered=0 (deprecated, RFC 6724 safe).
const InfinityLifeTime = 0xFFFFFFFF

// LinuxNetlinkDriver manages IPv6 proxy addresses on Linux using vishvananda/netlink.
type LinuxNetlinkDriver struct {
	mu             sync.RWMutex
	handle         *netlink.Handle
	ns             *netns.NsHandle
	link           netlink.Link
	info           NetInfo
	mode           string // routed | onlink
	ifaceOverride  string
	subnetOverride string
	setupRan       bool
	seenDynamicRA  bool
}

// SetNamespace pins netlink subscriptions (e.g. RTM_DELADDR) to a specific Linux netns.
func (d *LinuxNetlinkDriver) SetNamespace(ns netns.NsHandle) {
	d.mu.Lock()
	nsCopy := ns
	d.ns = &nsCopy
	d.mu.Unlock()
}

// NewLinuxDriver creates and initializes a LinuxNetlinkDriver for mode ("auto", "routed", "onlink").
func NewLinuxDriver(ctx context.Context, mode, ifaceOverride, subnetOverride string) (*LinuxNetlinkDriver, error) {
	return NewLinuxDriverWithTimeout(ctx, mode, ifaceOverride, subnetOverride, 15*time.Second)
}

// NewLinuxDriverWithTimeout creates a LinuxNetlinkDriver retrying IPv6 detection for up to maxWait.
func NewLinuxDriverWithTimeout(ctx context.Context, mode, ifaceOverride, subnetOverride string, maxWait time.Duration) (*LinuxNetlinkDriver, error) {
	if mode == "" {
		mode = model.DriverAuto
	}
	h, err := netlink.NewHandle()
	if err != nil {
		return nil, fmt.Errorf("netlink handle: %w", err)
	}
	return newLinuxDriverWithHandleTimeout(ctx, h, mode, ifaceOverride, subnetOverride, maxWait)
}

// NewLinuxDriverWithHandle allows injecting a netlink.Handle bound to a specific netns (used by netns tests).
func NewLinuxDriverWithHandle(ctx context.Context, h *netlink.Handle, mode, ifaceOverride, subnetOverride string) (*LinuxNetlinkDriver, error) {
	return newLinuxDriverWithHandleTimeout(ctx, h, mode, ifaceOverride, subnetOverride, 15*time.Second)
}

func newLinuxDriverWithHandleTimeout(ctx context.Context, h *netlink.Handle, mode, ifaceOverride, subnetOverride string, maxWait time.Duration) (*LinuxNetlinkDriver, error) {
	if maxWait < 0 {
		maxWait = 0
	}
	d := &LinuxNetlinkDriver{
		handle:         h,
		mode:           mode,
		ifaceOverride:  ifaceOverride,
		subnetOverride: subnetOverride,
	}
	if err := d.detectWithRetry(ctx, ifaceOverride, subnetOverride, maxWait); err != nil {
		h.Close()
		return nil, err
	}
	if d.mode == model.DriverAuto {
		// Safe default: only choose routed if explicitly proven safe (F3).
		// Without an external connectivity probe, auto defaults safely to onlink unless gateway is outside prefix and user opts in.
		if err := ValidateRoutedSafe(d.info.IPv6Subnet, d.info.GatewayV6); err != nil {
			d.mode = model.DriverOnlink
		} else {
			// Default auto conservatively to onlink because on-link VPS providers
			// with link-local fe80:: gateway still require NDP per IP unless routed subnet is confirmed.
			d.mode = model.DriverOnlink
		}
	}
	d.info.DriverMode = d.mode
	return d, nil
}

func (d *LinuxNetlinkDriver) detectWithRetry(ctx context.Context, ifaceOverride, subnetOverride string, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	backoff := 200 * time.Millisecond
	for {
		err := d.detectOnce(ifaceOverride, subnetOverride)
		if err == nil {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			if backoff < 2*time.Second {
				backoff *= 2
			}
		}
	}
}

func (d *LinuxNetlinkDriver) detectOnce(ifaceOverride, subnetOverride string) error {
	routes, err := d.handle.RouteList(nil, netlink.FAMILY_V6)
	if err != nil {
		return fmt.Errorf("list ipv6 routes: %w", err)
	}

	var defaultLinkIdx int
	var defaultIsRA bool
	var gwAddr netip.Addr
	for _, r := range routes {
		if r.Table != 0 && r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		isDefault := r.Dst == nil
		if !isDefault {
			ones, _ := r.Dst.Mask.Size()
			isDefault = ones == 0
		}
		if !isDefault || r.LinkIndex <= 0 {
			continue
		}
		isRA := r.Protocol == unix.RTPROT_RA
		if defaultLinkIdx == 0 || (isRA && !defaultIsRA) {
			defaultLinkIdx = r.LinkIndex
			defaultIsRA = isRA
			gwAddr = netip.Addr{}
			if r.Gw != nil {
				if a, ok := netip.AddrFromSlice(r.Gw); ok {
					gwAddr = a.Unmap()
				}
			}
			if isRA {
				break
			}
		}
	}

	var link netlink.Link
	if ifaceOverride != "" {
		link, err = d.handle.LinkByName(ifaceOverride)
		if err != nil {
			return fmt.Errorf("interface %q not found: %w", ifaceOverride, err)
		}
	} else if defaultLinkIdx > 0 {
		link, err = d.handle.LinkByIndex(defaultLinkIdx)
		if err != nil {
			return fmt.Errorf("default route interface index %d: %w", defaultLinkIdx, err)
		}
	} else {
		return errors.New("no default IPv6 route found and no interface specified")
	}

	// Collect live router-advertised (proto ra) / DHCPv6 prefixes on this link so dynamic ISP prefixes
	// always take priority over stale permanent/forever addresses left over from earlier prefixes!
	linkIdx := link.Attrs().Index
	var raPrefixes []netip.Prefix
	for _, r := range routes {
		if r.LinkIndex != linkIdx || r.Dst == nil {
			continue
		}
		if r.Protocol != unix.RTPROT_RA && r.Protocol != unix.RTPROT_DHCP {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if bits != 128 || ones <= 0 || ones > 64 {
			continue
		}
		if ip, ok := netip.AddrFromSlice(r.Dst.IP); ok {
			ip = ip.Unmap()
			if ip.Is6() && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() && !ip.IsMulticast() && !ip.IsPrivate() {
				raPrefixes = append(raPrefixes, netip.PrefixFrom(ip, ones).Masked())
			}
		}
	}

	v6Addrs, err := d.handle.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return fmt.Errorf("list ipv6 addrs on %s: %w", link.Attrs().Name, err)
	}

	cands := make([]linuxIPv6Candidate, 0, len(v6Addrs))
	for _, a := range v6Addrs {
		if a.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		ones, _ := a.Mask.Size()
		isTentative := (a.Flags & unix.IFA_F_TENTATIVE) != 0
		isDeprecated := (a.Flags&unix.IFA_F_DEPRECATED) != 0 || (a.ValidLft != 0 && a.PreferedLft == 0)
		isTemporary := (a.Flags & unix.IFA_F_TEMPORARY) != 0
		isDynamic := (a.Flags & unix.IFA_F_PERMANENT) == 0
		isNoPrefixRoute := (a.Flags & unix.IFA_F_NOPREFIXROUTE) != 0
		isManagedProxy := isDeprecated && isNoPrefixRoute && (a.ValidLft == InfinityLifeTime || a.ValidLft < 0)

		cands = append(cands, linuxIPv6Candidate{
			addr:            ip,
			prefixLen:       ones,
			preferedLft:     a.PreferedLft,
			validLft:        a.ValidLft,
			isTentative:     isTentative,
			isDeprecated:    isDeprecated,
			isTemporary:     isTemporary,
			isDynamic:       isDynamic,
			isNoPrefixRoute: isNoPrefixRoute,
			isManagedProxy:  isManagedProxy,
		})
	}
	d.mu.RLock()
	prevDynamic := d.seenDynamicRA
	d.mu.RUnlock()

	best, ok, selErr := selectLinuxIPv6ForRefresh(cands, raPrefixes, prevDynamic && subnetOverride == "")
	if selErr != nil {
		return selErr
	}
	if !ok {
		return fmt.Errorf("no global IPv6 address found on %s", link.Attrs().Name)
	}
	if best.cand.isTentative {
		return fmt.Errorf("ipv6_base %s on %s is still tentative (DAD in progress)", best.addr, link.Attrs().Name)
	}

	var subnet netip.Prefix
	if subnetOverride != "" {
		subnet, err = netip.ParsePrefix(subnetOverride)
		if err != nil {
			return fmt.Errorf("invalid ipv6 subnet override %q: %w", subnetOverride, err)
		}
		subnet = subnet.Masked()
	} else {
		subnet = best.subnet
	}
	if err := ValidatePrefix(subnet); err != nil {
		return err
	}

	// Detect IPv4 LAN address on the same link (optional on IPv6-only netns tests)
	ipv4LAN := ""
	if v4Addrs, err := d.handle.AddrList(link, netlink.FAMILY_V4); err == nil {
		for _, a := range v4Addrs {
			if a.IP != nil && !a.IP.IsLoopback() {
				ipv4LAN = a.IP.String()
				break
			}
		}
	}

	d.mu.Lock()
	d.link = link
	if subnetOverride == "" && isDynamicISPSelection(best) {
		d.seenDynamicRA = true
	}
	d.info = NetInfo{
		DriverMode: d.mode,
		Iface:      link.Attrs().Name,
		IPv4LAN:    ipv4LAN,
		IPv6Base:   best.addr,
		IPv6Subnet: subnet,
		GatewayV6:  gwAddr,
		PrefixLen:  subnet.Bits(),
	}
	d.mu.Unlock()
	return nil
}

func (d *LinuxNetlinkDriver) Mode() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.mode
}

func (d *LinuxNetlinkDriver) Info() NetInfo {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.info
}

func (d *LinuxNetlinkDriver) UsesFreebind() bool {
	return d.Mode() == model.DriverRouted
}

func (d *LinuxNetlinkDriver) Setup(ctx context.Context) error {
	d.mu.Lock()
	mode := d.mode
	info := d.info
	d.mu.Unlock()

	if mode == model.DriverRouted {
		if err := ValidateRoutedSafe(info.IPv6Subnet, info.GatewayV6); err != nil {
			return err
		}
		lo, err := d.handle.LinkByName("lo")
		if err != nil {
			return fmt.Errorf("find loopback interface: %w", err)
		}
		_, ipNet, err := net.ParseCIDR(info.IPv6Subnet.String())
		if err != nil {
			return err
		}
		route := &netlink.Route{
			LinkIndex: lo.Attrs().Index,
			Dst:       ipNet,
			Type:      unix.RTN_LOCAL,
			Table:     unix.RT_TABLE_LOCAL,
		}
		if err := d.handle.RouteReplace(route); err != nil {
			return fmt.Errorf("add AnyIP local route %s dev lo: %w", info.IPv6Subnet, err)
		}
	}

	d.mu.Lock()
	d.setupRan = true
	d.mu.Unlock()
	return nil
}

// RefreshInfo re-probes the Linux network interface, LinkIndex, ipv6_base, and IPv6 prefix.
// Handles both NIC resets (changed LinkIndex) and dynamic ISP/router IPv6 prefix changes.
func (d *LinuxNetlinkDriver) RefreshInfo() (NetInfo, bool, error) {
	d.mu.RLock()
	oldInfo := d.info
	mode := d.mode
	ifaceOv := d.ifaceOverride
	subnetOv := d.subnetOverride
	d.mu.RUnlock()

	if err := d.detectOnce(ifaceOv, subnetOv); err != nil {
		return oldInfo, false, err
	}

	d.mu.RLock()
	newInfo := d.info
	d.mu.RUnlock()

	subnetChanged := oldInfo.IPv6Subnet.IsValid() && newInfo.IPv6Subnet.IsValid() && oldInfo.IPv6Subnet != newInfo.IPv6Subnet
	if subnetChanged && mode == model.DriverRouted {
		// Swap AnyIP local route to the new dynamic prefix safely (F3 check first)
		if err := ValidateRoutedSafe(newInfo.IPv6Subnet, newInfo.GatewayV6); err == nil {
			if lo, err := d.handle.LinkByName("lo"); err == nil {
				if _, oldNet, err := net.ParseCIDR(oldInfo.IPv6Subnet.String()); err == nil {
					_ = d.handle.RouteDel(&netlink.Route{
						LinkIndex: lo.Attrs().Index,
						Dst:       oldNet,
						Type:      unix.RTN_LOCAL,
						Table:     unix.RT_TABLE_LOCAL,
					})
				}
				if _, newNet, err := net.ParseCIDR(newInfo.IPv6Subnet.String()); err == nil {
					_ = d.handle.RouteReplace(&netlink.Route{
						LinkIndex: lo.Attrs().Index,
						Dst:       newNet,
						Type:      unix.RTN_LOCAL,
						Table:     unix.RT_TABLE_LOCAL,
					})
				}
			}
		}
	}
	return newInfo, subnetChanged, nil
}

// AddIP adds or replaces an IPv6 proxy address on the NIC in onlink mode.
// Uses ValidLft=0xFFFFFFFF, PreferedLft=0, IFA_F_NODAD|IFA_F_NOPREFIXROUTE (C1 & F2).
// Automatically refreshes LinkIndex once if the NIC was recreated (ENODEV).
func (d *LinuxNetlinkDriver) AddIP(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is6() {
		return fmt.Errorf("AddIP requires IPv6 address, got %s", ip)
	}
	if d.Mode() == model.DriverRouted {
		// Routed AnyIP uses per-socket IPV6_FREEBIND; no NIC address churn needed.
		return nil
	}
	addr := &netlink.Addr{
		IPNet: &net.IPNet{
			IP:   net.IP(ip.AsSlice()),
			Mask: net.CIDRMask(128, 128),
		},
		Flags:       unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE,
		ValidLft:    InfinityLifeTime,
		PreferedLft: 0,
	}

	d.mu.RLock()
	link := d.link
	d.mu.RUnlock()
	if link == nil {
		return errors.New("netlink driver link not initialized")
	}

	err := d.handle.AddrReplace(link, addr)
	if err != nil && errors.Is(err, syscall.ENODEV) {
		// Interface was reset / recreated with a new LinkIndex — re-detect and retry once
		if _, _, refErr := d.RefreshInfo(); refErr == nil {
			d.mu.RLock()
			link = d.link
			d.mu.RUnlock()
			if link != nil {
				err = d.handle.AddrReplace(link, addr)
			}
		}
	}
	if err != nil {
		return fmt.Errorf("netlink AddrReplace %s/128 on %s: %w", ip, link.Attrs().Name, err)
	}
	return nil
}

// AddIPBatch adds multiple IPv6 addresses in onlink mode (instant no-op in routed AnyIP mode).
func (d *LinuxNetlinkDriver) AddIPBatch(ctx context.Context, ips []netip.Addr) ([]netip.Addr, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	if d.Mode() == model.DriverRouted {
		added := make([]netip.Addr, len(ips))
		for i, ip := range ips {
			added[i] = ip.Unmap()
		}
		return added, nil
	}
	added := make([]netip.Addr, 0, len(ips))
	for i, ip := range ips {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				return added, err
			}
		}
		if err := d.AddIP(ip); err != nil {
			return added, err
		}
		added = append(added, ip.Unmap())
	}
	return added, nil
}

// DelIPBatch removes multiple IPv6 addresses in onlink mode (instant no-op in routed AnyIP mode).
func (d *LinuxNetlinkDriver) DelIPBatch(ctx context.Context, ips []netip.Addr) error {
	if len(ips) == 0 || d.Mode() == model.DriverRouted {
		return nil
	}
	var firstErr error
	for i, ip := range ips {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return firstErr
			}
		}
		if err := d.DelIP(ip); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// DelIP removes an IPv6 proxy address idempotently in onlink mode.
func (d *LinuxNetlinkDriver) DelIP(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is6() {
		return nil
	}
	if d.Mode() == model.DriverRouted {
		return nil
	}
	d.mu.RLock()
	link := d.link
	base := d.info.IPv6Base
	d.mu.RUnlock()
	if link == nil {
		return errors.New("netlink driver link not initialized")
	}
	// Safety invariant: NEVER delete ipv6_base!
	if base.IsValid() && ip == base {
		return nil
	}
	addr := &netlink.Addr{
		IPNet: &net.IPNet{
			IP:   net.IP(ip.AsSlice()),
			Mask: net.CIDRMask(128, 128),
		},
	}
	err := d.handle.AddrDel(link, addr)
	if err != nil && !errors.Is(err, syscall.EADDRNOTAVAIL) && !errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("netlink AddrDel %s/128 on %s: %w", ip, link.Attrs().Name, err)
	}
	return nil
}

func (d *LinuxNetlinkDriver) ListGlobalIPv6() ([]netip.Addr, error) {
	d.mu.RLock()
	link := d.link
	d.mu.RUnlock()
	if link == nil {
		return nil, errors.New("netlink driver link not initialized")
	}
	addrs, err := d.handle.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			ip = ip.Unmap()
			if ip.Is6() && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() && !ip.IsMulticast() {
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

func (d *LinuxNetlinkDriver) ListLocalIPs() ([]netip.Addr, error) {
	addrs, err := d.handle.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			ip = ip.Unmap()
			if _, dup := seen[ip]; !dup {
				seen[ip] = struct{}{}
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

// SubscribeAddrDeletes listens to Linux RTM_DELADDR events and forwards deleted IPv6 addresses.
func (d *LinuxNetlinkDriver) SubscribeAddrDeletes(ctx context.Context, ch chan<- netip.Addr) error {
	if d.Mode() == model.DriverRouted {
		return nil
	}
	d.mu.RLock()
	linkIdx := 0
	if d.link != nil {
		linkIdx = d.link.Attrs().Index
	}
	nsPtr := d.ns
	d.mu.RUnlock()

	updates := make(chan netlink.AddrUpdate, 128)
	done := make(chan struct{})
	if err := netlink.AddrSubscribeWithOptions(updates, done, netlink.AddrSubscribeOptions{
		Namespace: nsPtr,
	}); err != nil {
		return fmt.Errorf("netlink AddrSubscribeWithOptions: %w", err)
	}
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case u, ok := <-updates:
				if !ok {
					return
				}
				if u.NewAddr {
					continue // only interested in RTM_DELADDR
				}
				if linkIdx > 0 && u.LinkIndex != linkIdx {
					continue
				}
				if ip, ok := netip.AddrFromSlice(u.LinkAddress.IP); ok {
					ip = ip.Unmap()
					if ip.Is6() {
						select {
						case ch <- ip:
						default:
						}
					}
				}
			}
		}
	}()
	return nil
}

func (d *LinuxNetlinkDriver) Close() error {
	if d.handle != nil {
		d.handle.Close()
	}
	return nil
}
