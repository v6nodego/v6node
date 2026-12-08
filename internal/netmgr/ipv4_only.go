package netmgr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
)

// IPv4OnlyDriver is a cross-platform read-only NetDriver used on NAT Exit Nodes
// when the host has no routable IPv6 /64 prefix or runs without Administrator / CAP_NET_ADMIN privileges.
// It allows creating IPv4 (-4) proxies (and shared_base IPv6 if a global base IPv6 exists) without failing startup.
type IPv4OnlyDriver struct {
	mu     sync.RWMutex
	iface  string
	info   NetInfo
	reason string
}

// NewIPv4OnlyDriver detects the host's primary IPv4 (and optional base IPv6) interface without requiring elevated privileges.
func NewIPv4OnlyDriver(ifaceOverride, reason string) *IPv4OnlyDriver {
	d := &IPv4OnlyDriver{
		iface:  ifaceOverride,
		reason: reason,
	}
	d.detect()
	return d
}

// Reason returns the Vietnamese explanation of why multi-IPv6 management is unavailable on this host.
func (d *IPv4OnlyDriver) Reason() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.reason
}

func (d *IPv4OnlyDriver) detect() {
	info := NetInfo{
		DriverMode: "ipv4-only",
		Iface:      d.iface,
	}

	// Best-effort detect outbound LAN IPv4 via UDP route table lookup (no packet sent)
	if conn, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
			info.IPv4LAN = ua.IP.String()
		}
		_ = conn.Close()
	}

	// Best-effort detect interface & optional global base IPv6
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, nif := range ifaces {
			if (nif.Flags & net.FlagUp) == 0 || (nif.Flags & net.FlagLoopback) != 0 {
				continue
			}
			if d.iface != "" && nif.Name != d.iface {
				continue
			}
			addrs, err := nif.Addrs()
			if err != nil {
				continue
			}
			matchedV4 := false
			var foundV4 string
			var foundV6 netip.Addr
			var foundPfx netip.Prefix
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				ip, ok := netip.AddrFromSlice(ipNet.IP)
				if !ok {
					continue
				}
				ip = ip.Unmap()
				if ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					if foundV4 == "" {
						foundV4 = ip.String()
					}
					if info.IPv4LAN != "" && ip.String() == info.IPv4LAN {
						matchedV4 = true
					}
				}
				if ip.Is6() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsPrivate() && !ip.IsMulticast() {
					if !foundV6.IsValid() {
						foundV6 = ip
						ones, _ := ipNet.Mask.Size()
						if ones > 0 && ones <= 128 {
							foundPfx = netip.PrefixFrom(ip, ones).Masked()
						}
					}
				}
			}
			if d.iface != "" || matchedV4 || (info.Iface == "" && foundV4 != "") {
				info.Iface = nif.Name
				if info.IPv4LAN == "" {
					info.IPv4LAN = foundV4
				}
				if foundV6.IsValid() {
					info.IPv6Base = foundV6
					info.IPv6Subnet = foundPfx
					info.PrefixLen = foundPfx.Bits()
				}
				if d.iface != "" || matchedV4 {
					break
				}
			}
		}
	}

	d.mu.Lock()
	d.info = info
	d.mu.Unlock()
}

func (d *IPv4OnlyDriver) Mode() string { return "ipv4-only" }

func (d *IPv4OnlyDriver) Info() NetInfo {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.info
}

func (d *IPv4OnlyDriver) Setup(ctx context.Context) error {
	d.detect()
	return nil
}

func (d *IPv4OnlyDriver) RefreshInfo() (NetInfo, bool, error) {
	d.mu.RLock()
	oldPfx := d.info.IPv6Subnet
	d.mu.RUnlock()
	d.detect()
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.info, oldPfx != d.info.IPv6Subnet, nil
}

func (d *IPv4OnlyDriver) AddIP(ip netip.Addr) error {
	d.mu.RLock()
	r := d.reason
	d.mu.RUnlock()
	if r != "" {
		return errors.New(r)
	}
	return errors.New("máy này đang ở chế độ IPv4-only, không hỗ trợ thêm nhiều địa chỉ IPv6")
}

func (d *IPv4OnlyDriver) DelIP(ip netip.Addr) error {
	return nil
}

func (d *IPv4OnlyDriver) ListGlobalIPv6() ([]netip.Addr, error) {
	d.mu.RLock()
	base := d.info.IPv6Base
	d.mu.RUnlock()
	if base.IsValid() {
		return []netip.Addr{base}, nil
	}
	return nil, nil
}

func (d *IPv4OnlyDriver) ListLocalIPs() ([]netip.Addr, error) {
	var out []netip.Addr
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, nif := range ifaces {
		addrs, err := nif.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipNet.IP); ok {
					out = append(out, ip.Unmap())
				}
			}
		}
	}
	return out, nil
}

func (d *IPv4OnlyDriver) SubscribeAddrDeletes(ctx context.Context, ch chan<- netip.Addr) error {
	<-ctx.Done()
	return ctx.Err()
}

func (d *IPv4OnlyDriver) UsesFreebind() bool { return false }
func (d *IPv4OnlyDriver) Close() error       { return nil }
