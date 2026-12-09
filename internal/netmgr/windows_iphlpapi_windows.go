//go:build windows

package netmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi                        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestInterfaceEx             = modIphlpapi.NewProc("GetBestInterfaceEx")
	procConvertInterfaceIndexToLuid    = modIphlpapi.NewProc("ConvertInterfaceIndexToLuid")
	procInitializeUnicastIpAddress     = modIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry    = modIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIpAddressEntry    = modIphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procGetUnicastIpAddressEntry       = modIphlpapi.NewProc("GetUnicastIpAddressEntry")
	procNotifyUnicastIpAddressChange   = modIphlpapi.NewProc("NotifyUnicastIpAddressChange")
	procCancelMibChangeNotify2         = modIphlpapi.NewProc("CancelMibChangeNotify2")
)

const (
	winAFUnspec = 0
	winAFInet   = 2
	winAFInet6  = 23

	winPrefixOriginManual = 1
	winSuffixOriginManual = 1

	winDadStateInvalid    = 0
	winDadStateTentative  = 1
	winDadStateDuplicate  = 2
	winDadStateDeprecated = 3
	winDadStatePreferred  = 4

	winMibDeleteInstance = 2

	winErrSuccess       = 0
	winErrAccessDenied  = 5
	winErrNotFound      = 1168
	winErrObjectExists  = 5010
)

// sockaddrInet mirrors Windows SOCKADDR_INET (28 bytes union of SOCKADDR_IN / SOCKADDR_IN6).
type sockaddrInet struct {
	Family   uint16
	Port     uint16
	FlowInfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

// mibUnicastIPAddressRow mirrors Windows MIB_UNICASTIPADDRESS_ROW (exact 80 bytes on amd64/arm64).
type mibUnicastIPAddressRow struct {
	Address            sockaddrInet // offset 0..27 (28 bytes)
	_                  uint32       // offset 28..31 (4 bytes alignment padding for uint64)
	InterfaceLuid      uint64       // offset 32..39
	InterfaceIndex     uint32       // offset 40..43
	PrefixOrigin       int32        // offset 44..47
	SuffixOrigin       int32        // offset 48..51
	ValidLifetime      uint32       // offset 52..55
	PreferredLifetime  uint32       // offset 56..59
	OnLinkPrefixLength uint8        // offset 60
	SkipAsSource       uint8        // offset 61 (BOOLEAN: 1 = do NOT select as default OS source IP!)
	_                  uint16       // offset 62..63 (alignment padding)
	DadState           int32        // offset 64..67
	ScopeID            uint32       // offset 68..71
	CreationTimeStamp  int64        // offset 72..79
}

// WindowsNetDriver manages IPv6 proxy addresses on Windows using native iphlpapi.dll (CGO_ENABLED=0).
// Every added proxy IPv6 sets SkipAsSource=1 and PreferredLifetime=0 so normal Windows applications
// (browsers, Windows Update, Hub/Relay tunnels) NEVER accidentally pick a proxy IPv6 as their source IP.
type WindowsNetDriver struct {
	mu             sync.RWMutex
	ifaceIndex     uint32
	ifaceLuid      uint64
	ifaceOverride  string
	subnetOverride string
	info           NetInfo
	dadWaitTimeout time.Duration
}

// NewWindowsDriver detects the active Windows Internet NIC and IPv6 /64 prefix via iphlpapi.dll.
func NewWindowsDriver(ctx context.Context, ifaceOverride, subnetOverride string) (*WindowsNetDriver, error) {
	d := &WindowsNetDriver{
		ifaceOverride:  ifaceOverride,
		subnetOverride: subnetOverride,
		dadWaitTimeout: 3 * time.Second,
	}
	if err := d.detectOnce(); err != nil {
		return nil, err
	}
	return d, nil
}

// IsWindowsAdmin reports whether the current Windows process holds Administrator privileges
// required by iphlpapi.dll CreateUnicastIpAddressEntry.
func IsWindowsAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	token := windows.Token(0)
	member, err := token.IsMember(sid)
	return err == nil && member
}

func getBestInterfaceIndexV6() (uint32, error) {
	// Cloudflare public IPv6 DNS 2606:4700:4700::1111 for routing table lookup (no packets sent)
	dst := netip.MustParseAddr("2606:4700:4700::1111").As16()
	sa := sockaddrInet{
		Family: winAFInet6,
		Addr:   dst,
	}
	var ifIdx uint32
	r1, _, _ := procGetBestInterfaceEx.Call(uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&ifIdx)))
	if r1 != winErrSuccess || ifIdx == 0 {
		return 0, fmt.Errorf("GetBestInterfaceEx(IPv6) returned code %d", r1)
	}
	return ifIdx, nil
}

func convertIndexToLuid(ifIdx uint32) (uint64, error) {
	var luid uint64
	r1, _, _ := procConvertInterfaceIndexToLuid.Call(uintptr(ifIdx), uintptr(unsafe.Pointer(&luid)))
	if r1 != winErrSuccess {
		return 0, fmt.Errorf("ConvertInterfaceIndexToLuid(%d) returned code %d", ifIdx, r1)
	}
	return luid, nil
}

func (d *WindowsNetDriver) detectOnce() error {
	var nif *net.Interface
	var err error
	if d.ifaceOverride != "" {
		nif, err = net.InterfaceByName(d.ifaceOverride)
		if err != nil {
			return fmt.Errorf("không tìm thấy card mạng %q: %w", d.ifaceOverride, err)
		}
	} else {
		ifIdx, err := getBestInterfaceIndexV6()
		if err != nil {
			return fmt.Errorf("không tìm thấy default IPv6 route trên Windows (%w)", err)
		}
		nif, err = net.InterfaceByIndex(int(ifIdx))
		if err != nil {
			return fmt.Errorf("không đọc được interface index %d: %w", ifIdx, err)
		}
	}

	luid, err := convertIndexToLuid(uint32(nif.Index))
	if err != nil {
		return err
	}

	addrs, err := nif.Addrs()
	if err != nil {
		return fmt.Errorf("đọc địa chỉ mạng %s: %w", nif.Name, err)
	}

	var ipv4LAN string
	type cand struct {
		ip   netip.Addr
		ones int
	}
	var cands []cand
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
		if ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && ipv4LAN == "" {
			ipv4LAN = ip.String()
		}
		if ip.Is6() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() && !ip.IsPrivate() {
			ones, _ := ipNet.Mask.Size()
			cands = append(cands, cand{ip: ip, ones: ones})
		}
	}
	if len(cands) == 0 {
		return fmt.Errorf("card mạng %s chưa có địa chỉ IPv6 toàn cầu", nif.Name)
	}
	// Prefer wider prefix (/48, /56, /64) over /128
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].ones != cands[j].ones {
			return cands[i].ones < cands[j].ones
		}
		return cands[i].ip.Compare(cands[j].ip) < 0
	})
	best := cands[0]

	var subnet netip.Prefix
	if d.subnetOverride != "" {
		subnet, err = netip.ParsePrefix(d.subnetOverride)
		if err != nil {
			return fmt.Errorf("subnet IPv6 không hợp lệ %q: %w", d.subnetOverride, err)
		}
		subnet = subnet.Masked()
	} else {
		if best.ones > 64 || best.ones == 0 {
			return fmt.Errorf("router chỉ cấp IPv6 /%d (cần tối thiểu /64 để tạo nhiều proxy IPv6)", best.ones)
		}
		subnet = netip.PrefixFrom(best.ip, best.ones).Masked()
	}
	if err := ValidatePrefix(subnet); err != nil {
		return err
	}

	d.mu.Lock()
	d.ifaceIndex = uint32(nif.Index)
	d.ifaceLuid = luid
	d.info = NetInfo{
		DriverMode: "windows-iphlpapi",
		Iface:      nif.Name,
		IPv4LAN:    ipv4LAN,
		IPv6Base:   best.ip,
		IPv6Subnet: subnet,
		PrefixLen:  subnet.Bits(),
	}
	d.mu.Unlock()
	return nil
}

func (d *WindowsNetDriver) Mode() string { return "windows-iphlpapi" }

func (d *WindowsNetDriver) Info() NetInfo {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.info
}

func (d *WindowsNetDriver) Setup(ctx context.Context) error {
	return d.detectOnce()
}

func (d *WindowsNetDriver) RefreshInfo() (NetInfo, bool, error) {
	d.mu.RLock()
	oldPfx := d.info.IPv6Subnet
	d.mu.RUnlock()
	if err := d.detectOnce(); err != nil {
		return d.Info(), false, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.info, oldPfx != d.info.IPv6Subnet, nil
}

func (d *WindowsNetDriver) buildRow(ip netip.Addr) mibUnicastIPAddressRow {
	d.mu.RLock()
	luid := d.ifaceLuid
	ifIdx := d.ifaceIndex
	pfxLen := d.info.PrefixLen
	d.mu.RUnlock()
	if pfxLen <= 0 || pfxLen > 128 {
		pfxLen = 64
	}
	var row mibUnicastIPAddressRow
	_, _, _ = procInitializeUnicastIpAddress.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.InterfaceIndex = ifIdx
	row.Address.Family = winAFInet6
	row.Address.Addr = ip.Unmap().As16()
	row.PrefixOrigin = winPrefixOriginManual
	row.SuffixOrigin = winSuffixOriginManual
	row.ValidLifetime = 0xFFFFFFFF
	row.PreferredLifetime = 0
	row.OnLinkPrefixLength = uint8(pfxLen)
	row.SkipAsSource = 1 // CRITICAL: never hijack normal Windows apps / browsers / tunnels!
	return row
}

// AddIP adds an IPv6 address to the Windows NIC with SkipAsSource=1 and waits briefly for DAD to clear.
func (d *WindowsNetDriver) AddIP(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is6() {
		return fmt.Errorf("AddIP yêu cầu địa chỉ IPv6, nhận %s", ip)
	}
	row := d.buildRow(ip)
	r1, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	switch r1 {
	case winErrSuccess, winErrObjectExists:
		// OK
	case winErrAccessDenied:
		return errors.New("cần quyền Administrator (Windows Service) để thêm địa chỉ IPv6 trên Windows")
	default:
		return fmt.Errorf("CreateUnicastIpAddressEntry(%s) failed with Win32 code %d", ip, r1)
	}

	// Wait briefly for Windows DAD (Duplicate Address Detection) to clear Tentative state (~1s max)
	deadline := time.Now().Add(d.dadWaitTimeout)
	for time.Now().Before(deadline) {
		qRow := row
		r2, _, _ := procGetUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&qRow)))
		if r2 == winErrSuccess {
			if qRow.DadState == winDadStatePreferred || qRow.DadState == winDadStateDeprecated {
				return nil
			}
			if qRow.DadState == winDadStateDuplicate {
				_ = d.DelIP(ip)
				return fmt.Errorf("địa chỉ IPv6 %s bị trùng (DAD Duplicate) trong mạng LAN", ip)
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

const (
	winBatchAddChunk = 32
	winBatchDelChunk = 64
	winBatchAddPace  = 50 * time.Millisecond
	winBatchDelPace  = 20 * time.Millisecond
)

// AddIPBatch adds multiple IPv6 addresses on Windows using chunked pipelined DAD:
// inserts 32 entries immediately via iphlpapi.dll so the Windows TCP/IP stack runs DAD in parallel
// for the entire chunk (~1s per 32 IPs instead of 1s per IP = ~25x faster), with light pacing
// between chunks to avoid overwhelming home routers / Wi-Fi APs with ICMPv6 multicast NS bursts.
func (d *WindowsNetDriver) AddIPBatch(ctx context.Context, ips []netip.Addr) ([]netip.Addr, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	added := make([]netip.Addr, 0, len(ips))
	for start := 0; start < len(ips); start += winBatchAddChunk {
		if err := ctx.Err(); err != nil {
			return added, err
		}
		end := start + winBatchAddChunk
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]

		type pendingRow struct {
			ip  netip.Addr
			row mibUnicastIPAddressRow
		}
		pending := make([]pendingRow, 0, len(chunk))
		for _, rawIP := range chunk {
			ip := rawIP.Unmap()
			if !ip.Is6() {
				return added, fmt.Errorf("AddIPBatch yêu cầu địa chỉ IPv6, nhận %s", ip)
			}
			row := d.buildRow(ip)
			r1, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
			switch r1 {
			case winErrSuccess, winErrObjectExists:
				added = append(added, ip)
				pending = append(pending, pendingRow{ip: ip, row: row})
			case winErrAccessDenied:
				return added, errors.New("cần quyền Administrator (Windows Service) để thêm địa chỉ IPv6 trên Windows")
			default:
				return added, fmt.Errorf("CreateUnicastIpAddressEntry(%s) failed with Win32 code %d", ip, r1)
			}
		}

		// Wait in parallel for Windows DAD across the entire chunk at once
		waitBudget := d.dadWaitTimeout
		if waitBudget <= 0 || waitBudget > 2500*time.Millisecond {
			waitBudget = 2500 * time.Millisecond
		}
		deadline := time.Now().Add(waitBudget)
		remaining := pending
		for len(remaining) > 0 && time.Now().Before(deadline) {
			next := remaining[:0]
			for _, pr := range remaining {
				qRow := pr.row
				r2, _, _ := procGetUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&qRow)))
				if r2 == winErrSuccess {
					if qRow.DadState == winDadStatePreferred || qRow.DadState == winDadStateDeprecated {
						continue
					}
					if qRow.DadState == winDadStateDuplicate {
						_ = d.DelIP(pr.ip)
						return added, fmt.Errorf("địa chỉ IPv6 %s bị trùng (DAD Duplicate) trong mạng LAN", pr.ip)
					}
				}
				next = append(next, pr)
			}
			remaining = next
			if len(remaining) == 0 {
				break
			}
			select {
			case <-ctx.Done():
				return added, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}

		if end < len(ips) {
			select {
			case <-ctx.Done():
				return added, ctx.Err()
			case <-time.After(winBatchAddPace):
			}
		}
	}
	return added, nil
}

// DelIPBatch deletes multiple managed IPv6 addresses from the Windows NIC in paced chunks.
func (d *WindowsNetDriver) DelIPBatch(ctx context.Context, ips []netip.Addr) error {
	if len(ips) == 0 {
		return nil
	}
	base := d.Info().IPv6Base
	var firstErr error
	for start := 0; start < len(ips); start += winBatchDelChunk {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return firstErr
		}
		end := start + winBatchDelChunk
		if end > len(ips) {
			end = len(ips)
		}
		for _, rawIP := range ips[start:end] {
			ip := rawIP.Unmap()
			if !ip.Is6() || (base.IsValid() && ip == base) {
				continue
			}
			if err := d.DelIP(ip); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if end < len(ips) {
			select {
			case <-ctx.Done():
				if firstErr == nil {
					firstErr = ctx.Err()
				}
				return firstErr
			case <-time.After(winBatchDelPace):
			}
		}
	}
	return firstErr
}

// DelIP removes a managed IPv6 address from the Windows NIC.
func (d *WindowsNetDriver) DelIP(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is6() {
		return nil
	}
	row := d.buildRow(ip)
	r1, _, _ := procDeleteUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != winErrSuccess && r1 != winErrNotFound {
		return fmt.Errorf("DeleteUnicastIpAddressEntry(%s) failed with Win32 code %d", ip, r1)
	}
	return nil
}

// ListGlobalIPv6 lists all global unicast IPv6 addresses currently assigned to the managed Windows NIC.
func (d *WindowsNetDriver) ListGlobalIPv6() ([]netip.Addr, error) {
	d.mu.RLock()
	ifIdx := int(d.ifaceIndex)
	d.mu.RUnlock()
	nif, err := net.InterfaceByIndex(ifIdx)
	if err != nil {
		return nil, err
	}
	addrs, err := nif.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipNet.IP); ok {
				ip = ip.Unmap()
				if ip.Is6() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() && !ip.IsPrivate() {
					out = append(out, ip)
				}
			}
		}
	}
	return out, nil
}

// ListLocalIPs returns all IPv4 and IPv6 addresses across all Windows NICs (used for SSRF defense).
func (d *WindowsNetDriver) ListLocalIPs() ([]netip.Addr, error) {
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

// SubscribeAddrDeletes subscribes to Windows NotifyUnicastIpAddressChange events to catch IPv6 deletions
// (e.g. Wi-Fi reconnect or router prefix reset) in real time.
func (d *WindowsNetDriver) SubscribeAddrDeletes(ctx context.Context, ch chan<- netip.Addr) error {
	cb := syscall.NewCallback(func(callerContext uintptr, row *mibUnicastIPAddressRow, notifType uint32) uintptr {
		if notifType != winMibDeleteInstance || row == nil {
			return 0
		}
		d.mu.RLock()
		wantLuid := d.ifaceLuid
		d.mu.RUnlock()
		if row.InterfaceLuid != wantLuid || row.Address.Family != winAFInet6 {
			return 0
		}
		ip := netip.AddrFrom16(row.Address.Addr)
		select {
		case ch <- ip:
		default:
		}
		return 0
	})

	var handle windows.Handle
	r1, _, _ := procNotifyUnicastIpAddressChange.Call(
		uintptr(winAFInet6),
		cb,
		0,
		0, // InitialNotification = FALSE
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != winErrSuccess {
		// Fall back silently to periodic Reconciler polling if OS notification cannot be registered
		<-ctx.Done()
		return ctx.Err()
	}
	defer func() {
		_, _, _ = procCancelMibChangeNotify2.Call(uintptr(handle))
	}()

	<-ctx.Done()
	return ctx.Err()
}

func (d *WindowsNetDriver) UsesFreebind() bool { return false }
func (d *WindowsNetDriver) Close() error       { return nil }
