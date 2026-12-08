package vpnbackend

import (
	"hash/fnv"
	"net/netip"
)

const (
	InboundTag   = "in"
	EndpointTag  = "ep"
	DNSServerTag = "dns-ep"
	BlockTag     = "block"
)

// ServerPartitionMatch enforces H1: when a single VPN account is leased to multiple VPN Nodes,
// each Node only picks servers from its disjoint partition so the same WireGuard key
// (e.g. Nord 10.5.0.2/32) NEVER collides on the same VPN server across the fleet.
func ServerPartitionMatch(serverIP string, partIdx, partTotal int) bool {
	if partTotal <= 1 {
		return true
	}
	if partIdx < 0 || partIdx >= partTotal {
		return false
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(serverIP))
	return int(h.Sum32()%uint32(partTotal)) == partIdx
}

// IsLoopbackIPv4 returns true if host is a valid IPv4 address in 127.0.0.0/8.
func IsLoopbackIPv4(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.Is4() && ip.IsLoopback()
}
