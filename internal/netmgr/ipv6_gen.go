package netmgr

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// ValidatePrefix ensures the IPv6 subnet is valid and large enough for proxy allocation.
// Rejects /124 through /128 as required by H2.
func ValidatePrefix(prefix netip.Prefix) error {
	if !prefix.IsValid() {
		return errors.New("invalid IPv6 prefix")
	}
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return fmt.Errorf("prefix %s is not a native IPv6 prefix", prefix)
	}
	bits := prefix.Bits()
	if bits < 16 || bits >= 124 {
		return fmt.Errorf("unsupported IPv6 prefix length /%d (must be between /16 and /123)", bits)
	}
	return nil
}

// ValidateRoutedSafe enforces F3 safety: never allow routed (AnyIP local route)
// when the default IPv6 gateway falls inside the target prefix, which would blackhole IPv6.
func ValidateRoutedSafe(prefix netip.Prefix, gateway netip.Addr) error {
	if err := ValidatePrefix(prefix); err != nil {
		return err
	}
	if gateway.IsValid() && prefix.Contains(gateway.Unmap()) {
		return fmt.Errorf("refusing routed mode: default IPv6 gateway %s is inside prefix %s", gateway, prefix)
	}
	return nil
}

// IsReservedIID checks for subnet-router anycast (IID == 0) and RFC 5453 reserved IIDs.
func IsReservedIID(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is6() {
		return true
	}
	b := addr.As16()
	iid := binary.BigEndian.Uint64(b[8:16])
	// Subnet-router anycast address (RFC 4291)
	if iid == 0 {
		return true
	}
	// RFC 5453 reserved anycast range at top of /64 (FDFF:FFFF:FFFF:FF80 - FDFF:FFFF:FFFF:FFFF)
	if iid >= 0xFDFFFFFFFFFFFF80 && iid <= 0xFDFFFFFFFFFFFFFF {
		return true
	}
	// RFC 5453 / IANA reserved EUI-64 anycast block (0200:5EFF:FE00:0000 - 0200:5EFF:FE00:5213)
	if iid >= 0x02005EFFFE000000 && iid <= 0x02005EFFFE005213 {
		return true
	}
	return false
}

// GenerateRandom generates a cryptographically random IPv6 address inside prefix,
// avoiding reserved IIDs and any address present in exclude.
func GenerateRandom(prefix netip.Prefix, exclude map[netip.Addr]struct{}) (netip.Addr, error) {
	if err := ValidatePrefix(prefix); err != nil {
		return netip.Addr{}, err
	}
	masked := prefix.Masked()
	base := masked.Addr().As16()
	bits := masked.Bits()

	var randBytes [16]byte
	for attempt := 0; attempt < 4096; attempt++ {
		if _, err := rand.Read(randBytes[:]); err != nil {
			return netip.Addr{}, fmt.Errorf("crypto/rand failed: %w", err)
		}
		var out [16]byte
		copy(out[:], base[:])
		fullBytes := bits / 8
		remBits := bits % 8
		if remBits > 0 {
			mask := byte(0xFF << (8 - remBits))
			out[fullBytes] = (base[fullBytes] & mask) | (randBytes[fullBytes] & ^mask)
			copy(out[fullBytes+1:], randBytes[fullBytes+1:])
		} else {
			copy(out[fullBytes:], randBytes[fullBytes:])
		}

		cand := netip.AddrFrom16(out)
		if !masked.Contains(cand) {
			continue
		}
		if IsReservedIID(cand) {
			continue
		}
		if _, exists := exclude[cand]; exists {
			continue
		}
		return cand, nil
	}
	return netip.Addr{}, fmt.Errorf("failed to allocate unique random IPv6 in %s after 4096 attempts", masked)
}

// GenerateSequential allocates the next available sequential IPv6 address in prefix,
// starting at network_base + startOffset (min 1). Returns the chosen addr and the next offset to use.
func GenerateSequential(prefix netip.Prefix, startOffset uint64, exclude map[netip.Addr]struct{}) (netip.Addr, uint64, error) {
	if err := ValidatePrefix(prefix); err != nil {
		return netip.Addr{}, 0, err
	}
	masked := prefix.Masked()
	base := masked.Addr().As16()
	hi := binary.BigEndian.Uint64(base[0:8])
	lo := binary.BigEndian.Uint64(base[8:16])

	if startOffset == 0 {
		startOffset = 1
	}

	for step := uint64(0); step < 1_000_000; step++ {
		offset := startOffset + step
		newLo := lo + offset
		newHi := hi
		if newLo < lo { // carry into upper 64 bits
			newHi++
		}
		var out [16]byte
		binary.BigEndian.PutUint64(out[0:8], newHi)
		binary.BigEndian.PutUint64(out[8:16], newLo)
		cand := netip.AddrFrom16(out)
		if !masked.Contains(cand) {
			return netip.Addr{}, 0, fmt.Errorf("sequential IPv6 space exhausted in %s", masked)
		}
		if IsReservedIID(cand) {
			continue
		}
		if _, exists := exclude[cand]; exists {
			continue
		}
		return cand, offset + 1, nil
	}
	return netip.Addr{}, 0, fmt.Errorf("failed to find free sequential IPv6 in %s", masked)
}
