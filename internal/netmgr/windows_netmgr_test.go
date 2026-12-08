//go:build windows

package netmgr

import (
	"context"
	"testing"
	"unsafe"
)

func TestWindowsMIBRowLayoutAndIPv4OnlyDriver(t *testing.T) {
	// Verify exact Windows ABI struct sizes so iphlpapi.dll calls never corrupt memory!
	if got := unsafe.Sizeof(sockaddrInet{}); got != 28 {
		t.Fatalf("expected sizeof(sockaddrInet)==28, got %d", got)
	}
	if got := unsafe.Sizeof(mibUnicastIPAddressRow{}); got != 80 {
		t.Fatalf("expected sizeof(mibUnicastIPAddressRow)==80, got %d", got)
	}

	// Verify InitializeUnicastIpAddressEntry runs cleanly on real Windows iphlpapi.dll
	var row mibUnicastIPAddressRow
	_, _, _ = procInitializeUnicastIpAddress.Call(uintptr(unsafe.Pointer(&row)))
	if row.ValidLifetime != 0xFFFFFFFF {
		t.Fatalf("expected InitializeUnicastIpAddressEntry to set ValidLifetime=0xFFFFFFFF, got 0x%x", row.ValidLifetime)
	}

	// Verify IPv4OnlyDriver works cleanly without Admin privileges
	drv := NewIPv4OnlyDriver("", "test reason")
	if err := drv.Setup(context.Background()); err != nil {
		t.Fatalf("IPv4OnlyDriver.Setup: %v", err)
	}
	if drv.Mode() != "ipv4-only" {
		t.Fatalf("unexpected mode: %s", drv.Mode())
	}
	caps := ProbeIPv6Multi(context.Background(), drv, false, "need admin", "")
	if !caps.IPv4Ready || caps.IPv6MultiReady || caps.IPv6MultiReason != "need admin" {
		t.Fatalf("unexpected caps: %+v", caps)
	}

	// Verify Mock mode reports IPv6MultiReady=true
	mockDrv, canManage, _, err := NewExitNetDriver(context.Background(), "mock", "", "2001:db8:200::/64")
	if err != nil || !canManage {
		t.Fatalf("NewExitNetDriver mock failed: canManage=%v err=%v", canManage, err)
	}
	mockCaps := ProbeIPv6Multi(context.Background(), mockDrv, canManage, "", "")
	if !mockCaps.IPv6MultiReady || mockCaps.IPv6Subnet != "2001:db8:200::/64" {
		t.Fatalf("expected mock IPv6MultiReady=true, got %+v", mockCaps)
	}
}
