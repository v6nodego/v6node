package agent

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/model"
	"v6node/internal/netmgr"
)

type slowDADBatchDriver struct {
	*netmgr.MockNetDriver
	addDelay   time.Duration
	inAddBatch atomic.Int32
	startedCh  chan struct{}
}

func (d *slowDADBatchDriver) AddIPBatch(ctx context.Context, ips []netip.Addr) ([]netip.Addr, error) {
	d.inAddBatch.Add(1)
	defer d.inAddBatch.Add(-1)
	select {
	case d.startedCh <- struct{}{}:
	default:
	}

	timer := time.NewTimer(d.addDelay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, ctx.Err()
	case <-timer.C:
	}

	added := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if err := d.MockNetDriver.AddIP(ip); err != nil {
			return added, err
		}
		added = append(added, ip)
	}
	return added, nil
}

func (d *slowDADBatchDriver) DelIPBatch(_ context.Context, ips []netip.Addr) error {
	for _, ip := range ips {
		if err := d.MockNetDriver.DelIP(ip); err != nil {
			return err
		}
	}
	return nil
}

// TestExitServiceTrayStatusNonBlockingUnderSlowBulkAllocate verifies that TrayStatus() and Status()
// stay lock-free (<25ms) even while AllocateSlots(40) is blocked in slow OS DAD (350ms).
// Prevents the Windows System Tray icon from turning RED during large bulk proxy creations.
func TestExitServiceTrayStatusNonBlockingUnderSlowBulkAllocate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	baseDrv, err := netmgr.NewMockNetDriver("2001:db8:dad::/64", "2001:db8:dad::1", "127.0.0.1")
	if err != nil {
		t.Fatalf("NewMockNetDriver: %v", err)
	}
	slowDrv := &slowDADBatchDriver{
		MockNetDriver: baseDrv,
		addDelay:      350 * time.Millisecond,
		startedCh:     make(chan struct{}, 1),
	}

	svc, err := NewExitService(ctx, ExitConfig{
		DataDir:    t.TempDir(),
		DriverMode: model.DriverMock,
		Driver:     slowDrv,
		IPv6Subnet: "2001:db8:dad::/64",
	})
	if err != nil {
		t.Fatalf("NewExitService: %v", err)
	}
	defer svc.Close()

	if err := svc.Start(ctx); err != nil {
		t.Fatalf("ExitService.Start: %v", err)
	}

	type allocRes struct {
		resp *model.CreateExitSlotsResponse
		err  error
	}
	doneCh := make(chan allocRes, 1)
	go func() {
		resp, aerr := svc.AllocateSlots(ctx, model.CreateExitSlotsRequest{
			RelayNodeID: "relay-test-1",
			Count:       40,
			EgressMode:  "64",
			IPv6Mode:    "random",
		})
		doneCh <- allocRes{resp: resp, err: aerr}
	}()

	// Wait until AllocateSlots is actively inside slow AddIPBatch (simulating Windows DAD)
	select {
	case <-slowDrv.startedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for AllocateSlots to enter AddIPBatch")
	}

	// Probe TrayStatus() and Status() repeatedly while OS AddIPBatch is sleeping -> must return in <25ms!
	for i := 0; i < 5; i++ {
		t0 := time.Now()
		ts := svc.TrayStatus(ctx)
		elapsed := time.Since(t0)
		if elapsed > 25*time.Millisecond {
			t.Fatalf("TrayStatus blocked for %v while AllocateSlots was in OS DAD (want <25ms)", elapsed)
		}
		if ts.Version == "" {
			t.Fatalf("expected non-empty Version in TrayStatus")
		}

		t1 := time.Now()
		st := svc.Status(ctx)
		elapsedSt := time.Since(t1)
		if elapsedSt > 25*time.Millisecond {
			t.Fatalf("Status blocked for %v while AllocateSlots was in OS DAD (want <25ms)", elapsedSt)
		}
		if st.Version == "" {
			t.Fatal("expected non-empty Version in Status")
		}
		time.Sleep(15 * time.Millisecond)
	}

	res := <-doneCh
	if res.err != nil {
		t.Fatalf("AllocateSlots failed: %v", res.err)
	}
	if len(res.resp.Slots) != 40 {
		t.Fatalf("expected 40 allocated slots, got %d", len(res.resp.Slots))
	}
	if got := svc.TrayStatus(ctx).SlotCount; got != 40 {
		t.Fatalf("expected TrayStatus.SlotCount=40 after allocate, got %d", got)
	}
}
