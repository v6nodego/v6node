package db

import (
	"context"
	"path/filepath"
	"testing"

	"v6node/internal/auth"
	"v6node/internal/model"
)

func TestProxyPortMoveMirrorAndSnapshot(t *testing.T) {
	ctx := context.Background()
	nodeRepo, err := OpenNodeRepo(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer nodeRepo.Close()
	cipher, err := auth.LoadOrCreateMasterKey(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	hubRepo, err := OpenHubRepo(":memory:", cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer hubRepo.Close()
	node, err := hubRepo.CreateNode(ctx, model.HubNode{
		Name: "test", NodeKind: model.NodeKindRelay, PortStart: 38000, MaxProxies: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeRepo.UpsertProxy(ctx, model.Proxy{
		Port: 38000, Enabled: true, Backend: model.BackendRelay, Username: "test", Password: "secret",
		RelayExitNodeID: "exit", RelayExitSlotID: "slot", BandwidthUsedBytes: 8192,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := hubRepo.CreateNode(ctx, model.HubNode{ID: "exit", Name: "Exit", NodeKind: model.NodeKindExit}); err != nil {
		t.Fatal(err)
	}
	apply := func(since int64) int64 {
		t.Helper()
		events, gap, err := nodeRepo.FetchOutboxSince(ctx, since, 10)
		if err != nil || gap {
			t.Fatalf("fetch: gap=%t, err=%v", gap, err)
		}
		applied, err := hubRepo.ApplyOutboxEvents(ctx, node.ID, nodeRepo.DBEpoch(), events)
		if err != nil {
			t.Fatal(err)
		}
		return applied
	}
	rev := apply(0)
	if err := hubRepo.ReserveFleetForward(ctx, node.ID, 38005, node.ID, 38000); err != nil {
		t.Fatal(err)
	}
	sources, err := hubRepo.InboundFleetForwards(ctx, node.ID, 38000)
	if err != nil || len(sources) != 1 || sources[0].Port != 38005 {
		t.Fatalf("unconfirmed Forward was not reserved: %v %v", sources, err)
	}
	if err := hubRepo.RecordFleetForwardResult(ctx, node.ID, 38005, "", nodeRepo.DBEpoch(), rev); err != nil {
		t.Fatal(err)
	}
	sources, err = hubRepo.InboundFleetForwards(ctx, node.ID, 38000)
	if err != nil || len(sources) != 0 {
		t.Fatalf("settled Forward reservation was not released: %v %v", sources, err)
	}
	token, err := hubRepo.IssueQuickRotateToken(ctx, node.ID, 38000)
	if err != nil {
		t.Fatal(err)
	}
	if err := hubRepo.TouchQuickRotateTime(ctx, node.ID, 38000); err != nil {
		t.Fatal(err)
	}
	p, err := nodeRepo.GetProxy(ctx, 38000)
	if err != nil || p == nil || p.ID == "" {
		t.Fatalf("initial proxy identity missing: %v", err)
	}
	p.Port = 38001
	if _, err := nodeRepo.MoveProxyPort(ctx, 38000, p); err != nil {
		t.Fatal(err)
	}
	apply(rev)
	checkToken := func(port int) {
		t.Helper()
		rec, err := hubRepo.LookupQuickRotateToken(ctx, token)
		if err != nil || rec == nil || rec.Port != port || rec.ProxyID != p.ID || rec.LastRotatedAt == nil {
			t.Fatalf("quick rotate link lost port, identity or cooldown after move: %v %#v", err, rec)
		}
	}
	checkToken(38001)
	bindings, err := hubRepo.PendingExitPortBindings(ctx, "exit")
	if err != nil || bindings["slot"] != 38001 {
		t.Fatalf("exit binding: %v %v", bindings, err)
	}

	p.Port = 38002
	if _, err := nodeRepo.MoveProxyPort(ctx, 38001, p); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeRepo.UpsertProxy(ctx, model.Proxy{Port: 38001, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	epoch, rev, proxies, err := nodeRepo.SnapshotAllProxies(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := hubRepo.InsertSnapshotStaging(ctx, "refresh", node.ID, proxies); err != nil {
		t.Fatal(err)
	}
	if err := hubRepo.CommitSnapshotStaging(ctx, "refresh", node.ID, epoch, rev); err != nil {
		t.Fatal(err)
	}
	checkToken(38002)
	restored, err := hubRepo.GetNodeProxiesDecrypted(ctx, node.ID)
	if err != nil || len(restored) != 2 || restored[1].ID != p.ID || restored[1].Password != "secret" || restored[1].BandwidthUsedBytes != 8192 {
		t.Fatalf("snapshot or restore lost proxy state: len=%d err=%v", len(restored), err)
	}
	bindings, err = hubRepo.PendingExitPortBindings(ctx, "exit")
	if err != nil || bindings["slot"] != 38002 {
		t.Fatalf("staged move exit binding: %v %v", bindings, err)
	}
}
