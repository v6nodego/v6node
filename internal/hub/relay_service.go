package hub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"v6node/internal/auth"
	"v6node/internal/db"
	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/relaytunnel"
)

func isNonPublicHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// normalizeRelayPublicAddr ensures a Relay Node's advertised tunnel endpoint uses its verified public IPv4/FQDN
// instead of loopback/unspecified addresses (while still preserving 127.0.0.1:<port> in local loopback E2E tests).
func normalizeRelayPublicAddr(reported, observedIP, ipv4Pub, fqdn string) string {
	reported = strings.TrimSpace(reported)
	observedIP = strings.TrimSpace(observedIP)
	ipv4Pub = strings.TrimSpace(ipv4Pub)
	fqdn = strings.TrimSpace(fqdn)

	port := "8443"
	host := ""
	if reported != "" {
		if h, p, err := net.SplitHostPort(reported); err == nil {
			host = h
			if p != "" {
				port = p
			}
		} else {
			return reported
		}
	}
	if host != "" && !isNonPublicHost(host) {
		return net.JoinHostPort(host, port)
	}
	if fqdn != "" {
		return net.JoinHostPort(fqdn, port)
	}
	if observedIP != "" && !isNonPublicHost(observedIP) {
		return net.JoinHostPort(observedIP, port)
	}
	if ipv4Pub != "" && !isNonPublicHost(ipv4Pub) {
		return net.JoinHostPort(ipv4Pub, port)
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return net.JoinHostPort(host, port)
	}
	if observedIP != "" {
		return net.JoinHostPort(observedIP, port)
	}
	if ipv4Pub != "" {
		return net.JoinHostPort(ipv4Pub, port)
	}
	return reported
}

// SyncRelayPeers pushes the current authorized Exit Node public-key allowlist to an online Relay Node.
func (s *Service) SyncRelayPeers(ctx context.Context, relayNodeID string) error {
	if !s.broker.IsOnline(relayNodeID) {
		return nil
	}
	peers, err := s.repo.ListAuthorizedExitsForRelay(ctx, relayNodeID)
	if err != nil {
		return err
	}
	if peers == nil {
		peers = []model.RelayPeerSyncItem{}
	}
	_, err = s.CallNodeJSON(ctx, relayNodeID, http.MethodPost, "/agent/v1/relay/peers", peers, nil)
	return err
}

// SyncExitRelays pushes the current assigned Relay Node targets (addr + pinned Ed25519 pubkey) to an online Exit Node.
func (s *Service) SyncExitRelays(ctx context.Context, exitNodeID string) error {
	if !s.broker.IsOnline(exitNodeID) {
		return nil
	}
	relays, err := s.repo.ListAssignedRelaysForExit(ctx, exitNodeID)
	if err != nil {
		return err
	}
	if relays == nil {
		relays = []model.ExitRelaySyncItem{}
	}
	_, err = s.CallNodeJSON(ctx, exitNodeID, http.MethodPost, "/agent/v1/exit/relays", relays, nil)
	return err
}

const exitCleanupChunkSize = 100

// FlushPendingExitCleanups deletes any stale IPv6 slots queued while an Exit Node was offline
// or queued asynchronously during bulk Relay proxy deletion. Serialized per exitNodeID and
// executed in bounded chunks of 100 slots so Exit Nodes are never congested.
func (s *Service) FlushPendingExitCleanups(ctx context.Context, exitNodeID string) error {
	if exitNodeID == "" || !s.broker.IsOnline(exitNodeID) {
		return nil
	}
	mu := s.getCleanupMutex(exitNodeID)
	mu.Lock()
	defer mu.Unlock()

	if !s.broker.IsOnline(exitNodeID) {
		return nil
	}
	slotIDs, err := s.repo.ListPendingExitCleanups(ctx, exitNodeID)
	if err != nil || len(slotIDs) == 0 {
		return err
	}
	for start := 0; start < len(slotIDs); start += exitCleanupChunkSize {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !s.broker.IsOnline(exitNodeID) {
			return errors.New("exit node disconnected during pending cleanup")
		}
		end := start + exitCleanupChunkSize
		if end > len(slotIDs) {
			end = len(slotIDs)
		}
		chunk := slotIDs[start:end]
		if _, err := s.CallNodeJSONWithTimeout(ctx, exitNodeID, http.MethodPost, "/agent/v1/exit/slots/delete", map[string]any{
			"slot_ids": chunk,
		}, nil, 60*time.Second); err != nil {
			return err
		}
		if err := s.repo.DeletePendingExitCleanups(context.Background(), exitNodeID, chunk); err != nil {
			return err
		}
	}
	return nil
}

// triggerExitPendingCleanup flushes pending Exit slot deletions asynchronously without blocking HTTP handlers.
func (s *Service) triggerExitPendingCleanup(exitNodeID string) {
	if exitNodeID == "" || s.ctx.Err() != nil || !s.broker.IsOnline(exitNodeID) {
		return
	}
	go func() {
		fCtx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
		defer cancel()
		if err := s.FlushPendingExitCleanups(fCtx, exitNodeID); err != nil && s.ctx.Err() == nil {
			s.logger.Warn("async exit pending cleanup incomplete (will retry on reconnect)", "exit_node_id", exitNodeID, "err", err)
		}
	}()
}

// SyncExitLimits pushes the Exit Node's local max concurrent connections cap over the Hub tunnel.
func (s *Service) SyncExitLimits(ctx context.Context, exitNodeID string, maxConns int) error {
	if !s.broker.IsOnline(exitNodeID) {
		return nil
	}
	if maxConns < 0 {
		maxConns = 0
	}
	_, err := s.CallNodeJSON(ctx, exitNodeID, http.MethodPut, "/agent/v1/exit/limits", model.ExitLimitsConfig{
		MaxConns: maxConns,
	}, nil)
	return err
}

// SyncRelaysForExit pushes fresh authorized-peer metadata (tags, ipv6_multi_ready, max_conns) to every Relay attached to exitNodeID.
func (s *Service) SyncRelaysForExit(ctx context.Context, exitNodeID string) {
	atts, err := s.repo.ListRelayAttachments(ctx, "", exitNodeID)
	if err != nil {
		return
	}
	for _, att := range atts {
		_ = s.SyncRelayPeers(ctx, att.RelayNodeID)
	}
}

// UpdateExitMaxConns updates an Exit Node's max concurrent connections cap on Hub, pushes it to the Exit Node,
// and synchronizes all attached Relay Nodes immediately.
func (s *Service) UpdateExitMaxConns(ctx context.Context, exitNodeID string, maxConns int) (*model.HubNode, int, error) {
	node, err := s.repo.GetNode(ctx, exitNodeID)
	if err != nil || node == nil {
		return nil, http.StatusNotFound, errors.New("không tìm thấy NAT Exit Node")
	}
	if node.NodeKind != model.NodeKindExit {
		return nil, http.StatusBadRequest, errors.New("exit_max_conns chỉ áp dụng cho NAT Exit Node")
	}
	if maxConns < 0 {
		maxConns = 0
	}
	if err := s.repo.UpdateNodeExitMaxConns(ctx, exitNodeID, maxConns); err != nil {
		return nil, http.StatusInternalServerError, err
	}
	// Best-effort live push to Exit Node (if offline, OnNodeConnected will sync when it reconnects)
	_ = s.SyncExitLimits(ctx, exitNodeID, maxConns)
	// Sync all attached Relay Nodes so Layer-1 overflow/cap takes effect immediately
	s.SyncRelaysForExit(ctx, exitNodeID)

	updated, _ := s.repo.GetNode(ctx, exitNodeID)
	return updated, http.StatusOK, nil
}

// AttachExitToRelay links an Exit Node to a Relay Node and syncs both sides immediately.
func (s *Service) AttachExitToRelay(ctx context.Context, relayNodeID, exitNodeID string) (*model.RelayAttachment, error) {
	att, err := s.repo.AttachExitToRelay(ctx, relayNodeID, exitNodeID)
	if err != nil {
		return nil, err
	}
	// Sync Relay allowlist BEFORE Exit dials so Relay accepts immediately!
	_ = s.SyncRelayPeers(ctx, relayNodeID)
	_ = s.SyncExitRelays(ctx, exitNodeID)
	return att, nil
}

// DetachExitFromRelay unlinks an Exit Node from a Relay Node and immediately terminates its relay tunnel.
func (s *Service) DetachExitFromRelay(ctx context.Context, relayNodeID, exitNodeID string) error {
	if err := s.repo.DetachExitFromRelay(ctx, relayNodeID, exitNodeID); err != nil {
		return err
	}
	_ = s.SyncRelayPeers(ctx, relayNodeID)
	_ = s.SyncExitRelays(ctx, exitNodeID)
	return nil
}

// ListRelayAttachmentsEnriched returns Relay <-> Exit attachments enriched with live QUIC/TCP tunnel status.
func (s *Service) ListRelayAttachmentsEnriched(ctx context.Context, relayNodeID, exitNodeID string) ([]model.RelayAttachment, error) {
	list, err := s.repo.ListRelayAttachments(ctx, relayNodeID, exitNodeID)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return []model.RelayAttachment{}, nil
	}

	// Collect unique online relay IDs and fetch live peer status once per relay
	liveByRelay := make(map[string]map[string]relaytunnel.ExitConnStatus)
	for _, a := range list {
		if _, seen := liveByRelay[a.RelayNodeID]; seen {
			continue
		}
		m := make(map[string]relaytunnel.ExitConnStatus)
		if s.broker.IsOnline(a.RelayNodeID) {
			var peers []relaytunnel.ExitConnStatus
			qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			_, qErr := s.CallNodeJSON(qCtx, a.RelayNodeID, http.MethodGet, "/agent/v1/relay/peers", nil, &peers)
			cancel()
			if qErr == nil {
				for _, p := range peers {
					m[p.ExitNodeID] = p
				}
			}
		}
		liveByRelay[a.RelayNodeID] = m
	}

	for i := range list {
		list[i].ExitOnline = s.broker.IsOnline(list[i].ExitNodeID)
		if st, ok := liveByRelay[list[i].RelayNodeID][list[i].ExitNodeID]; ok && st.Connected {
			list[i].Connected = true
			list[i].Transport = st.Transport
			list[i].LatencyMs = st.LatencyMs
			list[i].ActiveConns = st.ActiveConns
		}
	}
	return list, nil
}

// EnrichNodesWithRelayState populates live relay/exit attachment & tunnel indicators on HubNode objects for Web UI.
func (s *Service) EnrichNodesWithRelayState(ctx context.Context, nodes []model.HubNode) {
	for i := range nodes {
		if nodes[i].NodeKind == model.NodeKindRelay {
			nodes[i].RelayPublicAddr = normalizeRelayPublicAddr(nodes[i].RelayPublicAddr, "", nodes[i].IPv4Public, nodes[i].FQDN)
		}
	}
	atts, err := s.ListRelayAttachmentsEnriched(ctx, "", "")
	if err != nil || len(atts) == 0 {
		return
	}
	relayConnCount := make(map[string]int)
	exitAtt := make(map[string]model.RelayAttachment)
	for _, a := range atts {
		if a.Connected {
			relayConnCount[a.RelayNodeID]++
		}
		if prev, exists := exitAtt[a.ExitNodeID]; !exists || (!prev.Connected && a.Connected) {
			exitAtt[a.ExitNodeID] = a
		}
	}
	for i := range nodes {
		switch nodes[i].NodeKind {
		case model.NodeKindRelay:
			nodes[i].ConnectedExitCount = relayConnCount[nodes[i].ID]
		case model.NodeKindExit:
			if a, ok := exitAtt[nodes[i].ID]; ok {
				nodes[i].AttachedRelayID = a.RelayNodeID
				nodes[i].AttachedRelayName = a.RelayNodeName
				nodes[i].RelayConnected = a.Connected
				nodes[i].RelayTransport = a.Transport
				nodes[i].RelayLatencyMs = a.LatencyMs
			}
		}
	}
}

func normalizeHubRelayStrategy(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayStrategyPinned, model.RelayStrategyFailover, model.RelayStrategyRoundRobin,
		model.RelayStrategyLeastConns, model.RelayStrategyLowestLatency, model.RelayStrategyRandom:
		return strings.TrimSpace(s)
	default:
		return model.RelayStrategyPinned
	}
}

func normalizeHubRelayPoolScope(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayPoolExplicit, model.RelayPoolAllAttached, model.RelayPoolTag:
		return strings.TrimSpace(s)
	default:
		return model.RelayPoolExplicit
	}
}

func normalizeHubRelayFailback(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayFailbackAuto, model.RelayFailbackSticky:
		return strings.TrimSpace(s)
	default:
		return model.RelayFailbackAuto
	}
}

func normalizeHubRelayRotateMode(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayRotateIPv6ThenExit, model.RelayRotateSwitchExit, model.RelayRotateSameExitOnly:
		return strings.TrimSpace(s)
	default:
		return model.RelayRotateIPv6ThenExit
	}
}

type validatedRelayCreate struct {
	relayNode     *model.HubNode
	primaryExit   *model.HubNode
	exitNodeID    string
	strategy      string
	poolScope     string
	failbackMode  string
	rotateMode    string
	cleanPool     []string
	cleanTags     []string
	proto         string
	prefix        string
	sharedPass    string
	dynFamily     string
	dynV4Fallback bool
	totalCount    int
	req           model.CreateRelayProxyRequest
}

func (s *Service) validateRelayCreateRequest(ctx context.Context, relayNodeID, exitNodeID string, req model.CreateRelayProxyRequest) (*validatedRelayCreate, int, error) {
	if relayNodeID == "" {
		relayNodeID = strings.TrimSpace(req.RelayNodeID)
	}
	if exitNodeID == "" {
		exitNodeID = strings.TrimSpace(req.ExitNodeID)
	}
	if relayNodeID == "" {
		return nil, http.StatusBadRequest, errors.New("cần chọn Relay Node")
	}

	strategy := normalizeHubRelayStrategy(req.RelayStrategy)
	poolScope := normalizeHubRelayPoolScope(req.RelayPoolScope)
	failbackMode := normalizeHubRelayFailback(req.RelayFailbackMode)
	rotateMode := normalizeHubRelayRotateMode(req.RelayRotateMode)

	// Clean explicit pool & tag filter slices
	var cleanPool []string
	seenPool := map[string]bool{}
	for _, eid := range req.RelayExitPool {
		eid = strings.TrimSpace(eid)
		if eid != "" && !seenPool[eid] {
			seenPool[eid] = true
			cleanPool = append(cleanPool, eid)
		}
	}
	var cleanTags []string
	for _, t := range req.RelayTagFilter {
		if t = strings.TrimSpace(t); t != "" {
			cleanTags = append(cleanTags, t)
		}
	}

	if exitNodeID == "" && len(cleanPool) > 0 {
		exitNodeID = cleanPool[0]
	}

	relayNode, err := s.repo.GetNode(ctx, relayNodeID)
	if err != nil || relayNode == nil || relayNode.NodeKind != model.NodeKindRelay {
		return nil, http.StatusBadRequest, errors.New("Relay Node không hợp lệ")
	}
	if !s.broker.IsOnline(relayNodeID) {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("Relay Node %q đang offline", relayNode.Name)
	}

	if strategy == model.RelayStrategyPinned {
		if exitNodeID == "" {
			return nil, http.StatusBadRequest, errors.New("cần chọn NAT Exit Node cho chiến lược cố định (pinned)")
		}
	} else {
		if poolScope == model.RelayPoolExplicit && exitNodeID == "" && len(cleanPool) == 0 {
			return nil, http.StatusBadRequest, errors.New("cần chọn ít nhất 1 NAT Exit Node cho phạm vi explicit")
		}
		if poolScope == model.RelayPoolTag && len(cleanTags) == 0 {
			return nil, http.StatusBadRequest, errors.New("cần nhập ít nhất 1 tag khi chọn phạm vi lọc theo tag")
		}
	}

	// Ensure primary & all explicit pool Exit Nodes exist and are attached to relayNodeID
	attachSet := map[string]bool{}
	if exitNodeID != "" {
		attachSet[exitNodeID] = true
	}
	for _, eid := range cleanPool {
		attachSet[eid] = true
	}
	var primaryExit *model.HubNode
	for eid := range attachSet {
		en, err := s.repo.GetNode(ctx, eid)
		if err != nil || en == nil || en.NodeKind != model.NodeKindExit {
			return nil, http.StatusBadRequest, fmt.Errorf("NAT Exit Node %q không hợp lệ", eid)
		}
		if eid == exitNodeID {
			primaryExit = en
		}
		existingAtts, _ := s.repo.ListRelayAttachments(ctx, relayNodeID, eid)
		if len(existingAtts) == 0 {
			if _, err := s.AttachExitToRelay(ctx, relayNodeID, eid); err != nil {
				return nil, http.StatusBadRequest, err
			}
		}
	}

	if primaryExit != nil && strategy == model.RelayStrategyPinned && !s.broker.IsOnline(primaryExit.ID) {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("NAT Exit Node %q đang offline", primaryExit.Name)
	}

	count := req.Count
	if count <= 0 {
		count = 1
	}
	if count > 500 {
		return nil, http.StatusBadRequest, errors.New("tối đa 500 proxy mỗi lần tạo")
	}
	if req.Port > 0 && req.Port < 1024 {
		return nil, http.StatusBadRequest, errors.New("Relay Node không mở port thấp < 1024")
	}
	if _, _, err := model.ValidateProxyAccessPolicy(req.AuthMode, req.IPWhitelist, req.BandwidthLimitBytes, req.SpeedLimitKbps); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if relayNode.MaxProxies > 0 && relayNode.ProxyCount+count > relayNode.MaxProxies {
		avail := relayNode.MaxProxies - relayNode.ProxyCount
		if avail < 0 {
			avail = 0
		}
		return nil, http.StatusBadRequest, fmt.Errorf("Relay Node %q chỉ còn %d/%d slot trống trong quota, không đủ tạo %d proxy",
			relayNode.Name, avail, relayNode.MaxProxies, count)
	}

	proto := req.Protocol
	if proto == "" {
		proto = model.ProtoMixed
	}
	prefix := strings.TrimSpace(req.UsernamePrefix)
	if prefix == "" {
		prefix = strings.TrimSpace(req.Username)
	}
	if prefix == "" {
		prefix = "rx"
	}
	if err := auth.ValidateProxyUsername(prefix); err != nil {
		return nil, http.StatusBadRequest, err
	}
	sharedPass := req.SamePassword
	if sharedPass == "" {
		sharedPass = req.Password
	}
	if !req.RandomPassword && sharedPass != "" {
		if err := auth.ValidateProxyPassword(sharedPass); err != nil {
			return nil, http.StatusBadRequest, err
		}
	}
	if sharedPass == "" && !req.RandomPassword {
		sharedPass, _ = auth.RandomStrongPassword(14)
	}

	// Fallback egress family/fallback when creating pure dynamic-pool ports (no pre-allocated primary slot)
	dynFamily := model.FamilyIPv4
	dynV4Fallback := false
	switch strings.TrimSpace(req.EgressMode) {
	case "6":
		dynFamily = model.FamilyIPv6
		dynV4Fallback = false
	case "64":
		dynFamily = model.FamilyIPv6
		dynV4Fallback = true
	case "46":
		dynFamily = model.FamilyIPv4
		dynV4Fallback = true
	}

	return &validatedRelayCreate{
		relayNode:     relayNode,
		primaryExit:   primaryExit,
		exitNodeID:    exitNodeID,
		strategy:      strategy,
		poolScope:     poolScope,
		failbackMode:  failbackMode,
		rotateMode:    rotateMode,
		cleanPool:     cleanPool,
		cleanTags:     cleanTags,
		proto:         proto,
		prefix:        prefix,
		sharedPass:    sharedPass,
		dynFamily:     dynFamily,
		dynV4Fallback: dynV4Fallback,
		totalCount:    count,
		req:           req,
	}, http.StatusOK, nil
}

// createRelayProxiesChunk executes one bounded 2-step Saga chunk (Exit slot batch -> Relay port bind with durable rollback).
func (s *Service) createRelayProxiesChunk(ctx context.Context, v *validatedRelayCreate, chunkCount, itemOffset int) (*model.MutationResponse, int, error) {
	mu := s.getNodeMutex(v.relayNode.ID)
	mu.Lock()
	defer mu.Unlock()

	var (
		allocatedSlots []model.ExitSlot
		rollbackSlots  func()
	)

	// Step 1: Pre-allocate egress slots on primary Exit Node if specified & online (required for pinned;
	// optional for dynamic multi-exit pools where Dynamic Auto-Slot handles online backup/pool Exits).
	if v.primaryExit != nil {
		if v.strategy == model.RelayStrategyPinned && !s.broker.IsOnline(v.primaryExit.ID) {
			return nil, http.StatusServiceUnavailable, fmt.Errorf("NAT Exit Node %q đang offline", v.primaryExit.Name)
		}
		if s.broker.IsOnline(v.primaryExit.ID) {
			var slotResp model.CreateExitSlotsResponse
			code, err := s.CallNodeJSONWithTimeout(ctx, v.primaryExit.ID, http.MethodPost, "/agent/v1/exit/slots/bulk", model.CreateExitSlotsRequest{
				RelayNodeID:   v.relayNode.ID,
				Count:         chunkCount,
				EgressMode:    v.req.EgressMode,
				IPv6Mode:      v.req.IPv6Mode,
				SharedBase:    v.req.SharedBase,
				AutoRotateMin: v.req.AutoRotateMin,
			}, &slotResp, 60*time.Second)
			if err != nil {
				return nil, code, fmt.Errorf("cấp phát egress slot trên Exit Node %q thất bại: %w", v.primaryExit.Name, err)
			}
			if len(slotResp.Slots) == 0 {
				return nil, http.StatusInternalServerError, errors.New("Exit Node không trả về slot nào")
			}
			allocatedSlots = slotResp.Slots
			rollbackSlots = func() {
				ids := make([]string, 0, len(allocatedSlots))
				for _, sl := range allocatedSlots {
					ids = append(ids, sl.SlotID)
				}
				// Persist into exit_pending_cleanups first so slots never leak even if Exit disconnects mid-rollback.
				_ = s.repo.AddPendingExitCleanups(context.Background(), v.primaryExit.ID, ids)
				rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_ = s.FlushPendingExitCleanups(rbCtx, v.primaryExit.ID)
			}
		}
	}

	// Step 2: Prepare Relay bind specs & bind ports (>= 1024) on Relay Node
	specs := make([]model.RelayProxyBindSpec, 0, chunkCount)
	for i := 0; i < chunkCount; i++ {
		idx := itemOffset + i
		pNum := 0
		if v.req.Port > 0 && v.totalCount == 1 {
			pNum = v.req.Port
		} else if v.req.Port > 0 {
			pNum = v.req.Port + idx
		}
		user := v.prefix
		if v.totalCount > 1 || (v.req.Username == "" && v.req.UsernamePrefix != "") {
			user = fmt.Sprintf("%s%d", v.prefix, idx+1)
		}
		pass := v.sharedPass
		if v.req.RandomPassword || pass == "" {
			pass, _ = auth.RandomStrongPassword(14)
		}

		sp := model.RelayProxyBindSpec{
			Port:              pNum,
			Protocol:          v.proto,
			Username:          user,
			Password:          pass,
			RelayExitNodeID:   v.exitNodeID,
			EgressFamily:      v.dynFamily,
			IPv4Fallback:      v.dynV4Fallback,
			SharedBase:        v.req.SharedBase,
			AutoRotateMin:     v.req.AutoRotateMin,
			Generation:        1,
			Note:              v.req.Note,
			RelayStrategy:     v.strategy,
			RelayPoolScope:    v.poolScope,
			RelayExitPool:       v.cleanPool,
			RelayTagFilter:      v.cleanTags,
			RelayFailbackMode:   v.failbackMode,
			RelayRotateMode:     v.rotateMode,
			ExpiresAt:           v.req.ExpiresAt,
			BandwidthLimitBytes: v.req.BandwidthLimitBytes,
			SpeedLimitKbps:      v.req.SpeedLimitKbps,
			IPWhitelist:         append([]string(nil), v.req.IPWhitelist...),
			AuthMode:            v.req.AuthMode,
		}
		if i < len(allocatedSlots) {
			sl := allocatedSlots[i]
			sp.RelayExitSlotID = sl.SlotID
			sp.EgressIP = sl.EgressIP
			sp.EgressFamily = sl.EgressFamily
			sp.IPv4Fallback = sl.IPv4Fallback
			sp.SharedBase = sl.SharedBase
			sp.AutoRotateMin = sl.AutoRotateMin
			sp.Generation = sl.Generation
		}
		specs = append(specs, sp)
	}

	var mut model.MutationResponse
	code, err := s.CallNodeJSONWithTimeout(ctx, v.relayNode.ID, http.MethodPost, "/agent/v1/relay/proxies/bulk", specs, &mut, 60*time.Second)
	if err != nil {
		if rollbackSlots != nil {
			rollbackSlots()
		}
		return nil, code, fmt.Errorf("mở port trên Relay Node %q thất bại (đã rollback Exit Node): %w", v.relayNode.Name, err)
	}

	// Step 3: Record assigned Relay ports back onto Exit Node slots & wait for Hub mirror sync
	if v.primaryExit != nil && len(allocatedSlots) > 0 {
		bindings := make(map[string]int, len(mut.Proxies))
		for _, p := range mut.Proxies {
			if p != nil && p.RelayExitSlotID != "" {
				bindings[p.RelayExitSlotID] = p.Port
			}
		}
		if len(bindings) > 0 {
			go func(eid string) {
				bCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
				defer cancel()
				_, _ = s.CallNodeJSONWithTimeout(bCtx, eid, http.MethodPost, "/agent/v1/exit/slots/bind-ports", bindings, nil, 15*time.Second)
			}(v.primaryExit.ID)
		}
	}

	if mut.Rev > 0 {
		_ = s.WaitForAppliedRev(ctx, v.relayNode.ID, mut.Rev)
	}
	return &mut, http.StatusCreated, nil
}

// CreateRelayProxies executes the 2-step Saga (Exit slot allocation -> Relay port bind with automatic rollback)
// to expose 1 or N proxies on relayNodeID backed by 1 or multiple NAT Exit Nodes according to relay_strategy.
func (s *Service) CreateRelayProxies(ctx context.Context, relayNodeID, exitNodeID string, req model.CreateRelayProxyRequest) (*model.MutationResponse, int, error) {
	v, code, err := s.validateRelayCreateRequest(ctx, relayNodeID, exitNodeID, req)
	if err != nil {
		return nil, code, err
	}
	return s.createRelayProxiesChunk(ctx, v, v.totalCount, 0)
}

type relayRotationPlan struct {
	byExitIPv6      map[string][]model.HubMirrorProxy
	switchExitPorts []int
	nodeByID        map[string]model.HubNode
	ipv6SlotCount   int
	totalTargets    int
}

func (s *Service) planRelayRotation(ctx context.Context, relayNodeID string, req model.RotateRequest) (*relayRotationPlan, error) {
	list, err := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{NodeIDs: []string{relayNodeID}})
	if err != nil {
		return nil, err
	}
	list = s.EnrichProxies(list)

	nodes, _ := s.repo.ListNodes(ctx)
	nodeByID := make(map[string]model.HubNode, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}

	portSet := make(map[int]bool, len(req.Ports))
	for _, p := range req.Ports {
		portSet[p] = true
	}

	plan := &relayRotationPlan{
		byExitIPv6: make(map[string][]model.HubMirrorProxy),
		nodeByID:   nodeByID,
	}

	for _, m := range list {
		if m.Backend != model.BackendRelay {
			continue
		}
		if !req.All && !portSet[m.Port] {
			continue
		}
		strategy := normalizeHubRelayStrategy(m.RelayStrategy)
		rotMode := normalizeHubRelayRotateMode(m.RelayRotateMode)

		if strategy != model.RelayStrategyPinned && rotMode == model.RelayRotateSwitchExit {
			plan.switchExitPorts = append(plan.switchExitPorts, m.Port)
			continue
		}

		canRotatePrimaryIPv6 := m.RelayExitNodeID != "" &&
			m.RelayExitSlotID != "" &&
			m.EgressFamily == model.FamilyIPv6 &&
			!m.SharedBase &&
			s.broker.IsOnline(m.RelayExitNodeID)
		if canRotatePrimaryIPv6 {
			if en, ok := nodeByID[m.RelayExitNodeID]; ok && !en.IPv6MultiReady {
				canRotatePrimaryIPv6 = false
			}
			// If port is currently failed over onto a different Exit, switching Exit is preferred under ipv6_then_exit
			if rotMode == model.RelayRotateIPv6ThenExit && m.ActiveExitNodeID != "" && m.ActiveExitNodeID != m.RelayExitNodeID {
				canRotatePrimaryIPv6 = false
			}
		}

		if strategy != model.RelayStrategyPinned && rotMode == model.RelayRotateIPv6ThenExit && !canRotatePrimaryIPv6 {
			plan.switchExitPorts = append(plan.switchExitPorts, m.Port)
			continue
		}

		if m.RelayExitNodeID != "" && m.RelayExitSlotID != "" {
			plan.byExitIPv6[m.RelayExitNodeID] = append(plan.byExitIPv6[m.RelayExitNodeID], m)
			plan.ipv6SlotCount++
		} else if strategy != model.RelayStrategyPinned {
			plan.switchExitPorts = append(plan.switchExitPorts, m.Port)
		}
	}
	plan.totalTargets = plan.ipv6SlotCount + len(plan.switchExitPorts)
	return plan, nil
}

// RotateRelayPorts rotates Relay ports according to each port's relay_rotate_mode:
// - switch_exit: switches active Exit Node to the next online Exit in pool on the Relay Node
// - ipv6_then_exit: rotates IPv6 on active multi-IPv6 Exit if eligible, otherwise switches to next online Exit
// - same_exit_only: rotates IPv6 on the primary Exit slot only
func (s *Service) RotateRelayPorts(ctx context.Context, relayNodeID string, req model.RotateRequest) (*model.RotateResponse, int, error) {
	plan, err := s.planRelayRotation(ctx, relayNodeID, req)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if plan.totalTargets == 0 {
		return &model.RotateResponse{Results: []model.RotateResult{}}, http.StatusOK, nil
	}

	var allResults []model.RotateResult
	var syncItems []model.RelayExitSlotSync
	switchExitPorts := append([]int(nil), plan.switchExitPorts...)

	for exitID, items := range plan.byExitIPv6 {
		slotToItem := make(map[string]model.HubMirrorProxy, len(items))
		slotIDs := make([]string, 0, len(items))
		for _, it := range items {
			slotIDs = append(slotIDs, it.RelayExitSlotID)
			slotToItem[it.RelayExitSlotID] = it
		}
		var resp struct {
			Results []model.ExitSlotRotateResult `json:"results"`
		}
		_, callErr := s.CallNodeJSONWithTimeout(ctx, exitID, http.MethodPost, "/agent/v1/exit/slots/rotate", model.ExitSlotRotateRequest{
			SlotIDs: slotIDs,
			Force:   req.Force,
			Reason:  req.Reason,
		}, &resp, 60*time.Second)
		if callErr != nil {
			for _, it := range items {
				if normalizeHubRelayStrategy(it.RelayStrategy) != model.RelayStrategyPinned &&
					normalizeHubRelayRotateMode(it.RelayRotateMode) == model.RelayRotateIPv6ThenExit {
					switchExitPorts = append(switchExitPorts, it.Port)
					continue
				}
				allResults = append(allResults, model.RotateResult{
					Port:  it.Port,
					OldIP: it.EgressIP,
					Error: fmt.Sprintf("Exit Node offline hoặc lỗi xoay: %v", callErr),
				})
			}
			continue
		}
		for _, r := range resp.Results {
			it := slotToItem[r.SlotID]
			if r.Error != "" && normalizeHubRelayStrategy(it.RelayStrategy) != model.RelayStrategyPinned &&
				normalizeHubRelayRotateMode(it.RelayRotateMode) == model.RelayRotateIPv6ThenExit {
				switchExitPorts = append(switchExitPorts, it.Port)
				continue
			}
			allResults = append(allResults, model.RotateResult{
				Port:       it.Port,
				OldIP:      r.OldIP,
				NewIP:      r.NewIP,
				Generation: r.Generation,
				Error:      r.Error,
			})
			if r.Error == "" && r.NewIP != "" {
				syncItems = append(syncItems, model.RelayExitSlotSync{
					SlotID:      r.SlotID,
					RelayNodeID: relayNodeID,
					RelayPort:   it.Port,
					EgressIP:    r.NewIP,
					Generation:  r.Generation,
				})
			}
		}
	}

	if len(switchExitPorts) > 0 {
		var swResp struct {
			Results []model.RelaySwitchExitResult `json:"results"`
		}
		_, swErr := s.CallNodeJSONWithTimeout(ctx, relayNodeID, http.MethodPost, "/agent/v1/relay/proxies/switch-exit", map[string]any{
			"ports": switchExitPorts,
		}, &swResp, 60*time.Second)
		if swErr != nil {
			for _, p := range switchExitPorts {
				allResults = append(allResults, model.RotateResult{
					Port:  p,
					Error: fmt.Sprintf("chuyển Exit Node trên Relay thất bại: %v", swErr),
				})
			}
		} else {
			for _, sr := range swResp.Results {
				oldLabel := sr.OldExitNodeID
				if n, ok := plan.nodeByID[sr.OldExitNodeID]; ok && n.Name != "" {
					oldLabel = "exit:" + n.Name
				}
				newLabel := sr.NewExitNodeID
				if sr.NewExitName != "" {
					newLabel = "exit:" + sr.NewExitName
				} else if n, ok := plan.nodeByID[sr.NewExitNodeID]; ok && n.Name != "" {
					newLabel = "exit:" + n.Name
				}
				allResults = append(allResults, model.RotateResult{
					Port:       sr.Port,
					OldIP:      oldLabel,
					NewIP:      newLabel,
					Generation: sr.Generation,
					Error:      sr.Error,
				})
			}
		}
	}

	var lastRev int64
	if len(syncItems) > 0 {
		_ = s.repo.UpdateMirrorSlotEgress(ctx, syncItems)
		var syncResp struct {
			Rev int64 `json:"rev"`
		}
		if _, err := s.CallNodeJSONWithTimeout(ctx, relayNodeID, http.MethodPost, "/agent/v1/relay/slots/sync", syncItems, &syncResp, 60*time.Second); err == nil && syncResp.Rev > 0 {
			lastRev = syncResp.Rev
			_ = s.WaitForAppliedRev(ctx, relayNodeID, syncResp.Rev)
		}
	}
	return &model.RotateResponse{Rev: lastRev, Results: allResults}, http.StatusOK, nil
}

// DeleteRelayPorts deletes listener ports on relayNodeID AND durably schedules cleanup of their corresponding
// IPv6 slots on Exit Node(s). Small cleanups (<=20 slots) flush inline immediately; larger batches flush
// asynchronously in chunks of 100 so HTTP handlers never stall on slow or offline Exit Nodes.
func (s *Service) DeleteRelayPorts(ctx context.Context, relayNodeID string, ports []int) (*model.MutationResponse, int, error) {
	list, _ := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{NodeIDs: []string{relayNodeID}})
	portSet := make(map[int]bool, len(ports))
	for _, p := range ports {
		portSet[p] = true
	}
	slotsByExit := make(map[string][]string)
	for _, m := range list {
		if portSet[m.Port] && m.RelayExitNodeID != "" && m.RelayExitSlotID != "" {
			slotsByExit[m.RelayExitNodeID] = append(slotsByExit[m.RelayExitNodeID], m.RelayExitSlotID)
		}
	}

	var mut model.MutationResponse
	code, err := s.CallNodeJSONWithTimeout(ctx, relayNodeID, http.MethodPost, "/agent/v1/proxies/delete-batch", map[string]any{"ports": ports}, &mut, 60*time.Second)
	if err != nil {
		return nil, code, err
	}
	if mut.Rev > 0 {
		_ = s.WaitForAppliedRev(ctx, relayNodeID, mut.Rev)
	}

	for exitID, slotIDs := range slotsByExit {
		// Always persist to exit_pending_cleanups first so slots are never leaked on crash/disconnect.
		_ = s.repo.AddPendingExitCleanups(context.Background(), exitID, slotIDs)
		if !s.broker.IsOnline(exitID) {
			continue
		}
		if len(slotIDs) <= 20 {
			fCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = s.FlushPendingExitCleanups(fCtx, exitID)
			cancel()
		} else {
			s.triggerExitPendingCleanup(exitID)
		}
	}
	return &mut, http.StatusOK, nil
}

// HandleExitSlotSyncPush processes Exit Node -> Hub notifications when Exit auto-rotates or rebinds a changed ISP /64 prefix.
func (s *Service) HandleExitSlotSyncPush(ctx context.Context, exitNodeID string, updates []model.RelayExitSlotSync) {
	if len(updates) == 0 {
		return
	}
	_ = s.repo.UpdateMirrorSlotEgress(ctx, updates)
	byRelay := make(map[string][]model.RelayExitSlotSync)
	for _, u := range updates {
		if u.RelayNodeID != "" {
			byRelay[u.RelayNodeID] = append(byRelay[u.RelayNodeID], u)
		}
	}
	for relayID, list := range byRelay {
		if s.broker.IsOnline(relayID) {
			go func(rid string, items []model.RelayExitSlotSync) {
				pCtx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
				defer cancel()
				_, _ = s.CallNodeJSONWithTimeout(pCtx, rid, http.MethodPost, "/agent/v1/relay/slots/sync", items, nil, 30*time.Second)
			}(relayID, list)
		}
	}
}

// ListProxiesForExitNode returns all Relay proxies that can route through exitNode:
// primary Exit (relay_exit_node_id), explicit pool (relay_exit_pool), all_attached on an attached Relay,
// or tag-filtered pools matching exitNode.Tags on an attached Relay.
func (s *Service) ListProxiesForExitNode(ctx context.Context, exitNode *model.HubNode, qf db.ProxyQueryFilter) ([]model.HubMirrorProxy, error) {
	if exitNode == nil {
		return []model.HubMirrorProxy{}, nil
	}
	atts, err := s.repo.ListRelayAttachments(ctx, "", exitNode.ID)
	if err != nil {
		return nil, err
	}
	attachedRelays := make(map[string]bool, len(atts))
	for _, a := range atts {
		attachedRelays[a.RelayNodeID] = true
	}

	exitTags := make(map[string]struct{}, len(exitNode.Tags))
	for _, t := range exitNode.Tags {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			exitTags[t] = struct{}{}
		}
	}

	qf.NodeIDs = nil
	qf.RelayExitNodeID = ""
	qf.Backend = model.BackendRelay
	allRelayProxies, err := s.repo.QueryFleetProxies(ctx, qf)
	if err != nil {
		return nil, err
	}

	out := make([]model.HubMirrorProxy, 0, len(allRelayProxies))
	for _, m := range allRelayProxies {
		if m.RelayExitNodeID == exitNode.ID {
			out = append(out, m)
			continue
		}
		strategy := normalizeHubRelayStrategy(m.RelayStrategy)
		if strategy == model.RelayStrategyPinned {
			continue
		}
		scope := normalizeHubRelayPoolScope(m.RelayPoolScope)
		switch scope {
		case model.RelayPoolAllAttached:
			if attachedRelays[m.NodeID] {
				out = append(out, m)
			}
		case model.RelayPoolTag:
			if !attachedRelays[m.NodeID] || len(exitTags) == 0 {
				continue
			}
			matched := false
			for _, ft := range m.RelayTagFilter {
				if _, ok := exitTags[strings.ToLower(strings.TrimSpace(ft))]; ok {
					matched = true
					break
				}
			}
			if matched {
				out = append(out, m)
			}
		default: // explicit
			if containsStr(m.RelayExitPool, exitNode.ID) {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// ProbeExitCapabilities triggers an on-demand ProbeIPv6Multi check on a NAT Exit Node and persists the result.
func (s *Service) ProbeExitCapabilities(ctx context.Context, exitNodeID string) (*netmgr.ExitCapabilities, int, error) {
	node, err := s.repo.GetNode(ctx, exitNodeID)
	if err != nil || node == nil || node.NodeKind != model.NodeKindExit {
		return nil, http.StatusBadRequest, errors.New("không tìm thấy NAT Exit Node")
	}
	var caps netmgr.ExitCapabilities
	code, err := s.CallNodeJSON(ctx, exitNodeID, http.MethodPost, "/agent/v1/exit/probe", nil, &caps)
	if err != nil {
		return nil, code, err
	}
	_ = s.repo.UpdateNodeExitCapabilities(ctx, exitNodeID, caps.OS, caps.Arch, caps.IPv6Subnet, caps.IPv6Base,
		caps.IPv4Ready, caps.IPv6BaseReady, caps.IPv6MultiReady, caps.IPv6MultiReason)
	go s.SyncRelaysForExit(context.Background(), exitNodeID)
	return &caps, http.StatusOK, nil
}
