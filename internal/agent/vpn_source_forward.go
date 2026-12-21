package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"v6node/internal/model"
	"v6node/internal/proxyengine"
	"v6node/internal/vpnbackend/providers/microwarp"
	"v6node/internal/vpnbackend/providers/warp"
)

// SwitchProxySource live-switches an existing VPN proxy port to another VPN lease,
// provider (Hub Lease / Auto-WARP / Local MicroWARP), or location while keeping
// its exact host:port, protocol, username:password, and Quick Rotate Link intact.
func (s *VPNService) SwitchProxySource(ctx context.Context, port int, req model.SwitchVPNSourceRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("không tìm thấy proxy trên port %d", port)
	}
	if p.Backend != "" && p.Backend != model.BackendVPN {
		return nil, fmt.Errorf("port %d không phải VPN proxy", port)
	}

	isAutoWARP := req.AutoWARP || strings.EqualFold(strings.TrimSpace(req.LeaseID), model.AutoWARPLeaseSentinel)
	isLocalMicroWARP := req.LocalMicroWARP || strings.EqualFold(strings.TrimSpace(req.LeaseID), model.LocalMicroWARPLeaseSentinel)
	if isAutoWARP && isLocalMicroWARP {
		return nil, errors.New("không thể bật đồng thời auto_warp và local_microwarp")
	}

	// If neither auto_warp, local_microwarp, nor lease_id is specified, keep the port's current lease
	// (supports pure live Location / Server switch via the same unified endpoint).
	targetLeaseID := strings.TrimSpace(req.LeaseID)
	if !isAutoWARP && !isLocalMicroWARP && targetLeaseID == "" {
		targetLeaseID = p.VPNLeaseID
		if strings.HasPrefix(targetLeaseID, model.AutoWARPLeasePrefix) {
			isAutoWARP = true
		} else if strings.HasPrefix(targetLeaseID, model.LocalMicroWARPLeasePrefix) &&
			(strings.TrimSpace(req.MicroWARPSocksAddr) != "" || strings.TrimSpace(req.MicroWARPUsername) != "" || strings.TrimSpace(req.MicroWARPPassword) != "") {
			isLocalMicroWARP = true
		}
	}

	clearForward := true
	if req.ClearForward != nil {
		clearForward = *req.ClearForward
	}

	existing, err := s.repo.ListProxies(ctx)
	if err != nil {
		return nil, err
	}

	var (
		newLeaseID    string
		newProvider   string
		newLocKey     string
		newServerIP   string
		localToUpsert *model.VPNAccountLease
	)

	switch {
	case isAutoWARP:
		rawEp := strings.TrimSpace(req.WARPEndpoint)
		if rawEp == "" {
			rawEp = strings.TrimSpace(req.ServerIP)
		}
		var autoWARPEp string
		if rawEp != "" {
			autoWARPEp, err = warp.NormalizeEndpoint(rawEp)
			if err != nil {
				return nil, err
			}
			if h, _, serr := net.SplitHostPort(autoWARPEp); serr == nil {
				if ip, perr := netip.ParseAddr(h); perr == nil && s.ssrf != nil {
					if cerr := s.ssrf.CheckAddr(ip.Unmap(), 2408); cerr != nil {
						return nil, fmt.Errorf("warp_endpoint %q bị chặn bởi chính sách SSRF: %w", autoWARPEp, cerr)
					}
				}
			}
		}
		newLeaseID = fmt.Sprintf("%s%d", model.AutoWARPLeasePrefix, port)
		newProvider = model.VPNProviderWARP
		newLocKey = fmt.Sprintf("warp:%s", newLeaseID)
		meta := map[string]string{"mode": "auto-warp"}
		if autoWARPEp != "" {
			meta["custom_endpoint"] = autoWARPEp
		}
		existingSecret := ""
		if curLease, _ := s.repo.GetVPNLease(ctx, newLeaseID); curLease != nil && curLease.Owner == "node" {
			existingSecret = curLease.DerivedSecretJSON
		}
		ll := model.VPNAccountLease{
			ID:                newLeaseID,
			AccountID:         newLeaseID,
			AccountName:       fmt.Sprintf("WARP Auto :%d", port),
			Provider:          model.VPNProviderWARP,
			SeatBudget:        2,
			PartitionIndex:    0,
			PartitionTotal:    1,
			Owner:             "node",
			Meta:              meta,
			DerivedSecretJSON: existingSecret,
		}
		localToUpsert = &ll
		if autoWARPEp != "" {
			newServerIP = autoWARPEp
		} else {
			usedWARP := make(map[string]bool)
			for _, op := range existing {
				if op.Port != port && op.Enabled && op.ForwardTarget == nil && op.VPNProvider == model.VPNProviderWARP && op.VPNServerIP != "" {
					usedWARP[op.VPNServerIP] = true
				}
			}
			if picked, pickErr := s.pickServerForLease(ctx, ll, newLocKey, usedWARP); pickErr == nil && picked != "" {
				newServerIP = picked
			} else {
				newServerIP = warp.DefaultAnycastEndpoints[port%len(warp.DefaultAnycastEndpoints)]
			}
		}

	case isLocalMicroWARP:
		socksAddr := strings.TrimSpace(req.MicroWARPSocksAddr)
		if socksAddr == "" {
			socksAddr = strings.TrimSpace(req.ServerIP)
		}
		mwProto := strings.TrimSpace(req.MicroWARPProtocol)
		if mwProto == "" {
			mwProto = "masque"
		}
		mwSec, verr := microwarp.Validate(socksAddr, req.MicroWARPUsername, req.MicroWARPPassword, mwProto, "CF", "MicroWARP Sidecar")
		if verr != nil {
			return nil, verr
		}
		secBytes, merr := json.Marshal(mwSec)
		if merr != nil {
			return nil, merr
		}
		newLeaseID = fmt.Sprintf("%s%d", model.LocalMicroWARPLeasePrefix, port)
		newProvider = model.VPNProviderMicroWARP
		newLocKey = fmt.Sprintf("microwarp:%s", newLeaseID)
		newServerIP = mwSec.SocksAddr
		ll := model.VPNAccountLease{
			ID:                newLeaseID,
			AccountID:         newLeaseID,
			AccountName:       fmt.Sprintf("MicroWARP %s", mwSec.SocksAddr),
			Provider:          model.VPNProviderMicroWARP,
			SeatBudget:        2,
			PartitionIndex:    0,
			PartitionTotal:    1,
			Owner:             "node",
			Meta:              map[string]string{"mode": "local-microwarp", "protocol": mwSec.Protocol, "socks_addr": mwSec.SocksAddr},
			DerivedSecretJSON: string(secBytes),
		}
		localToUpsert = &ll

	default:
		if targetLeaseID == "" {
			return nil, errors.New("lease_id là bắt buộc (hoặc chọn auto_warp / local_microwarp)")
		}
		lease, lerr := s.repo.GetVPNLease(ctx, targetLeaseID)
		if lerr != nil {
			return nil, lerr
		}
		if lease == nil {
			return nil, fmt.Errorf("không tìm thấy VPN lease %q trên node", targetLeaseID)
		}
		if lease.Provider != model.VPNProviderWARP && lease.Provider != model.VPNProviderMicroWARP {
			if err := s.ensureSingBoxReady(ctx); err != nil {
				return nil, err
			}
		}
		// Enforce seat_budget excluding this port and excluding any ports currently in Forward mode.
		usedSeats := 0
		usedServers := make(map[string]bool)
		for _, op := range existing {
			if op.Port == port || !op.Enabled || op.ForwardTarget != nil {
				continue
			}
			if op.VPNLeaseID == lease.ID {
				usedSeats++
				if op.VPNServerIP != "" {
					usedServers[op.VPNServerIP] = true
				}
			}
		}
		// Only enforce seat limit if port will actively consume a VPN seat (enabled & not remaining in forward mode).
		willConsumeSeat := p.Enabled && (p.ForwardTarget == nil || clearForward)
		if willConsumeSeat && usedSeats >= lease.SeatBudget {
			return nil, fmt.Errorf("vượt quá seat_budget của lease (%d/%d slot đang dùng)", usedSeats, lease.SeatBudget)
		}

		locKey := strings.TrimSpace(req.LocationKey)
		if locKey == "" {
			switch lease.Provider {
			case model.VPNProviderFile:
				locKey = fmt.Sprintf("file:%s", lease.AccountID)
			case model.VPNProviderWARP:
				locKey = fmt.Sprintf("warp:%s", lease.AccountID)
			case model.VPNProviderMicroWARP:
				locKey = fmt.Sprintf("microwarp:%s", lease.AccountID)
			default:
				if lease.ID == p.VPNLeaseID && p.VPNLocation != "" {
					locKey = p.VPNLocation
				}
			}
		}
		if locKey == "" {
			return nil, errors.New("location_key là bắt buộc khi đổi sang nguồn VPN này")
		}
		if lease.Provider != model.VPNProviderFile && lease.Provider != model.VPNProviderWARP && lease.Provider != model.VPNProviderMicroWARP {
			locs, err := s.ListLocationsForLease(ctx, lease.ID)
			if err != nil {
				return nil, err
			}
			valid := false
			for _, l := range locs {
				if l.Key == locKey {
					valid = true
					break
				}
			}
			if !valid {
				return nil, fmt.Errorf("vị trí Geo %q không tồn tại trên lease VPN %q", locKey, lease.ID)
			}
		}

		srvIP := ""
		if cand := strings.TrimSpace(req.ServerIP); cand != "" {
			if err := s.validateServerIPForLease(ctx, *lease, locKey, cand); err != nil {
				return nil, err
			}
			srvIP = cand
		} else {
			picked, pickErr := s.pickServerForLease(ctx, *lease, locKey, usedServers)
			if pickErr != nil {
				return nil, pickErr
			}
			srvIP = picked
		}
		newLeaseID = lease.ID
		newProvider = lease.Provider
		newLocKey = locKey
		newServerIP = srvIP
	}

	// Validate optional rotation scope/pool updates before committing any changes.
	if req.VPNRotateScope != nil {
		if strings.TrimSpace(*req.VPNRotateScope) == "" {
			p.VPNRotateScope = ""
		} else {
			sc, serr := normalizeVPNRotateScope(*req.VPNRotateScope)
			if serr != nil {
				return nil, serr
			}
			p.VPNRotateScope = sc
		}
	}
	if req.VPNRotatePool != nil {
		p.VPNRotatePool = sanitizeLocationPool(req.VPNRotatePool)
	}
	providerChanged := p.VPNProvider != newProvider
	if providerChanged && req.VPNRotateScope == nil && req.VPNRotatePool == nil {
		// Prevent stale location keys from an old provider breaking future pool rotations.
		if p.VPNRotateScope == model.VPNRotatePool || len(p.VPNRotatePool) > 0 {
			p.VPNRotateScope = ""
			p.VPNRotatePool = nil
		}
	}
	if p.VPNRotateScope == model.VPNRotatePool && len(p.VPNRotatePool) == 0 {
		if newLocKey != "" {
			p.VPNRotatePool = []string{newLocKey}
		} else {
			return nil, errors.New("chiến lược xoay theo danh sách (pool) cần ít nhất 1 vị trí Geo")
		}
	}

	// Persist local lease first (if switching to auto-warp / local-microwarp) so supervisor can load it immediately.
	if localToUpsert != nil {
		if err := s.repo.UpsertLocalVPNLease(ctx, *localToUpsert); err != nil {
			return nil, fmt.Errorf("lưu local VPN lease thất bại: %w", err)
		}
	}

	oldLeaseID := p.VPNLeaseID
	wasForwarding := p.ForwardTarget != nil
	if wasForwarding && clearForward {
		if err := s.repo.DeletePortForwardOverride(ctx, port); err != nil {
			return nil, err
		}
		p.ForwardTarget = nil
		p.EgressIP = ""
	}

	p.VPNLeaseID = newLeaseID
	p.VPNProvider = newProvider
	p.VPNLocation = newLocKey
	p.VPNServerIP = newServerIP

	// Check whether we can do zero-downtime Blue/Green make-before-break right now.
	s.rtMu.Lock()
	rt := s.runtimes[port]
	hasLiveVPNSlot := !wasForwarding && rt != nil && rt.slot != nil && rt.state == model.VPNStateOnline
	s.rtMu.Unlock()

	if !hasLiveVPNSlot {
		if p.Generation <= 0 {
			p.Generation = 1
		}
		p.Generation++
	}

	rev, err := s.repo.UpsertProxy(ctx, *p)
	if err != nil {
		return nil, err
	}

	// Clean up old node-owned local lease if switching away from it.
	if oldLeaseID != "" && oldLeaseID != newLeaseID &&
		(strings.HasPrefix(oldLeaseID, model.AutoWARPLeasePrefix) || strings.HasPrefix(oldLeaseID, model.LocalMicroWARPLeasePrefix)) {
		_ = s.repo.DeleteLocalVPNLease(ctx, oldLeaseID)
	}

	if !p.Enabled {
		s.stopPortRuntime(port, true, model.VPNStateStopped, "")
	} else if p.ForwardTarget != nil {
		// Caller kept Forward active while updating underlying VPN source for future revert.
	} else if hasLiveVPNSlot {
		// Make-before-break Blue/Green swap via rotateOnePort (falls back to Stop-then-Start automatically if RAM/seat tight).
		s.wg.Add(1)
		go func(targetPort int) {
			defer s.wg.Done()
			s.rotateOnePort(s.ctx, targetPort, p.ID, false, "source-switch")
		}(port)
	} else {
		s.stopPortRuntime(port, true, model.VPNStateQueued, "")
		_ = s.engine.UpsertProxyWithUpstream(*p, nil)
		s.launchPortSupervisor(*p)
	}

	s.notifyHubOutbox()
	go s.pushVPNStats(context.Background(), true)

	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxy:   p,
	}, nil
}

// SetProxyForward temporarily routes a VPN proxy port through an upstream SOCKS5 or HTTP CONNECT proxy
// (either another proxy in the Fleet Mirror or a custom external proxy), stopping sing-box/WARP immediately
// to free RAM & 1 VPN seat while preserving the port's underlying VPN config for manual or TTL auto-revert.
func (s *VPNService) SetProxyForward(ctx context.Context, port int, req model.AgentSetForwardRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("không tìm thấy proxy trên port %d", port)
	}
	if p.Backend != "" && p.Backend != model.BackendVPN {
		return nil, fmt.Errorf("port %d không phải VPN proxy", port)
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "fleet" && kind != "custom" {
		return nil, fmt.Errorf("loại forward không hợp lệ %q (chỉ hỗ trợ fleet hoặc custom)", req.Kind)
	}
	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = "socks5"
	}
	if scheme != "socks5" && scheme != "http" {
		return nil, fmt.Errorf("scheme upstream không hợp lệ %q (chỉ hỗ trợ socks5 hoặc http)", req.Scheme)
	}

	addr := strings.TrimSpace(req.Addr)
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return nil, fmt.Errorf("địa chỉ upstream không hợp lệ %q (cần dạng host:port)", addr)
	}
	uPort, err := strconv.Atoi(portStr)
	if err != nil || uPort < 1 || uPort > 65535 {
		return nil, fmt.Errorf("cổng upstream không hợp lệ trong %q", addr)
	}
	if strings.ContainsAny(host, "\r\n \t") {
		return nil, errors.New("host upstream chứa ký tự không hợp lệ")
	}

	// Defense-in-depth self-loop protection on the VPN Node itself.
	if uPort == port {
		if strings.EqualFold(host, "localhost") {
			return nil, fmt.Errorf("không thể forward port %d về chính cổng của nó", port)
		}
		if ip, perr := netip.ParseAddr(host); perr == nil {
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsUnspecified() || s.isNodeOwnIP(ip.String()) {
				return nil, fmt.Errorf("không thể forward port %d về chính cổng của nó", port)
			}
		}
	}

	// Defense-in-depth SSRF protection when AllowLoopback is false (all custom upstreams & remote fleet proxies).
	if !req.AllowLoopback {
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
			return nil, fmt.Errorf("địa chỉ upstream %q bị chặn bởi chính sách SSRF", addr)
		}
		if ip, perr := netip.ParseAddr(host); perr == nil && s.ssrf != nil {
			if cerr := s.ssrf.CheckAddr(ip.Unmap(), uPort); cerr != nil {
				return nil, fmt.Errorf("địa chỉ upstream %q bị chặn bởi chính sách SSRF: %w", addr, cerr)
			}
		}
	}

	var expPtr *time.Time
	if req.ExpiresAt != nil && !req.ExpiresAt.IsZero() {
		exp := req.ExpiresAt.UTC()
		if !exp.After(time.Now().UTC()) {
			return nil, errors.New("thời điểm tự quay về VPN gốc (expires_at) phải lớn hơn hiện tại")
		}
		expPtr = &exp
	}

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = addr
	}

	now := time.Now().UTC()
	ov := model.PortForwardOverride{
		Port:          port,
		Kind:          kind,
		Label:         label,
		TargetNodeID:  strings.TrimSpace(req.TargetNodeID),
		TargetPort:    req.TargetPort,
		Scheme:        scheme,
		Addr:          addr,
		Username:      req.Username,
		Password:      req.Password,
		AllowLoopback: req.AllowLoopback,
		ExpiresAt:     expPtr,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if err := s.repo.UpsertPortForwardOverride(ctx, ov); err != nil {
		return nil, fmt.Errorf("lưu cấu hình forward thất bại: %w", err)
	}

	oldGen := p.Generation
	if oldGen <= 0 {
		oldGen = 1
	}
	p.ForwardTarget = ov.PublicInfo()
	p.EgressIP = ""
	p.Generation = oldGen + 1

	rev, err := s.repo.UpsertProxy(ctx, *p)
	if err != nil {
		return nil, err
	}

	if !p.Enabled {
		s.stopPortRuntime(port, true, model.VPNStateStopped, "")
	} else {
		// Grab any live VPN/forward slot so we drain existing connections gracefully and stop sing-box/WARP!
		s.rtMu.Lock()
		var oldSlot *runningVPNSlot
		if rt := s.runtimes[port]; rt != nil {
			if rt.cancel != nil {
				rt.cancel()
				rt.cancel = nil
			}
			if rt.rotCancel != nil {
				rt.rotCancel()
				rt.rotCancel = nil
			}
			oldSlot = rt.slot
			rt.slot = nil
		}
		s.rtMu.Unlock()

		if err := s.launchForwardSupervisor(*p, ov, oldSlot, oldGen); err != nil {
			if oldSlot != nil && oldSlot.proc != nil {
				_ = oldSlot.proc.Stop()
			}
			return nil, err
		}
	}

	s.notifyHubOutbox()
	go s.pushVPNStats(context.Background(), true)

	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxy:   p,
	}, nil
}

// ClearProxyForward disables temporary upstream forwarding on port and brings back its original VPN tunnel.
func (s *VPNService) ClearProxyForward(ctx context.Context, port int) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.clearProxyForwardLocked(ctx, port)
}

func (s *VPNService) clearProxyForwardLocked(ctx context.Context, port int) (*model.MutationResponse, error) {

	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("không tìm thấy proxy trên port %d", port)
	}

	_ = s.repo.DeletePortForwardOverride(ctx, port)
	if p.ForwardTarget == nil {
		curRev, _ := s.repo.CurrentRev(ctx)
		return &model.MutationResponse{
			Rev:     curRev,
			DBEpoch: s.repo.DBEpoch(),
			Proxy:   p,
		}, nil
	}

	p.ForwardTarget = nil
	p.EgressIP = ""
	if p.Generation <= 0 {
		p.Generation = 1
	}
	p.Generation++

	rev, err := s.repo.UpsertProxy(ctx, *p)
	if err != nil {
		return nil, err
	}

	s.stopPortRuntime(port, true, model.VPNStateStopped, "")
	if !p.Enabled {
		s.engine.RemoveProxy(port, false)
	} else {
		// Engage kill-switch until the original VPN tunnel is re-verified online.
		_ = s.engine.UpsertProxyWithUpstream(*p, nil)
		lease, lerr := s.repo.GetVPNLease(ctx, p.VPNLeaseID)
		if lerr != nil || lease == nil {
			s.setRuntimeState(port, model.VPNStateFailed, "", "", 0, "đã gỡ Forward nhưng lease VPN gốc không còn tồn tại trên node", nil)
		} else {
			// Verify active lease seat_budget before launching supervisor (matching WakePort).
			allProxies, _ := s.repo.ListProxies(ctx)
			s.rtMu.Lock()
			activeSeats := 0
			for _, op := range allProxies {
				if op.Port == port || !op.Enabled || op.ForwardTarget != nil || op.VPNLeaseID != lease.ID {
					continue
				}
				if ort := s.runtimes[op.Port]; ort != nil {
					if ort.slot != nil || ort.state == model.VPNStateQueued || ort.state == model.VPNStateConnecting || ort.state == model.VPNStateVerifying || ort.state == model.VPNStateOnline || ort.state == model.VPNStateRetrying {
						activeSeats++
					}
				}
			}
			s.rtMu.Unlock()
			if activeSeats >= lease.SeatBudget {
				s.setRuntimeState(port, model.VPNStateFailed, "", "", 0,
					fmt.Sprintf("đã gỡ Forward nhưng lease VPN gốc đã hết seat_budget (%d/%d) — hãy tắt/sleep 1 port khác hoặc tăng seat_budget", activeSeats, lease.SeatBudget), nil)
			} else {
				s.launchPortSupervisor(*p)
			}
		}
	}

	s.notifyHubOutbox()
	go s.pushVPNStats(context.Background(), true)

	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxy:   p,
	}, nil
}

func forwardUpstreamFromOverride(ov model.PortForwardOverride) *proxyengine.UpstreamTarget {
	return &proxyengine.UpstreamTarget{
		Scheme:              ov.Scheme,
		Addr:                ov.Addr,
		Username:            ov.Username,
		Password:            ov.Password,
		EnforceUpstreamSSRF: !ov.AllowLoopback,
	}
}

func (s *VPNService) launchForwardSupervisor(p model.Proxy, ov model.PortForwardOverride, oldSlot *runningVPNSlot, oldGen int64) error {
	up := forwardUpstreamFromOverride(ov)
	fwdSlot := &runningVPNSlot{
		id:        uuid.NewString(),
		port:      p.Port,
		accountID: "", // does not consume any VPN account seat
		leaseID:   "",
		serverIP:  ov.Addr,
		proc:      newDirectUpstreamProcess(),
		upstream:  up,
	}

	fwdCtx, fwdCancel := context.WithCancel(s.ctx)
	now := time.Now().UTC()

	s.rtMu.Lock()
	if prev, ok := s.runtimes[p.Port]; ok && prev.cancel != nil {
		prev.cancel()
	}
	s.runtimes[p.Port] = &vpnPortRuntime{
		proxyID:     p.ID,
		port:        p.Port,
		cancel:      fwdCancel,
		slot:        fwdSlot,
		state:       model.VPNStateForwarding,
		onlineSince: now,
		updatedAt:   now,
	}
	if oldSlot != nil && oldSlot.proc != nil {
		s.drainingSlots[oldSlot.id] = oldSlot
	}
	s.rtMu.Unlock()

	if oldSlot != nil && oldSlot.proc != nil {
		ds := oldSlot
		grace := time.Duration(s.cfg.GraceDrainSec) * time.Second
		if err := s.engine.RotatePortWithUpstream(p, up, oldGen, grace, func() {
			_ = ds.proc.Stop()
			s.rtMu.Lock()
			delete(s.drainingSlots, ds.id)
			s.rtMu.Unlock()
		}); err != nil {
			fwdCancel()
			return err
		}
	} else {
		if err := s.engine.UpsertProxyWithUpstream(p, up); err != nil {
			fwdCancel()
			return err
		}
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.forwardSupervisorLoop(fwdCtx, p.Port, fwdSlot)
	}()
	return nil
}

func (s *VPNService) forwardSupervisorLoop(ctx context.Context, port int, slot *runningVPNSlot) {
	// Immediate probe so ExitIP / LatencyMs appear quickly in Web UI.
	s.probeForwardSlot(ctx, port, slot)

	interval := s.cfg.HealthInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-slot.proc.Wait():
			return
		case <-ticker.C:
			if !s.isCurrentSlot(port, slot.id) {
				return
			}
			s.probeForwardSlot(ctx, port, slot)
		}
	}
}

func (s *VPNService) probeForwardSlot(ctx context.Context, port int, slot *runningVPNSlot) {
	if ctx.Err() != nil || !s.isCurrentSlot(port, slot.id) {
		return
	}
	pCtx, pCancel := context.WithTimeout(ctx, 10*time.Second)
	pr := s.prober.ProbeExitIP(pCtx, slot.upstream, s.hubEchoURL(ctx))
	pCancel()
	if ctx.Err() != nil || !s.isCurrentSlot(port, slot.id) {
		return
	}

	now := time.Now().UTC()
	if pr.OK {
		s.rtMu.Lock()
		if rt := s.runtimes[port]; rt != nil && rt.slot == slot {
			rt.state = model.VPNStateForwarding
			rt.exitIP = pr.ExitIP
			if pr.Country != "" {
				rt.exitCountry = pr.Country
			}
			rt.latencyMs = pr.LatencyMs
			rt.lastError = ""
			rt.retryAt = nil
			rt.updatedAt = now
		}
		s.rtMu.Unlock()

		// Mirror observed exit IP if changed (never invoke isNodeOwnIP here because same-VPS Fleet Forward legitimately exits via VPS IPv6!).
		if curP, err := s.repo.GetProxy(ctx, port); err == nil && curP != nil && curP.ForwardTarget != nil && curP.EgressIP != pr.ExitIP {
			curP.EgressIP = pr.ExitIP
			if _, uerr := s.repo.UpsertProxy(ctx, *curP); uerr == nil {
				s.notifyHubOutbox()
			}
		}
	} else {
		errMsg := "không thể kết nối upstream forward"
		if pr.Err != nil {
			errMsg = "upstream forward lỗi: " + pr.Err.Error()
		}
		s.rtMu.Lock()
		if rt := s.runtimes[port]; rt != nil && rt.slot == slot {
			rt.state = model.VPNStateForwarding
			rt.lastError = errMsg
			rt.updatedAt = now
		}
		s.rtMu.Unlock()
	}
	go s.pushVPNStats(context.Background(), true)
}

// runForwardExpiryPass checks locally persisted forward overrides and auto-reverts expired ports
// back to their original VPN tunnel — works 100% independently even when Central Hub is offline.
func (s *VPNService) runForwardExpiryPass(ctx context.Context) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	overrides, err := s.repo.ListPortForwardOverrides(ctx)
	if err != nil || len(overrides) == 0 {
		return
	}
	now := time.Now().UTC()
	for _, ov := range overrides {
		if ov.ExpiresAt != nil && !now.Before(*ov.ExpiresAt) {
			s.logger.Info("temporary forward TTL expired; auto-reverting port to original VPN",
				"port", ov.Port, "target", ov.Label)
			if _, cerr := s.clearProxyForwardLocked(ctx, ov.Port); cerr != nil {
				s.logger.Warn("auto-revert expired forward failed", "port", ov.Port, "err", cerr)
			}
		}
	}
}
