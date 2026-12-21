package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"v6node/internal/model"
	"v6node/internal/tunnel"
)

// runScheduler manages auto-rotation, dynamic IPv6 prefix watchdog (30s), tcp4 IPv4 watchdog,
// stats delta push (20s), and log retention.
func (s *Service) runScheduler(ctx context.Context) {
	autoRotTicker := time.NewTicker(30 * time.Second)
	prefixTicker := time.NewTicker(30 * time.Second)
	statsTicker := time.NewTicker(20 * time.Second)
	watchdogTicker := time.NewTicker(60 * time.Second)
	retentionTicker := time.NewTicker(6 * time.Hour)
	defer autoRotTicker.Stop()
	defer prefixTicker.Stop()
	defer statsTicker.Stop()
	defer watchdogTicker.Stop()
	defer retentionTicker.Stop()

	lastPrefixErr := ""
	for {
		select {
		case <-ctx.Done():
			return

		case <-prefixTicker.C:
			if _, err := s.CheckAndRebindSubnet(ctx); err != nil {
				if errStr := err.Error(); errStr != lastPrefixErr {
					lastPrefixErr = errStr
					s.logger.Warn("ipv6 prefix refresh check failed", "err", err)
				}
			} else if lastPrefixErr != "" {
				lastPrefixErr = ""
				s.logger.Info("ipv6 prefix refresh check recovered")
			}

		case <-autoRotTicker.C:
			s.enforceProxyQuotas(ctx)
			s.runAutoRotatePass(ctx)

		case <-statsTicker.C:
			s.pushStatsDelta(ctx)

		case <-watchdogTicker.C:
			s.checkIPv4Watchdog(ctx)

		case <-retentionTicker.C:
			if err := s.repo.PruneRotationLogs(ctx); err != nil {
				s.logger.Warn("prune rotation logs failed", "err", err)
			}
		}
	}
}

func (s *Service) runAutoRotatePass(ctx context.Context) {
	if !s.hasUsableIPv6() {
		return
	}
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return
	}
	defs := s.GetDefaults(ctx)
	now := time.Now().UTC()
	var due []int
	ids := make(map[int]string)
	for _, p := range proxies {
		rotMin := p.AutoRotateMin
		if rotMin < 0 {
			rotMin = defs.DefaultAutoRotateMin
		}
		if !p.Enabled || rotMin <= 0 || p.EgressFamily != model.FamilyIPv6 {
			continue
		}
		last := p.CreatedAt
		if p.LastRotatedAt != nil {
			last = *p.LastRotatedAt
		}
		if now.Sub(last) >= time.Duration(rotMin)*time.Minute {
			due = append(due, p.Port)
			ids[p.Port] = p.ID
		}
	}
	if len(due) == 0 {
		return
	}
	if _, err := s.RotateProxies(ctx, model.RotateRequest{
		Ports:  due,
		ProxyIDs: ids,
		Reason: "auto-rotate",
	}); err != nil {
		s.logger.Warn("auto-rotate pass failed", "err", err)
	}
}

func (s *Service) pushStatsDelta(ctx context.Context) {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() {
		return
	}
	delta := s.engine.CollectStats(false)
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	s.ipv4Mu.RLock()
	ipv4 := s.ipv4Public
	s.ipv4Mu.RUnlock()

	_ = cli.PushToHub(ctx, "/_tunnel/stats", model.StatsPushMessage{
		NodeID:      nodeID,
		ActiveConns: s.engine.GlobalActiveConns(),
		IPv4Public:  ipv4,
		Stats:       delta,
	})
}

// checkIPv4Watchdog uses Hub /api/v1/echo over tcp4 as the authoritative IPv4 source
// (C5, M9 + Note #6) and requires 2 consecutive identical observations before reporting a change.
func (s *Service) checkIPv4Watchdog(ctx context.Context) {
	hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
	if hubURL == "" {
		return
	}
	httpCli := tunnel.NewTCP4HTTPClient(8*time.Second, s.cfg.InsecureSkipVerify)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(hubURL, "/")+"/api/v1/echo", nil)
	if err != nil {
		return
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if err != nil {
		return
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.IP == "" {
		return
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(payload.IP))
	if err != nil || !parsed.Unmap().Is4() {
		return
	}
	observed := parsed.Unmap().String()

	s.ipv4Mu.Lock()
	if observed == s.ipv4Public {
		s.pendingV4 = ""
		s.pendingHit = 0
		s.ipv4Mu.Unlock()
		return
	}
	if observed == s.pendingV4 {
		s.pendingHit++
	} else {
		s.pendingV4 = observed
		s.pendingHit = 1
	}
	confirmed := s.pendingHit >= 2
	if confirmed {
		s.ipv4Public = observed
		s.pendingV4 = ""
		s.pendingHit = 0
	}
	s.ipv4Mu.Unlock()

	if confirmed {
		_ = s.repo.SetMeta(ctx, "ipv4_public", observed)
		s.refreshSSRFLocalIPs()
		s.logger.Info("public IPv4 change confirmed (2 consecutive probes)", "ipv4", observed)
		s.tunnelMu.RLock()
		cli := s.tunnelCli
		s.tunnelMu.RUnlock()
		if cli != nil && cli.IsConnected() {
			nodeID, _ := s.repo.GetMeta(ctx, "node_id")
			_ = cli.PushToHub(ctx, "/_tunnel/ipv4", map[string]string{
				"node_id":     nodeID,
				"ipv4_public": observed,
			})
		}
	}
}
