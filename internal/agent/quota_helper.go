package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"v6node/internal/db"
	"v6node/internal/logbuf"
	"v6node/internal/model"
	"v6node/internal/proxyengine"
)

// applyProxyQuotaCreate validates and applies initial expiry, bandwidth quota, speed limit,
// and IP whitelist settings to a newly created proxy.
func applyProxyQuotaCreate(
	p *model.Proxy,
	expiresAt *time.Time,
	bwLimit int64,
	speedKbps int,
	whitelist []string,
	authMode string,
) error {
	normMode, cleanWL, err := model.ValidateProxyAccessPolicy(authMode, whitelist, bwLimit, speedKbps)
	if err != nil {
		return err
	}
	if expiresAt != nil && !expiresAt.IsZero() {
		utc := expiresAt.UTC()
		p.ExpiresAt = &utc
	} else {
		p.ExpiresAt = nil
	}
	p.BandwidthLimitBytes = bwLimit
	p.SpeedLimitKbps = speedKbps
	p.IPWhitelist = cleanWL
	p.AuthMode = normMode
	return nil
}

// applyProxyQuotaEdit applies quota, expiry, speed limit, IP whitelist, and enabled state mutations
// from req onto p. It returns whether bandwidth usage was explicitly reset to 0 and whether the proxy
// was automatically re-enabled after extending expiry or raising/resetting bandwidth quota.
func applyProxyQuotaEdit(p *model.Proxy, req model.EditProxyRequest, liveUsedBytes int64) (bwReset bool, autoReenabled bool, err error) {
	if liveUsedBytes > p.BandwidthUsedBytes {
		p.BandwidthUsedBytes = liveUsedBytes
	}

	if req.ClearExpiresAt {
		p.ExpiresAt = nil
	} else if req.ExpiresAt != nil {
		if req.ExpiresAt.IsZero() {
			p.ExpiresAt = nil
		} else {
			utc := req.ExpiresAt.UTC()
			p.ExpiresAt = &utc
		}
	}

	if req.BandwidthLimitBytes != nil {
		p.BandwidthLimitBytes = *req.BandwidthLimitBytes
	}
	if req.ResetBandwidthUsed {
		p.BandwidthUsedBytes = 0
		bwReset = true
	}
	if req.SpeedLimitKbps != nil {
		p.SpeedLimitKbps = *req.SpeedLimitKbps
	}
	if req.IPWhitelist != nil {
		p.IPWhitelist = append([]string(nil), (*req.IPWhitelist)...)
	}
	if req.AuthMode != nil {
		p.AuthMode = *req.AuthMode
	}

	normMode, cleanWL, err := model.ValidateProxyAccessPolicy(p.AuthMode, p.IPWhitelist, p.BandwidthLimitBytes, p.SpeedLimitKbps)
	if err != nil {
		return false, false, err
	}
	p.AuthMode = normMode
	p.IPWhitelist = cleanWL

	now := time.Now().UTC()
	isExpired := p.ExpiresAt != nil && !p.ExpiresAt.IsZero() && !now.Before(*p.ExpiresAt)
	isOverQuota := p.BandwidthLimitBytes > 0 && p.BandwidthUsedBytes >= p.BandwidthLimitBytes

	if req.Enabled != nil {
		if *req.Enabled {
			if isExpired {
				return false, false, fmt.Errorf("proxy đã hết hạn (%s) — hãy gia hạn hoặc gỡ hạn sử dụng trước khi bật lại", p.ExpiresAt.Format(time.RFC3339))
			}
			if isOverQuota {
				return false, false, fmt.Errorf("proxy đã hết hạn mức dung lượng — hãy tăng giới hạn hoặc reset dung lượng đã dùng trước khi bật lại")
			}
			p.Enabled = true
			p.DisableReason = ""
		} else {
			p.Enabled = false
			p.DisableReason = ""
		}
	} else if !p.Enabled {
		// Auto re-enable when admin extends an expired proxy or raises/resets a quota-exceeded proxy.
		if (p.DisableReason == model.DisableReasonExpired || p.DisableReason == model.DisableReasonQuotaExceeded) && !isExpired && !isOverQuota {
			p.Enabled = true
			p.DisableReason = ""
			autoReenabled = true
		}
	}

	return bwReset, autoReenabled, nil
}

func bulkQuotaToEditReq(req model.BulkProxyQuotaRequest) model.EditProxyRequest {
	return model.EditProxyRequest{
		ExpiresAt:           req.ExpiresAt,
		ClearExpiresAt:      req.ClearExpiresAt,
		BandwidthLimitBytes: req.BandwidthLimitBytes,
		ResetBandwidthUsed:  req.ResetBandwidthUsed,
		SpeedLimitKbps:      req.SpeedLimitKbps,
		IPWhitelist:         req.IPWhitelist,
		AuthMode:            req.AuthMode,
	}
}

// evaluateProxyQuotaViolation checks whether an enabled proxy has reached its expiration time
// or bandwidth cap, returning the disable reason ("" if still within policy) and synced used bytes.
func evaluateProxyQuotaViolation(p model.Proxy, now time.Time, liveUsed int64) (reason string, usedBytes int64) {
	usedBytes = p.BandwidthUsedBytes
	if liveUsed > usedBytes {
		usedBytes = liveUsed
	}
	if p.ExpiresAt != nil && !p.ExpiresAt.IsZero() && !now.Before(*p.ExpiresAt) {
		return model.DisableReasonExpired, usedBytes
	}
	if p.BandwidthLimitBytes > 0 && usedBytes >= p.BandwidthLimitBytes {
		return model.DisableReasonQuotaExceeded, usedBytes
	}
	return "", usedBytes
}

func flushDirtyBandwidth(ctx context.Context, eng *proxyengine.Engine, repo *db.NodeRepo, logger *slog.Logger) {
	if eng == nil || repo == nil {
		return
	}
	usage := eng.CollectDirtyUsage()
	if len(usage) == 0 {
		return
	}
	if err := repo.UpdateProxyBandwidthBatch(ctx, usage); err != nil && logger != nil {
		logger.Warn("flush dirty bandwidth usage failed", "ports", len(usage), "err", err)
	}
}

func writeLiveLogsResponse(w http.ResponseWriter, r *http.Request, buf *logbuf.RingBuffer) {
	if buf == nil {
		writeJSON(w, http.StatusOK, model.LiveLogsResponse{Entries: []model.LiveLogEntry{}})
		return
	}
	q := r.URL.Query()
	var sinceSeq uint64
	if raw := strings.TrimSpace(q.Get("since_seq")); raw != "" {
		if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
			sinceSeq = v
		}
	}
	limit := 200
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	level := strings.TrimSpace(q.Get("level"))
	search := strings.TrimSpace(q.Get("q"))
	writeJSON(w, http.StatusOK, buf.Query(sinceSeq, limit, level, search))
}
