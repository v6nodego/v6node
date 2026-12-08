package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"v6node/internal/model"
	fileprovider "v6node/internal/vpnbackend/providers/file"
	"v6node/internal/vpnbackend/providers/hma"
	"v6node/internal/vpnbackend/providers/nordvpn"
)

// CreateVPNAccountRequest creates a `file` (.conf/.ovpn), `nordvpn` (token/key), or `hma` (license key) VPN account at Hub.
type CreateVPNAccountRequest struct {
	Name          string `json:"name"`
	Provider      string `json:"provider"` // file | nordvpn | hma
	Label         string `json:"label"`
	MaxConcurrent int    `json:"max_concurrent"`

	// File provider fields (.conf or .ovpn)
	ConfigContent string `json:"config_content,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	Country       string `json:"country,omitempty"`
	City          string `json:"city,omitempty"`

	// NordVPN provider field (either 44-char WireGuard private key OR 64-hex access token exchanged once & discarded)
	NordCredential string `json:"nord_credential,omitempty"`

	// HMA provider field (Avast/HMA subscription license / wallet key)
	HMALicenseKey string `json:"hma_license_key,omitempty"`
}

// CreateVPNAccount validates provider inputs, derives the minimal secret (discarding 1-time tokens),
// and persists it encrypted at the Hub with master.key (C2/M7).
func (s *Service) CreateVPNAccount(ctx context.Context, req CreateVPNAccountRequest) (*model.VPNAccount, error) {
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, errors.New("tên tài khoản VPN là bắt buộc")
	}

	var (
		derivedJSON string
		meta        = map[string]string{}
		defaultConc = 6
	)

	switch provider {
	case model.VPNProviderFile:
		sec, err := fileprovider.ParseConfigAuto(req.ConfigContent, req.Username, req.Password, req.Country, req.City)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(sec)
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["kind"] = sec.Kind
		if sec.Country != "" {
			meta["country"] = sec.Country
		}
		if sec.City != "" {
			meta["city"] = sec.City
		}
		defaultConc = 1

	case model.VPNProviderNordVPN:
		privKey, err := nordvpn.ResolvePrivateKey(ctx, s.httpClient, req.NordCredential, s.cfg.NordCredURL, s.cfg.NordSvcURL)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(nordvpn.NordSecret{PrivateKey: privKey})
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["protocol"] = "wireguard"
		defaultConc = 6

	case model.VPNProviderHMA:
		licenseKey := strings.TrimSpace(req.HMALicenseKey)
		if licenseKey == "" {
			return nil, errors.New("hma: vui lòng nhập HMA License Key")
		}
		// Deterministic fingerprint per account name so re-adding reuses the same HMA device slot!
		fp := hma.DeriveFingerprint(name)
		sec, _, err := hma.RegisterDevice(ctx, s.hmaCatalog.Client(), licenseKey, fp)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(sec)
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["protocol"] = "openvpn"
		meta["source"] = "se-platform"
		meta["license_hint"] = hma.LicenseHint(licenseKey)
		if len(sec.DeviceUDID) >= 8 {
			meta["device_hint"] = "…" + sec.DeviceUDID[len(sec.DeviceUDID)-8:]
		}
		if sec.LicenseExpiresUnix > 0 {
			meta["expires_at"] = time.Unix(sec.LicenseExpiresUnix, 0).UTC().Format("2006-01-02")
		}
		defaultConc = 5

	default:
		return nil, fmt.Errorf("provider VPN chưa được hỗ trợ: %q (hỗ trợ: file, nordvpn, hma)", provider)
	}

	maxConc := req.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultConc
	}

	return s.repo.CreateVPNAccount(ctx, name, provider, req.Label, derivedJSON, meta, maxConc)
}

// DeleteVPNAccount removes a VPN account and pushes updated lease lists to all affected online VPN nodes.
func (s *Service) DeleteVPNAccount(ctx context.Context, accountID string) error {
	affectedNodes, err := s.repo.DeleteVPNAccount(ctx, accountID)
	if err != nil {
		return err
	}
	s.syncAffectedVPNNodesAsync(affectedNodes)
	return nil
}

// ListVPNAccountLocations lists available geographic endpoints/pools for an account.
func (s *Service) ListVPNAccountLocations(ctx context.Context, accountID string) ([]model.VPNLocation, error) {
	acc, plainSec, err := s.repo.GetVPNAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if acc == nil {
		return nil, errors.New("không tìm thấy tài khoản VPN")
	}

	switch acc.Provider {
	case model.VPNProviderFile:
		sec, err := fileprovider.DecodeFileSecret(plainSec)
		if err != nil {
			return nil, err
		}
		return []model.VPNLocation{sec.Location(acc.ID, acc.Name)}, nil
	case model.VPNProviderNordVPN:
		return s.nordCatalog.ModelLocations(ctx)
	case model.VPNProviderHMA:
		sec, err := hma.DecodeHMASecret(plainSec)
		if err != nil {
			return nil, err
		}
		return s.hmaCatalog.ModelLocations(ctx, sec.TenantID)
	default:
		return []model.VPNLocation{}, nil
	}
}

// UpsertVPNLease assigns/updates a static seat_budget lease to a VPN node and syncs all affected nodes.
func (s *Service) UpsertVPNLease(ctx context.Context, accountID, nodeID string, seatBudget int) (*model.VPNAccountLease, error) {
	lease, affectedNodes, err := s.repo.UpsertVPNLease(ctx, accountID, nodeID, seatBudget)
	if err != nil {
		return nil, err
	}
	// Push lease sync synchronously to the target node if online so immediate proxy creation works!
	if s.broker.IsOnline(nodeID) {
		if syncErr := s.SyncNodeVPNLeases(ctx, nodeID); syncErr != nil {
			s.logger.Warn("sync vpn lease to target node failed", "node_id", nodeID, "err", syncErr)
		}
	}
	// Sync any other nodes whose partition_index/partition_total changed
	var others []string
	for _, id := range affectedNodes {
		if id != nodeID {
			others = append(others, id)
		}
	}
	s.syncAffectedVPNNodesAsync(others)
	return lease, nil
}

// DeleteVPNLease revokes a lease and pushes updated lease lists to affected online VPN nodes.
func (s *Service) DeleteVPNLease(ctx context.Context, leaseID string) error {
	affectedNodes, err := s.repo.DeleteVPNLease(ctx, leaseID)
	if err != nil {
		return err
	}
	s.syncAffectedVPNNodesAsync(affectedNodes)
	return nil
}

// SyncNodeVPNLeases pushes the authoritative Hub lease list (with decrypted minimal secrets) over yamux.
func (s *Service) SyncNodeVPNLeases(ctx context.Context, nodeID string) error {
	if !s.broker.IsOnline(nodeID) {
		return nil
	}
	leases, err := s.repo.ListVPNLeasesForNodeWithSecrets(ctx, nodeID)
	if err != nil {
		return err
	}
	if leases == nil {
		leases = []model.VPNAccountLease{}
	}
	_, err = s.CallNodeJSON(ctx, nodeID, http.MethodPut, "/agent/v1/vpn/leases/sync", map[string]any{
		"leases": leases,
	}, nil)
	return err
}

func (s *Service) syncAffectedVPNNodesAsync(nodeIDs []string) {
	seen := make(map[string]bool, len(nodeIDs))
	for _, id := range nodeIDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		nid := id
		go func() {
			if err := s.SyncNodeVPNLeases(context.Background(), nid); err != nil {
				s.logger.Warn("async vpn lease sync failed", "node_id", nid, "err", err)
			}
		}()
	}
}
