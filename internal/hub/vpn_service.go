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
	"v6node/internal/vpnbackend/providers/expressvpn"
	fileprovider "v6node/internal/vpnbackend/providers/file"
	"v6node/internal/vpnbackend/providers/hma"
	"v6node/internal/vpnbackend/providers/microwarp"
	"v6node/internal/vpnbackend/providers/nordvpn"
	"v6node/internal/vpnbackend/providers/surfshark"
	"v6node/internal/vpnbackend/providers/warp"
	"v6node/internal/vpnbackend/providers/zoogvpn"
)

// CreateVPNAccountRequest creates a VPN account (file, nordvpn, hma, expressvpn, zoogvpn, surfshark, warp, microwarp) at Hub.
type CreateVPNAccountRequest struct {
	Name          string `json:"name"`
	Provider      string `json:"provider"` // file | nordvpn | hma | expressvpn | zoogvpn | surfshark | warp | microwarp
	Label         string `json:"label"`
	MaxConcurrent int    `json:"max_concurrent"`

	// File / ExpressVPN / ZoogVPN / MicroWARP fields
	ConfigContent string `json:"config_content,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	Country       string `json:"country,omitempty"`
	City          string `json:"city,omitempty"`

	// NordVPN provider field (either 44-char WireGuard private key OR 64-hex access token exchanged once & discarded)
	NordCredential string `json:"nord_credential,omitempty"`

	// HMA provider field (Avast/HMA subscription license / wallet key)
	HMALicenseKey string `json:"hma_license_key,omitempty"`

	// Surfshark provider fields (44-char WireGuard private key OR full pasted .conf + optional IPv4 CIDR address)
	SurfsharkCredential string `json:"surfshark_credential,omitempty"`
	SurfsharkAddress    string `json:"surfshark_address,omitempty"`

	// Cloudflare WARP native provider fields (leave WARPPrivateKey empty for 1-click Free auto-registration)
	WARPLicenseKey string `json:"warp_license_key,omitempty"`
	WARPEndpoint   string `json:"warp_endpoint,omitempty"`
	WARPPrivateKey string `json:"warp_private_key,omitempty"`
	WARPReserved   string `json:"warp_reserved,omitempty"`
	WARPAddressV4  string `json:"warp_address_v4,omitempty"`

	// MicroWARP local SOCKS5 sidecar fields (ccbkkb/MicroWARP: Kernel WG ~800KB RAM or MASQUE HTTP/3)
	MicroWARPSocksAddr string `json:"microwarp_socks_addr,omitempty"`
	MicroWARPProtocol  string `json:"microwarp_protocol,omitempty"` // wg | masque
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
		if expStr := hma.FormatLicenseExpiry(sec.LicenseExpiresUnix); expStr != "" {
			meta["expires_at"] = expStr
		}
		defaultConc = 5

	case model.VPNProviderExpressVPN:
		sec, hint, err := expressvpn.ValidateCredentials(req.Username, req.Password)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(sec)
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["protocol"] = "openvpn"
		meta["user_hint"] = hint
		defaultConc = 8

	case model.VPNProviderZoogVPN:
		sec, err := zoogvpn.ValidateCredentials(req.Username, req.Password)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(sec)
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["protocol"] = "openvpn"
		meta["username"] = maskCredentialHint(sec.Username)
		defaultConc = 5

	case model.VPNProviderSurfshark:
		sec, hint, err := surfshark.ParseCredential(req.SurfsharkCredential, req.SurfsharkAddress)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(sec)
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["protocol"] = "wireguard"
		meta["address"] = sec.Address
		meta["key_hint"] = hint
		defaultConc = 10

	case model.VPNProviderWARP:
		var (
			sec *warp.WARPSecret
			err error
		)
		if strings.TrimSpace(req.WARPPrivateKey) != "" {
			sec, err = warp.ParseManual(req.WARPPrivateKey, req.WARPReserved, req.WARPAddressV4, req.WARPEndpoint)
		} else {
			sec, err = warp.RegisterDevice(ctx, s.httpClient, s.cfg.WARPAPIBase, req.WARPLicenseKey, req.WARPEndpoint)
		}
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(sec)
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["protocol"] = "wireguard"
		meta["account_type"] = sec.AccountType
		meta["client_id"] = sec.ClientID
		if sec.CustomEndpoint != "" {
			meta["endpoint"] = sec.CustomEndpoint
		}
		defaultConc = 5

	case model.VPNProviderMicroWARP:
		sec, err := microwarp.Validate(req.MicroWARPSocksAddr, req.Username, req.Password, req.MicroWARPProtocol, req.Country, req.City)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(sec)
		if err != nil {
			return nil, err
		}
		derivedJSON = string(b)
		meta["protocol"] = sec.Protocol
		meta["socks_addr"] = sec.SocksAddr
		meta["mode"] = "direct-upstream"
		defaultConc = 50

	default:
		return nil, fmt.Errorf("provider VPN chưa được hỗ trợ: %q (hỗ trợ: file, nordvpn, hma, expressvpn, zoogvpn, surfshark, warp, microwarp)", provider)
	}

	maxConc := req.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultConc
	}
	if maxConc > 10000 {
		return nil, errors.New("max_concurrent vượt quá giới hạn cho phép (tối đa 10000)")
	}

	return s.repo.CreateVPNAccount(ctx, name, provider, req.Label, derivedJSON, meta, maxConc)
}

func maskCredentialHint(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if at := strings.IndexByte(s, '@'); at > 0 && at < len(s)-1 {
		local := s[:at]
		domain := s[at+1:]
		if len(local) <= 2 {
			return "•••@" + domain
		}
		return local[:2] + "•••@" + domain
	}
	if len(s) <= 4 {
		return "••••"
	}
	return s[:2] + "•••" + s[len(s)-2:]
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
	case model.VPNProviderExpressVPN:
		return s.expressCatalog.ModelLocations(), nil
	case model.VPNProviderZoogVPN:
		return s.zoogCatalog.ModelLocations(), nil
	case model.VPNProviderSurfshark:
		return s.surfsharkCatalog.ModelLocations(ctx)
	case model.VPNProviderWARP:
		sec, err := warp.DecodeWARPSecret(plainSec)
		if err != nil {
			return nil, err
		}
		return []model.VPNLocation{sec.Location(acc.ID, acc.Name)}, nil
	case model.VPNProviderMicroWARP:
		sec, err := microwarp.DecodeMicroWARPSecret(plainSec)
		if err != nil {
			return nil, err
		}
		return []model.VPNLocation{sec.Location(acc.ID, acc.Name)}, nil
	default:
		return []model.VPNLocation{}, nil
	}
}

// RefreshVPNAccountCredentials refreshes rotating provider credentials (e.g. HMA 7-day passage OpenVPN creds)
// and pushes the refreshed lease secrets to all affected online VPN nodes immediately.
func (s *Service) RefreshVPNAccountCredentials(ctx context.Context, accountID string) (*model.VPNAccount, error) {
	acc, plainSec, err := s.repo.GetVPNAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if acc == nil {
		return nil, errors.New("không tìm thấy tài khoản VPN")
	}

	switch acc.Provider {
	case model.VPNProviderHMA:
		sec, err := hma.DecodeHMASecret(plainSec)
		if err != nil {
			return nil, err
		}
		refreshed, err := hma.RefreshCredentials(ctx, s.hmaCatalog.Client(), s.hmaCatalog.MinterFor(acc.ID, *sec), sec)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(refreshed)
		if err != nil {
			return nil, err
		}
		meta := make(map[string]string, len(acc.Meta)+2)
		for k, v := range acc.Meta {
			meta[k] = v
		}
		if expStr := hma.FormatLicenseExpiry(refreshed.LicenseExpiresUnix); expStr != "" {
			meta["expires_at"] = expStr
		}
		meta["refreshed_at"] = time.Now().UTC().Format("2006-01-02 15:04 UTC")

		updated, affectedNodes, err := s.repo.UpdateVPNAccountSecretAndMeta(ctx, acc.ID, string(b), meta)
		if err != nil {
			return nil, err
		}
		s.syncAffectedVPNNodesAsync(affectedNodes)
		return updated, nil

	case model.VPNProviderWARP:
		oldSec, err := warp.DecodeWARPSecret(plainSec)
		if err != nil {
			return nil, err
		}
		freshSec, err := warp.RegisterDevice(ctx, s.httpClient, s.cfg.WARPAPIBase, oldSec.LicenseKey, oldSec.CustomEndpoint)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(freshSec)
		if err != nil {
			return nil, err
		}
		meta := make(map[string]string, len(acc.Meta)+3)
		for k, v := range acc.Meta {
			meta[k] = v
		}
		meta["account_type"] = freshSec.AccountType
		meta["client_id"] = freshSec.ClientID
		meta["refreshed_at"] = time.Now().UTC().Format("2006-01-02 15:04 UTC")
		updated, affectedNodes, err := s.repo.UpdateVPNAccountSecretAndMeta(ctx, acc.ID, string(b), meta)
		if err != nil {
			return nil, err
		}
		s.syncAffectedVPNNodesAsync(affectedNodes)
		return updated, nil

	default:
		return nil, fmt.Errorf("provider %q không cần làm mới credentials tự động", acc.Provider)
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
	for i := range leases {
		if leases[i].Provider == model.VPNProviderHMA && leases[i].DerivedSecretJSON != "" {
			sec, derr := hma.DecodeHMASecret(leases[i].DerivedSecretJSON)
			if derr != nil {
				return fmt.Errorf("sanitize hma lease %s: %w", leases[i].ID, derr)
			}
			minimal := sec.NodeLeaseSecret()
			b, merr := json.Marshal(&minimal)
			if merr != nil {
				return merr
			}
			leases[i].DerivedSecretJSON = string(b)
		}
	}
	_, err = s.CallNodeJSON(ctx, nodeID, http.MethodPut, "/agent/v1/vpn/leases/sync", map[string]any{
		"leases": leases,
	}, nil)
	return err
}

// DiscoverHMAGatewaysForNode performs HMA se-platform OpenVPN gateway discovery on the Hub
// using Hub-held license/refresh tokens, ensuring nodes never receive wallet_key or refresh_token (M1).
func (s *Service) DiscoverHMAGatewaysForNode(ctx context.Context, nodeID, leaseID, locationKey string) ([]string, error) {
	if nodeID == "" || leaseID == "" || strings.TrimSpace(locationKey) == "" {
		return nil, errors.New("node_id, lease_id và location_key là bắt buộc")
	}
	leases, err := s.repo.ListVPNLeasesForNodeWithSecrets(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	for _, l := range leases {
		if l.ID != leaseID {
			continue
		}
		if l.Provider != model.VPNProviderHMA {
			return nil, errors.New("lease không thuộc provider HMA")
		}
		sec, err := hma.DecodeHMASecret(l.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		return s.hmaCatalog.DiscoverOpenVPN(ctx, l.AccountID, *sec, locationKey)
	}
	return nil, errors.New("không tìm thấy HMA lease hợp lệ cho node này")
}

// RefreshHMALeaseForNode refreshes 7-day HMA OpenVPN credentials on the Hub (for an authorized node lease)
// and returns the minimal NodeLeaseSecret JSON safe for the node to store locally (M1).
func (s *Service) RefreshHMALeaseForNode(ctx context.Context, nodeID, leaseID string) (string, error) {
	if nodeID == "" || leaseID == "" {
		return "", errors.New("node_id và lease_id là bắt buộc")
	}
	leases, err := s.repo.ListVPNLeasesForNodeWithSecrets(ctx, nodeID)
	if err != nil {
		return "", err
	}
	var accountID string
	for _, l := range leases {
		if l.ID == leaseID {
			if l.Provider != model.VPNProviderHMA {
				return "", errors.New("lease không thuộc provider HMA")
			}
			accountID = l.AccountID
			break
		}
	}
	if accountID == "" {
		return "", errors.New("không tìm thấy HMA lease hợp lệ cho node này")
	}
	if _, err := s.RefreshVPNAccountCredentials(ctx, accountID); err != nil {
		return "", err
	}
	_, plainSec, err := s.repo.GetVPNAccount(ctx, accountID)
	if err != nil {
		return "", err
	}
	sec, err := hma.DecodeHMASecret(plainSec)
	if err != nil {
		return "", err
	}
	minimal := sec.NodeLeaseSecret()
	b, err := json.Marshal(&minimal)
	if err != nil {
		return "", err
	}
	return string(b), nil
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
