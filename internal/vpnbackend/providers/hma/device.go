package hma

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// HMASecret is the encrypted account secret persisted at Hub and leased to VPN Nodes.
// It carries everything needed for independent OpenVPN dialing AND live se-platform gateway discovery.
type HMASecret struct {
	WalletKey            string `json:"wallet_key,omitempty"`
	DeviceFingerprint    string `json:"device_fingerprint,omitempty"`
	TenantID             string `json:"tenant_id"`
	ContainerID          string `json:"container_id,omitempty"`
	DeviceUDID           string `json:"device_udid"`
	DevicePassword       string `json:"device_password"`
	OpenVPNCACertificate string `json:"openvpn_ca_certificate"`
	RefreshToken         string `json:"refresh_token,omitempty"`
	CredentialsAtUnix    int64  `json:"credentials_at_unix"`
	LicenseExpiresUnix   int64  `json:"license_expires_unix,omitempty"`
}

// NodeLeaseSecret returns the minimal OpenVPN-only subset safe to lease to VPN nodes.
// License credentials (WalletKey, ContainerID, DeviceFingerprint, RefreshToken) remain exclusively on the Hub.
func (s *HMASecret) NodeLeaseSecret() HMASecret {
	return HMASecret{
		TenantID:             s.TenantID,
		DeviceUDID:           s.DeviceUDID,
		DevicePassword:       s.DevicePassword,
		OpenVPNCACertificate: s.OpenVPNCACertificate,
		CredentialsAtUnix:    s.CredentialsAtUnix,
		LicenseExpiresUnix:   s.LicenseExpiresUnix,
	}
}

// DecodeHMASecret unmarshals a leased HMA secret JSON and validates required OpenVPN fields.
func DecodeHMASecret(raw string) (*HMASecret, error) {
	var s HMASecret
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, fmt.Errorf("hma: decode secret: %w", err)
	}
	if s.DeviceUDID == "" || s.DevicePassword == "" || s.OpenVPNCACertificate == "" {
		return nil, errors.New("hma: thiếu device_udid / device_password / openvpn_ca_certificate trong secret")
	}
	if s.TenantID == "" {
		s.TenantID = TenantOfUDID(s.DeviceUDID)
		if s.TenantID == "" {
			s.TenantID = DefaultHMATenantID
		}
	}
	return &s, nil
}

// CredentialsDue reports whether the HMA passage OpenVPN credentials have exceeded the 7-day validity window.
func (s *HMASecret) CredentialsDue(now time.Time) bool {
	if s.CredentialsAtUnix <= 0 {
		return true
	}
	return now.Sub(time.Unix(s.CredentialsAtUnix, 0)) >= DeviceCredentialsValidity
}

// LicenseHint returns a masked non-secret display hint (e.g. "••••-AB12") for UI meta.
func LicenseHint(walletKey string) string {
	k := strings.TrimSpace(walletKey)
	if len(k) < 4 {
		return ""
	}
	return "••••-" + k[len(k)-4:]
}

// FormatLicenseExpiry formats an Avast license expiry timestamp (accepting either Unix milliseconds or seconds)
// as YYYY-MM-DD in UTC. Returns "" if raw <= 0.
func FormatLicenseExpiry(raw int64) string {
	if raw <= 0 {
		return ""
	}
	// Avast get-exact-application-licenses returns epoch milliseconds (e.g. 1816617600000 -> 2027-07-26)
	if raw >= 1_000_000_000_000 {
		return time.UnixMilli(raw).UTC().Format("2006-01-02")
	}
	return time.Unix(raw, 0).UTC().Format("2006-01-02")
}

// DeriveFingerprint computes a deterministic 64-hex fingerprint from a stable seed (or random if empty).
func DeriveFingerprint(seed string) string {
	seed = strings.TrimSpace(seed)
	if seed != "" {
		sum := sha256.Sum256([]byte("v6node:hma:se-platform:v1:" + seed))
		return hex.EncodeToString(sum[:])
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// RegisterDevice performs the 3-step HMA se-platform device join:
//  1. Avast license lookup (walletKey -> containerId)
//  2. aladdin associate-license (containerId + fingerprint -> deviceUdid + JWT + refreshToken)
//  3. passage credentials (Bearer JWT -> OpenVPN devicePassword + CA certificate)
func RegisterDevice(ctx context.Context, client *Client, walletKey, deviceFingerprint string) (*HMASecret, string, error) {
	walletKey = strings.TrimSpace(walletKey)
	if walletKey == "" {
		return nil, "", errors.New("hma: license key không được để trống")
	}
	if deviceFingerprint == "" {
		deviceFingerprint = DeriveFingerprint("")
	}

	lic, err := client.FetchLicense(ctx, walletKey, deviceFingerprint)
	if err != nil {
		return nil, "", err
	}
	tenant := DefaultHMATenantID
	tok, err := client.AssociateLicense(ctx, lic.ID, deviceFingerprint, walletKey, tenant)
	if err != nil {
		return nil, "", err
	}
	if extracted := TenantOfUDID(tok.DeviceUDID); extracted != "" {
		tenant = extracted
	}

	creds, err := client.FetchDeviceCredentials(ctx, tok.DeviceUDID, tenant, tok.AccessToken)
	if err != nil {
		return nil, "", err
	}

	sec := &HMASecret{
		WalletKey:            walletKey,
		DeviceFingerprint:    deviceFingerprint,
		TenantID:             tenant,
		ContainerID:          lic.ID,
		DeviceUDID:           creds.DeviceUDID,
		DevicePassword:       creds.DevicePassword,
		OpenVPNCACertificate: creds.OpenVPNCACertificate,
		RefreshToken:         tok.RefreshToken,
		CredentialsAtUnix:    time.Now().UTC().Unix(),
		LicenseExpiresUnix:   lic.Expires,
	}
	return sec, tok.AccessToken, nil
}

// BuildEndpoint builds the sing-box 1.14.2 openvpn-client endpoint map for an HMA gateway IP.
func (s *HMASecret) BuildEndpoint(serverIP string) (map[string]any, error) {
	serverIP = strings.TrimSpace(serverIP)
	if serverIP == "" {
		return nil, errors.New("hma: serverIP không được để trống")
	}
	caLines := splitNonEmptyLines(s.OpenVPNCACertificate)
	if len(caLines) == 0 {
		return nil, errors.New("hma: thiếu openvpn_ca_certificate")
	}
	return map[string]any{
		"type":                  "openvpn-client",
		"server":                serverIP,
		"server_port":           OpenVPNUDPPort,
		"network":               "udp",
		"username":              s.DeviceUDID,
		"password":              s.DevicePassword,
		"tls": map[string]any{
			"certificate":            caLines,
			"server_name":            OpenVPNServerName,
			"remote_certificate_tls": "server",
		},
		"data_ciphers":          []string{"AES-256-GCM"},
		"data_ciphers_fallback": "AES-256-GCM",
		"route_no_pull":         true,
		"explicit_exit_notify":  2,
		"mtu":                   OpenVPNMTU,
	}, nil
}

func splitNonEmptyLines(s string) []string {
	raw := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// JWTExpUnix extracts the numeric `exp` claim from a JWT payload without signature verification.
func JWTExpUnix(token string) (int64, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, false
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return 0, false
	}
	return int64(claims.Exp), true
}

// TokenMinter keeps an HMA device's elysium JWT fresh (renew -> idempotent associate-license fallback).
type TokenMinter struct {
	mu           sync.Mutex
	client       *Client
	secret       HMASecret
	accessToken  string
	expUnix      int64
	refreshToken string
	onDeviceChg  func(newUDID, newAccess, newRefresh string)
}

// NewTokenMinter creates a thread-safe JWT minter for a registered HMA device.
func NewTokenMinter(client *Client, sec HMASecret) *TokenMinter {
	return &TokenMinter{
		client:       client,
		secret:       sec,
		refreshToken: sec.RefreshToken,
	}
}

// GetToken returns a cached valid JWT or renews/re-associates one synchronously.
func (m *TokenMinter) GetToken(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.accessToken != "" && m.expUnix > 0 {
		if time.Now().UTC().Add(TokenRefreshSkew).Unix() < m.expUnix {
			return m.accessToken, nil
		}
	}

	// Step 1: Try elysium single-use refresh token first
	if m.refreshToken != "" && m.secret.DeviceUDID != "" {
		toks, err := m.client.RenewToken(ctx, m.secret.DeviceUDID, m.refreshToken, m.secret.TenantID)
		if err == nil {
			m.adoptLocked(toks.AccessToken, toks.RefreshToken)
			return m.accessToken, nil
		}
		if IsErrorKind(err, ErrNetwork) {
			return "", err
		}
		var se *SEError
		if errors.As(err, &se) && se.Kind == ErrHTTP && se.Status >= 500 {
			return "", err
		}
		// 401/403/410 -> refresh token spent or device removed: fall back to associate-license!
		m.refreshToken = ""
	}

	if m.secret.WalletKey == "" || m.secret.ContainerID == "" || m.secret.DeviceFingerprint == "" {
		return "", errors.New("hma: thiếu wallet_key/container_id để cấp lại token")
	}
	dt, err := m.client.AssociateLicense(ctx, m.secret.ContainerID, m.secret.DeviceFingerprint, m.secret.WalletKey, m.secret.TenantID)
	if err != nil {
		return "", err
	}
	if dt.DeviceUDID != m.secret.DeviceUDID {
		m.secret.DeviceUDID = dt.DeviceUDID
		if t := TenantOfUDID(dt.DeviceUDID); t != "" {
			m.secret.TenantID = t
		}
		if m.onDeviceChg != nil {
			m.onDeviceChg(dt.DeviceUDID, dt.AccessToken, dt.RefreshToken)
		}
	}
	m.adoptLocked(dt.AccessToken, dt.RefreshToken)
	return m.accessToken, nil
}

func (m *TokenMinter) adoptLocked(access, refresh string) {
	m.accessToken = access
	if exp, ok := JWTExpUnix(access); ok {
		m.expUnix = exp
	} else {
		m.expUnix = time.Now().UTC().Add(6 * time.Hour).Unix()
	}
	if refresh != "" {
		m.refreshToken = refresh
	}
}

// Invalidate clears the cached access token so the next call renews/re-associates.
func (m *TokenMinter) Invalidate() {
	m.mu.Lock()
	m.accessToken = ""
	m.expUnix = 0
	m.mu.Unlock()
}

// RefreshToken returns the latest rotated refresh token.
func (m *TokenMinter) RefreshToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refreshToken
}

// WithToken invokes fn with a valid JWT and retries once after invalidating on HTTP 401/403.
func WithToken[T any](ctx context.Context, minter *TokenMinter, fn func(token string) (T, error)) (T, error) {
	var zero T
	tok, err := minter.GetToken(ctx)
	if err != nil {
		return zero, err
	}
	res, err := fn(tok)
	if err == nil || !IsErrorKind(err, ErrUnauthorized) {
		return res, err
	}
	minter.Invalidate()
	tok, err = minter.GetToken(ctx)
	if err != nil {
		return zero, err
	}
	return fn(tok)
}

// RefreshCredentials fetches a fresh OpenVPN password + CA certificate from passage (7-day refresh or auth recovery).
func RefreshCredentials(ctx context.Context, client *Client, minter *TokenMinter, sec *HMASecret) (*HMASecret, error) {
	creds, err := WithToken(ctx, minter, func(token string) (*DeviceCredentials, error) {
		return client.FetchDeviceCredentials(ctx, sec.DeviceUDID, sec.TenantID, token)
	})
	if err != nil {
		return nil, err
	}
	updated := *sec
	updated.DeviceUDID = creds.DeviceUDID
	updated.DevicePassword = creds.DevicePassword
	updated.OpenVPNCACertificate = creds.OpenVPNCACertificate
	if rt := minter.RefreshToken(); rt != "" {
		updated.RefreshToken = rt
	}
	updated.CredentialsAtUnix = time.Now().UTC().Unix()
	return &updated, nil
}
