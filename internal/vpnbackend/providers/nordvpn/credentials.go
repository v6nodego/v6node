package nordvpn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultCredentialsURL = "https://api.nordvpn.com/v1/users/services/credentials"
	DefaultServicesURL    = "https://api.nordvpn.com/v1/users/services"
	NordLynxAddress       = "10.5.0.2/32"
	NordLynxPort          = 51820
)

var (
	accessTokenRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	wgKeyRe       = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
)

// NordSecret is the minimal derived lease secret pushed to a VPN Node (NEVER contains access token — C2/M7).
type NordSecret struct {
	PrivateKey string `json:"private_key"`
}

// IsAccessToken reports whether s looks like a 64-hex Nord Account access token.
func IsAccessToken(s string) bool { return accessTokenRe.MatchString(strings.TrimSpace(s)) }

// IsWGKey reports whether s looks like a valid 32-byte base64 WireGuard private key.
func IsWGKey(s string) bool { return wgKeyRe.MatchString(strings.TrimSpace(s)) }

// ResolvePrivateKey accepts either a static NordLynx WireGuard private key OR a 64-hex access token.
// If given an access token, it exchanges it ONCE against Nord's API, verifies the VPN subscription
// is not expired, and discards the access token immediately (only the private key is returned).
func ResolvePrivateKey(ctx context.Context, httpClient *http.Client, credInput string, credURL, svcURL string) (string, error) {
	cred := strings.TrimSpace(credInput)
	if IsWGKey(cred) {
		return cred, nil
	}
	if !IsAccessToken(cred) {
		return "", errors.New("nordvpn: nhập NordLynx private key (44 ký tự base64) hoặc Nord Access Token (64 ký tự hex)")
	}
	return ExchangeAccessToken(ctx, httpClient, cred, credURL, svcURL)
}

// ExchangeAccessToken exchanges a Nord Access Token for the static NordLynx WireGuard private key.
func ExchangeAccessToken(ctx context.Context, httpClient *http.Client, token, credURL, svcURL string) (string, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	if credURL == "" {
		credURL = DefaultCredentialsURL
	}
	if svcURL == "" {
		svcURL = DefaultServicesURL
	}

	authHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("token:"+token))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, credURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", authHdr)

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("nordvpn: không kết nối được API NordVPN: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", errors.New("nordvpn: access token bị từ chối hoặc đã hết hạn")
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("nordvpn: API trả về HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	var payload struct {
		NordlynxPrivateKey string `json:"nordlynx_private_key"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("nordvpn: lỗi đọc JSON credentials: %w", err)
	}
	if !IsWGKey(payload.NordlynxPrivateKey) {
		return "", errors.New("nordvpn: tài khoản không có NordLynx private key khả dụng")
	}

	// Best-effort subscription active check (matches proxy-farm credentials.ts)
	if active, known := checkVPNServiceActive(ctx, httpClient, svcURL, authHdr); known && !active {
		return "", errors.New("nordvpn: gói VPN của tài khoản này đã hết hạn")
	}
	return payload.NordlynxPrivateKey, nil
}

func checkVPNServiceActive(ctx context.Context, cli *http.Client, svcURL, authHdr string) (active bool, known bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svcURL, nil)
	if err != nil {
		return false, false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", authHdr)
	resp, err := cli.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return false, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return false, false
	}
	var list []struct {
		ExpiresAt string `json:"expires_at"`
		Service   struct {
			Identifier string `json:"identifier"`
		} `json:"service"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return false, false
	}
	now := time.Now().UTC()
	foundVPN := false
	for _, item := range list {
		if item.Service.Identifier != "vpn" {
			continue
		}
		foundVPN = true
		ts := strings.ReplaceAll(strings.TrimSpace(item.ExpiresAt), " ", "T") + "Z"
		if t, err := time.Parse(time.RFC3339, ts); err == nil && t.After(now) {
			return true, true
		}
	}
	if foundVPN {
		return false, true
	}
	return false, false
}

// DecodeNordSecret unmarshals a leased NordVPN secret JSON.
func DecodeNordSecret(raw string) (*NordSecret, error) {
	var s NordSecret
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, err
	}
	if !IsWGKey(s.PrivateKey) {
		return nil, errors.New("nordvpn: invalid leased private key")
	}
	return &s, nil
}
