package hma

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ErrorKind categorizes se-platform API errors so callers can retry or re-associate cleanly.
type ErrorKind string

const (
	ErrNetwork      ErrorKind = "network"
	ErrHTTP         ErrorKind = "http"
	ErrBadResponse  ErrorKind = "badResponse"
	ErrNoLicense    ErrorKind = "noLicense"
	ErrUnauthorized ErrorKind = "unauthorized"
	ErrGone         ErrorKind = "gone"
)

// SEError is a typed error from the Avast / se-platform APIs.
type SEError struct {
	Kind    ErrorKind
	Status  int
	Message string
}

func (e *SEError) Error() string {
	return fmt.Sprintf("hma (%s): %s", e.Kind, e.Message)
}

func IsErrorKind(err error, kinds ...ErrorKind) bool {
	var se *SEError
	if !errors.As(err, &se) {
		return false
	}
	for _, k := range kinds {
		if se.Kind == k {
			return true
		}
	}
	return false
}

// Endpoints allows overriding hosts in unit/E2E tests.
type Endpoints struct {
	SEHost           string
	AvastLicenseHost string
}

func (e Endpoints) seHost() string {
	if e.SEHost != "" {
		return strings.TrimRight(e.SEHost, "/")
	}
	return DefaultSEHost
}

func (e Endpoints) avastHost() string {
	if e.AvastLicenseHost != "" {
		return strings.TrimRight(e.AvastLicenseHost, "/")
	}
	return DefaultAvastLicenseHost
}

// Client speaks the HMA Avast/NLOK se-platform protocol (stateless request/response).
type Client struct {
	HTTP      *http.Client
	Endpoints Endpoints
}

// NewClient constructs a Client with sane timeouts.
func NewClient(httpClient *http.Client, endpoints Endpoints) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 25 * time.Second}
	}
	return &Client{HTTP: httpClient, Endpoints: endpoints}
}

type License struct {
	ID         string   `json:"id"`
	WalletKeys []string `json:"walletKeys"`
	Expires    int64    `json:"expires,omitempty"`
	Mode       string   `json:"mode,omitempty"`
}

type DeviceToken struct {
	DeviceUDID   string `json:"device_udid"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type DeviceCredentials struct {
	DeviceUDID           string `json:"device_udid"`
	DevicePassword       string `json:"device_password"`
	OpenVPNCACertificate string `json:"openvpn_ca_certificate"`
}

type GeoCity struct {
	LocationKey string `json:"location_key"`
	City        string `json:"city"`
	Active      bool   `json:"active"`
}

type GeoCountry struct {
	LocationKey string    `json:"location_key"`
	CountryCode string    `json:"country_code"`
	CountryName string    `json:"country_name"`
	Active      bool      `json:"active"`
	Cities      []GeoCity `json:"cities"`
}

type Gateway struct {
	IP          string `json:"ip"`
	Protocol    string `json:"protocol"`
	UDPPorts    []int  `json:"udp_ports,omitempty"`
	Ports       []int  `json:"ports,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	LocationKey string `json:"location_key,omitempty"`
	City        string `json:"city,omitempty"`
}

type DiscoverResult struct {
	Gateways    []Gateway `json:"gateways"`
	CurrentTime int64     `json:"current_time"`
	ExpiresAt   int64     `json:"expires_at"`
}

var udidTenantRe = regexp.MustCompile(`^U1\.([0-9a-fA-F-]{36})\.`)

// TenantOfUDID extracts the tenant GUID embedded in `U1.<tenant>.hma101.<hex>`.
func TenantOfUDID(udid string) string {
	m := udidTenantRe.FindStringSubmatch(udid)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

// ContainerIDOf strips hyphens from the Avast license ID as required by associate-license.
func ContainerIDOf(licenseID string) string {
	return strings.ReplaceAll(strings.TrimSpace(licenseID), "-", "")
}

type headerProfile string

const (
	profileRegister headerProfile = "register"
	profileGeos     headerProfile = "geos"
	profileAPI      headerProfile = "api"
)

func applySEHeaders(h http.Header, prof headerProfile, tenantID, authHeader string) {
	if tenantID == "" {
		tenantID = DefaultHMATenantID
	}
	h.Set("Accept", "application/json")
	if authHeader != "" {
		h.Set("Authorization", authHeader)
	}
	h.Set("Cache-Control", "no-cache")
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("SE-Client-API-Key", SEClientAPIKey)
	if prof != profileAPI {
		h.Set("SE-Client-Locale", "en-US")
	}
	h.Set("SE-Client-Name", SEClientName)
	h.Set("SE-Client-Type", SEClientType)
	h.Set("SE-Client-Version", SEClientVersion)
	if prof == profileRegister {
		h.Set("SE-Operating-System-Type", SEOstype)
		h.Set("SE-Operating-System-Version", SEOSVersion)
		h.Set("SE-Platform-ID", SEPlatformID)
		h.Set("SE-SDK-Version", SESDKVersion)
	}
	h.Set("User-Agent", SEClientName)
	h.Set("X-NLok-Tenant-ID", tenantID)
}

func (c *Client) doRequest(ctx context.Context, req *http.Request) ([]byte, error) {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &SEError{Kind: ErrNetwork, Message: err.Error()}
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if readErr != nil {
		return nil, &SEError{Kind: ErrNetwork, Message: readErr.Error()}
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, &SEError{Kind: ErrUnauthorized, Status: resp.StatusCode, Message: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	case resp.StatusCode == http.StatusGone:
		return nil, &SEError{Kind: ErrGone, Status: resp.StatusCode, Message: "HTTP 410 device removed"}
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		msg := strings.TrimSpace(string(body))
		if len(msg) > 512 {
			msg = msg[:512] + "…"
		}
		return nil, &SEError{Kind: ErrHTTP, Status: resp.StatusCode, Message: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, msg)}
	}
	return body, nil
}

type seEnvelope struct {
	Status struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"status"`
	Data json.RawMessage `json:"data"`
}

func unwrapEnvelope(raw []byte) (json.RawMessage, error) {
	var env seEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, &SEError{Kind: ErrBadResponse, Message: "invalid JSON response"}
	}
	if env.Status.Code != 0 {
		return nil, &SEError{Kind: ErrBadResponse, Message: fmt.Sprintf("status code %d: %s", env.Status.Code, env.Status.Message)}
	}
	if len(env.Data) == 0 {
		return json.RawMessage("{}"), nil
	}
	return env.Data, nil
}

// FetchLicense resolves an HMA license/wallet key to its Avast license container_id (step 1).
func (c *Client) FetchLicense(ctx context.Context, walletKey, deviceFingerprint string) (*License, error) {
	walletKey = strings.TrimSpace(walletKey)
	if walletKey == "" {
		return nil, &SEError{Kind: ErrNoLicense, Message: "license key không được để trống"}
	}
	payload, _ := json.Marshal(map[string]any{"walletKeys": []string{walletKey}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.Endpoints.avastHost()+"/v1/query/get-exact-application-licenses",
		bytes.NewReader(payload),
	)
	if err != nil {
		return nil, err
	}
	// Exact Vaar headers sent by the live HMA Windows client (intentionally no Content-Type)
	req.Header.Set("User-Agent", "Avast Antivirus")
	req.Header.Set("Vaar-Version", "0")
	req.Header.Set("Vaar-Header-App-Build-Version", AvastAppBuildVersion)
	req.Header.Set("Vaar-Header-App-Id", "00000000-0000-0000-0000-000000000000")
	req.Header.Set("Vaar-Header-App-IPM-Product", AvastAppIPMProduct)
	req.Header.Set("Vaar-Header-App-Product-Brand", AvastAppProductBrand)
	req.Header.Set("Vaar-Header-App-Product-Edition", AvastAppProductEdition)
	req.Header.Set("Vaar-Header-App-Product-Mode", AvastAppProductMode)
	req.Header.Set("Vaar-Header-Device-Id", deviceFingerprint)
	req.Header.Set("Vaar-Header-Device-Platform", "WIN")

	raw, err := c.doRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	var list []License
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, &SEError{Kind: ErrBadResponse, Message: "invalid Avast license JSON"}
	}
	for _, lic := range list {
		if lic.ID == "" {
			continue
		}
		for _, k := range lic.WalletKeys {
			if strings.EqualFold(strings.TrimSpace(k), walletKey) {
				cp := lic
				return &cp, nil
			}
		}
	}
	return nil, &SEError{Kind: ErrNoLicense, Message: "license key HMA không hợp lệ hoặc không tìm thấy gói đang hoạt động"}
}

// AssociateLicense binds (containerId, deviceFingerprint) and mints an elysium JWT + refresh token (step 2).
func (c *Client) AssociateLicense(ctx context.Context, containerID, deviceFingerprint, walletKey, tenantID string) (*DeviceToken, error) {
	payload, _ := json.Marshal(map[string]string{
		"container_id":       ContainerIDOf(containerID),
		"device_fingerprint": deviceFingerprint,
		"wallet_key":         strings.TrimSpace(walletKey),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.Endpoints.seHost()+"/aladdin/v1/authorization/associate-license",
		bytes.NewReader(payload),
	)
	if err != nil {
		return nil, err
	}
	applySEHeaders(req.Header, profileRegister, tenantID, "")

	raw, err := c.doRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	var out DeviceToken
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, &SEError{Kind: ErrBadResponse, Message: "invalid associate-license JSON"}
	}
	if out.DeviceUDID == "" || out.AccessToken == "" || out.RefreshToken == "" {
		return nil, &SEError{Kind: ErrBadResponse, Message: "associate-license missing device_udid/access_token/refresh_token"}
	}
	return &out, nil
}

// RenewToken exchanges a single-use refresh token for a fresh elysium JWT + new refresh token (step 6).
func (c *Client) RenewToken(ctx context.Context, deviceUDID, refreshToken, tenantID string) (*Tokens, error) {
	payload, _ := json.Marshal(map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.Endpoints.seHost()+"/elysium/v1/renew",
		bytes.NewReader(payload),
	)
	if err != nil {
		return nil, err
	}
	basic := base64.StdEncoding.EncodeToString([]byte(ElysiumRenewUser + ":" + deviceUDID))
	applySEHeaders(req.Header, profileAPI, tenantID, "Basic "+basic)

	raw, err := c.doRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	var top Tokens
	if err := json.Unmarshal(raw, &top); err == nil && top.AccessToken != "" && top.RefreshToken != "" {
		return &top, nil
	}
	// Tolerate envelope shape
	var wrapped struct {
		Data Tokens `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Data.AccessToken != "" && wrapped.Data.RefreshToken != "" {
		return &wrapped.Data, nil
	}
	return nil, &SEError{Kind: ErrBadResponse, Message: "elysium renew missing access_token/refresh_token"}
}

// FetchDeviceCredentials fetches the device's OpenVPN password + CA certificate from passage (step 3).
func (c *Client) FetchDeviceCredentials(ctx context.Context, deviceUDID, tenantID, bearerToken string) (*DeviceCredentials, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut,
		c.Endpoints.seHost()+"/passage/v6/devices/"+url.PathEscape(deviceUDID)+"/credentials",
		strings.NewReader("null"),
	)
	if err != nil {
		return nil, err
	}
	applySEHeaders(req.Header, profileAPI, tenantID, "Bearer "+bearerToken)

	raw, err := c.doRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	data, err := unwrapEnvelope(raw)
	if err != nil {
		return nil, err
	}
	var body struct {
		Credentials DeviceCredentials `json:"credentials"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, &SEError{Kind: ErrBadResponse, Message: "invalid passage credentials JSON"}
	}
	if body.Credentials.DeviceUDID == "" || body.Credentials.DevicePassword == "" || body.Credentials.OpenVPNCACertificate == "" {
		return nil, &SEError{Kind: ErrBadResponse, Message: "passage credentials missing device_udid/device_password/openvpn_ca_certificate"}
	}
	return &body.Credentials, nil
}

// FetchGeos fetches the complete country/city location list from se-platform (step 4, no auth required).
func (c *Client) FetchGeos(ctx context.Context, tenantID string) ([]GeoCountry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.Endpoints.seHost()+"/discovery/v12/geos",
		nil,
	)
	if err != nil {
		return nil, err
	}
	applySEHeaders(req.Header, profileGeos, tenantID, "")

	raw, err := c.doRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	data, err := unwrapEnvelope(raw)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Geos []struct {
			LocationKey  string `json:"location_key"`
			CountryCode  string `json:"country_code"`
			Country      string `json:"country"`
			LocationName string `json:"location_name"`
			State        string `json:"state"`
			Cities       []struct {
				LocationKey  string `json:"location_key"`
				LocationCity string `json:"location_city"`
				LocationName string `json:"location_name"`
				State        string `json:"state"`
			} `json:"cities"`
		} `json:"geos"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, &SEError{Kind: ErrBadResponse, Message: "invalid geos JSON"}
	}

	out := make([]GeoCountry, 0, len(parsed.Geos))
	for _, g := range parsed.Geos {
		if g.LocationKey == "" || (g.State != "" && g.State != "active") {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(g.CountryCode))
		if cc == "" {
			cc = strings.ToUpper(strings.TrimSpace(g.LocationKey))
		}
		cname := strings.TrimSpace(g.Country)
		if cname == "" {
			cname = strings.TrimSpace(g.LocationName)
		}
		cities := make([]GeoCity, 0, len(g.Cities))
		for _, ci := range g.Cities {
			if ci.LocationKey == "" {
				continue
			}
			cityName := strings.TrimSpace(ci.LocationCity)
			if cityName == "" {
				cityName = strings.TrimSpace(ci.LocationName)
			}
			cities = append(cities, GeoCity{
				LocationKey: ci.LocationKey,
				City:        cityName,
				Active:      ci.State == "" || ci.State == "active",
			})
		}
		out = append(out, GeoCountry{
			LocationKey: g.LocationKey,
			CountryCode: cc,
			CountryName: cname,
			Active:      true,
			Cities:      cities,
		})
	}
	return out, nil
}

// Discover fetches live gateway IPs for locationKey (step 5, requires Bearer JWT).
func (c *Client) Discover(ctx context.Context, locationKey, tenantID, bearerToken string) (*DiscoverResult, error) {
	u := c.Endpoints.seHost() + "/discovery/v9/discover?location_key=" + url.QueryEscape(StripPrefix(locationKey))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	applySEHeaders(req.Header, profileAPI, tenantID, "Bearer "+bearerToken)

	raw, err := c.doRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	data, err := unwrapEnvelope(raw)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		CurrentTime int64 `json:"current_time"`
		ExpiresAt   int64 `json:"expires_at"`
		IPs         []struct {
			IP       string `json:"ip"`
			Protocol string `json:"protocol"`
			Ports    []int  `json:"ports"`
			UDPPorts []int  `json:"udp_ports"`
			Geo      struct {
				CountryCode string `json:"country_code"`
				LocationKey string `json:"location_key"`
				City        string `json:"city"`
			} `json:"geo"`
		} `json:"ips"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, &SEError{Kind: ErrBadResponse, Message: "invalid discover JSON"}
	}
	gws := make([]Gateway, 0, len(parsed.IPs))
	for _, g := range parsed.IPs {
		if g.IP == "" || g.Protocol == "" {
			continue
		}
		gws = append(gws, Gateway{
			IP:          strings.TrimSpace(g.IP),
			Protocol:    strings.ToLower(strings.TrimSpace(g.Protocol)),
			Ports:       g.Ports,
			UDPPorts:    g.UDPPorts,
			CountryCode: strings.ToUpper(strings.TrimSpace(g.Geo.CountryCode)),
			LocationKey: strings.TrimSpace(g.Geo.LocationKey),
			City:        strings.TrimSpace(g.Geo.City),
		})
	}
	return &DiscoverResult{
		Gateways:    gws,
		CurrentTime: parsed.CurrentTime,
		ExpiresAt:   parsed.ExpiresAt,
	}, nil
}

// StripPrefix removes the `hma:` namespace prefix from a location key if present.
func StripPrefix(locKey string) string {
	return strings.TrimPrefix(strings.TrimSpace(locKey), "hma:")
}
