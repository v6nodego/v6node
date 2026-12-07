package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// DNSClient abstracts Cloudflare DNS A-record operations for testability.
type DNSClient interface {
	UpsertARecord(ctx context.Context, apiToken, zoneID, fqdn, ipv4, existingRecordID string) (recordID string, err error)
	DeleteRecord(ctx context.Context, apiToken, zoneID, recordID string) error
}

// Client implements DNSClient against Cloudflare API v4 (TTL 60s, Gray Cloud / proxied=false).
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

// NewClient constructs a Cloudflare DNS API client.
func NewClient() *Client {
	return &Client{
		BaseURL: "https://api.cloudflare.com/client/v4",
		HTTPClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

type cfRecordPayload struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

type cfResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

type cfRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

// UpsertARecord creates or updates a Gray-Cloud (proxied=false) A record with TTL 60s.
func (c *Client) UpsertARecord(ctx context.Context, apiToken, zoneID, fqdn, ipv4, existingRecordID string) (string, error) {
	if apiToken == "" || zoneID == "" || fqdn == "" || ipv4 == "" {
		return "", fmt.Errorf("cloudflare upsert missing required fields")
	}

	recordID := existingRecordID
	if recordID == "" {
		found, err := c.findARecord(ctx, apiToken, zoneID, fqdn)
		if err == nil && found != "" {
			recordID = found
		}
	}

	payload := cfRecordPayload{
		Type:    "A",
		Name:    fqdn,
		Content: ipv4,
		TTL:     60,
		Proxied: false, // Gray Cloud mandatory for direct proxy TCP traffic
	}
	body, _ := json.Marshal(payload)

	method := http.MethodPost
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records", c.BaseURL, url.PathEscape(zoneID))
	if recordID != "" {
		method = http.MethodPut
		endpoint = fmt.Sprintf("%s/zones/%s/dns_records/%s", c.BaseURL, url.PathEscape(zoneID), url.PathEscape(recordID))
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	var cfResp cfResponse
	if err := json.Unmarshal(raw, &cfResp); err != nil {
		return "", fmt.Errorf("cloudflare response decode (%d): %w", resp.StatusCode, err)
	}
	if !cfResp.Success {
		if len(cfResp.Errors) > 0 {
			return "", fmt.Errorf("cloudflare api error %d: %s", cfResp.Errors[0].Code, cfResp.Errors[0].Message)
		}
		return "", fmt.Errorf("cloudflare api returned HTTP %d", resp.StatusCode)
	}
	var rec cfRecord
	if err := json.Unmarshal(cfResp.Result, &rec); err != nil {
		return recordID, nil
	}
	return rec.ID, nil
}

func (c *Client) findARecord(ctx context.Context, apiToken, zoneID, fqdn string) (string, error) {
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records?type=A&name=%s",
		c.BaseURL, url.PathEscape(zoneID), url.QueryEscape(fqdn))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var cfResp cfResponse
	if err := json.Unmarshal(raw, &cfResp); err != nil || !cfResp.Success {
		return "", fmt.Errorf("lookup failed")
	}
	var recs []cfRecord
	if err := json.Unmarshal(cfResp.Result, &recs); err != nil || len(recs) == 0 {
		return "", nil
	}
	return recs[0].ID, nil
}

// DeleteRecord removes an existing DNS record from a Cloudflare zone.
func (c *Client) DeleteRecord(ctx context.Context, apiToken, zoneID, recordID string) error {
	if apiToken == "" || zoneID == "" || recordID == "" {
		return nil
	}
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records/%s", c.BaseURL, url.PathEscape(zoneID), url.PathEscape(recordID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("cloudflare delete returned HTTP %d", resp.StatusCode)
	}
	return nil
}
