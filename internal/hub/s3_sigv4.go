package hub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"v6node/internal/proxyengine"
)

// S3PutConfig configures a pure-Go AWS Signature V4 PUT upload to S3 / Cloudflare R2 / MinIO.
type S3PutConfig struct {
	Endpoint              string // e.g. https://<account>.r2.cloudflarestorage.com or https://s3.us-east-1.amazonaws.com
	Bucket                string
	Region                string // e.g. auto (Cloudflare R2) or us-east-1
	Prefix                string // optional key prefix, e.g. v6node-backups/
	AccessKeyID           string
	SecretAccessKey       string
	AllowInsecureForTests bool // ONLY set by unit tests targeting local httptest.Server
}

// ValidateS3Endpoint verifies the endpoint URL scheme and rejects private/loopback targets (SSRF guard).
func ValidateS3Endpoint(rawEndpoint string, allowInsecure bool) (*url.URL, error) {
	ep := strings.TrimSpace(rawEndpoint)
	if ep == "" {
		return nil, errors.New("backup_s3_endpoint không được để trống")
	}
	u, err := url.Parse(ep)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("backup_s3_endpoint không hợp lệ: %q", rawEndpoint)
	}
	if !allowInsecure && !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("backup_s3_endpoint bắt buộc dùng HTTPS")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("scheme S3 không hợp lệ: %q", u.Scheme)
	}
	if !allowInsecure {
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") {
			return nil, errors.New("backup_s3_endpoint không được trỏ tới localhost")
		}
		if ip, perr := netip.ParseAddr(host); perr == nil {
			guard := proxyengine.NewSSRFGuard(false)
			if err := guard.CheckAddr(ip.Unmap(), 443); err != nil {
				return nil, fmt.Errorf("backup_s3_endpoint bị chặn bởi chính sách chống SSRF: %w", err)
			}
		}
	}
	return u, nil
}

// UploadFileS3SigV4 uploads localFilePath via HTTP PUT using path-style AWS Signature Version 4.
// Uses zero external SDK dependencies (CGO_ENABLED=0 safe) and validates target IPs against SSRF at dial time.
func UploadFileS3SigV4(ctx context.Context, cfg S3PutConfig, objectName, localFilePath string) error {
	u, err := ValidateS3Endpoint(cfg.Endpoint, cfg.AllowInsecureForTests)
	if err != nil {
		return err
	}
	bucket := strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	if bucket == "" {
		return errors.New("backup_s3_bucket không được để trống")
	}
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.SecretAccessKey) == "" {
		return errors.New("thiếu S3 Access Key hoặc Secret Key")
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "auto"
	}

	payload, err := os.ReadFile(localFilePath)
	if err != nil {
		return fmt.Errorf("đọc file backup để upload S3: %w", err)
	}
	payloadHashBytes := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadHashBytes[:])

	prefix := strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	objectKey := strings.TrimLeft(objectName, "/")
	if prefix != "" {
		objectKey = prefix + "/" + objectKey
	}

	basePath := strings.TrimRight(u.Path, "/")
	rawPath := basePath + "/" + bucket + "/" + objectKey
	encodedPath := awsURIEncodePath(rawPath)

	targetURL := fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, encodedPath)
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	hostHeader := u.Host
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", hostHeader, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		http.MethodPut,
		encodedPath,
		"", // empty query string
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	crHash := sha256.Sum256([]byte(canonicalRequest))
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	signingKey := awsSigV4Key(cfg.SecretAccessKey, dateStamp, region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		strings.TrimSpace(cfg.AccessKeyID), credentialScope, signedHeaders, signature)

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Authorization", authHeader)

	guard := proxyengine.NewSSRFGuard(false)
	if cfg.AllowInsecureForTests {
		guard.SetAllowLoopbackForTests(true)
	}
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, portStr, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return splitErr
			}
			ip, parseErr := netip.ParseAddr(host)
			if parseErr != nil {
				return parseErr
			}
			port := 443
			_, _ = fmt.Sscanf(portStr, "%d", &port)
			return guard.CheckAddr(ip.Unmap(), port)
		},
	}
	client := &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			ResponseHeaderTimeout: 30 * time.Second,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("upload S3 thất bại: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("S3 trả về HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func awsSigV4Key(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func awsURIEncodePath(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		segs[i] = awsURIEncodeSegment(seg)
	}
	return strings.Join(segs, "/")
}

func awsURIEncodeSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
