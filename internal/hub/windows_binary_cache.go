package hub

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"v6node/internal/installer"
	"v6node/internal/model"
	"v6node/internal/tunnel"
)

const windowsExitAssetName = "v6node-windows-amd64.exe"

// WindowsExitBinaryInfo describes the Hub-cached verified Windows Exit executable ready for distribution.
type WindowsExitBinaryInfo struct {
	Path    string
	Version string // normalized semver without leading "v", e.g. "1.9.0"
	SHA256  string // 64 lowercase hex
	Size    int64
}

// EnsureWindowsExitBinaryInfo ensures the verified Windows Exit base binary is cached on disk and returns
// its path, target version (matching HubVersion), file size, and cached SHA-256 checksum.
func (s *Service) EnsureWindowsExitBinaryInfo(ctx context.Context) (*WindowsExitBinaryInfo, error) {
	path, err := s.EnsureWindowsExitBaseBinary(ctx)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}

	s.winBinMu.Lock()
	defer s.winBinMu.Unlock()

	hashHex := ""
	if s.winBinHashPath == path && s.winBinHashSize == fi.Size() && s.winBinHashMod.Equal(fi.ModTime()) && len(s.winBinHashHex) == 64 {
		hashHex = s.winBinHashHex
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		buf := make([]byte, 32*1024)
		_, copyErr := io.CopyBuffer(h, f, buf)
		_ = f.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		hashHex = hex.EncodeToString(h.Sum(nil))
		s.winBinHashPath = path
		s.winBinHashSize = fi.Size()
		s.winBinHashMod = fi.ModTime()
		s.winBinHashHex = hashHex
	}

	ver := model.NormalizeVersion(HubVersion)
	if ver == "" {
		ver = "dev"
	}
	return &WindowsExitBinaryInfo{
		Path:    path,
		Version: ver,
		SHA256:  hashHex,
		Size:    fi.Size(),
	}, nil
}

// GetAutoUpdateSettings returns the Hub-level Windows Exit auto-update policy from hub_meta.
func (s *Service) GetAutoUpdateSettings(ctx context.Context) (enabled bool, idleOnly bool) {
	rawEn, _ := s.repo.GetMeta(ctx, "auto_update_windows_exit")
	rawIdle, _ := s.repo.GetMeta(ctx, "auto_update_idle_only")
	enabled = strings.EqualFold(strings.TrimSpace(rawEn), "true") || strings.TrimSpace(rawEn) == "1"
	idleOnly = true
	if strings.EqualFold(strings.TrimSpace(rawIdle), "false") || strings.TrimSpace(rawIdle) == "0" {
		idleOnly = false
	}
	return enabled, idleOnly
}

// GetFleetUpdateStatus computes current target version and counts of online outdated Windows Exit / Linux nodes.
func (s *Service) GetFleetUpdateStatus(ctx context.Context, allowed map[string]bool) (*model.FleetUpdateStatus, error) {
	target := model.NormalizeVersion(HubVersion)
	autoEn, idleOnly := s.GetAutoUpdateSettings(ctx)
	nodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	outWin, outLinux := 0, 0
	for _, n := range nodes {
		if n.Revoked || !s.broker.IsOnline(n.ID) {
			continue
		}
		if allowed != nil && !allowed[n.ID] {
			continue
		}
		if !model.IsOutdatedVersion(n.Version, target) {
			continue
		}
		if n.NodeKind == model.NodeKindExit && strings.EqualFold(n.OSType, "windows") {
			outWin++
		} else {
			outLinux++
		}
	}
	return &model.FleetUpdateStatus{
		HubVersion:            target,
		WindowsExitTarget:     target,
		AutoUpdateWindowsExit: autoEn,
		AutoUpdateIdleOnly:    idleOnly,
		OutdatedWindowsExits:  outWin,
		OutdatedLinuxNodes:    outLinux,
	}, nil
}

// EnsureWindowsExitBaseBinary guarantees a verified clean v6node-windows-amd64.exe
// exists on disk (either via explicit -windows-exit-bin override or cached in <DataDir>/cache/)
// without consuming RAM or recompiling per download.
func (s *Service) EnsureWindowsExitBaseBinary(ctx context.Context) (string, error) {
	s.winBinMu.Lock()
	defer s.winBinMu.Unlock()

	if override := strings.TrimSpace(s.cfg.WindowsExitBin); override != "" {
		if fi, err := os.Stat(override); err == nil && !fi.IsDir() && fi.Size() > 0 {
			return override, nil
		}
		return "", fmt.Errorf("không tìm thấy file windows-exit-bin cục bộ: %s", override)
	}
	if envBin := strings.TrimSpace(os.Getenv("V6NODE_WINDOWS_EXIT_BIN")); envBin != "" {
		if fi, err := os.Stat(envBin); err == nil && !fi.IsDir() && fi.Size() > 0 {
			return envBin, nil
		}
	}

	ver := strings.TrimPrefix(strings.TrimSpace(HubVersion), "v")
	tag := "latest"
	if ver != "" && ver != "dev" {
		tag = "v" + ver
	}

	cacheDir := filepath.Join(s.cfg.DataDir, "cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", fmt.Errorf("create binary cache dir: %w", err)
	}
	cachePath := filepath.Join(cacheDir, fmt.Sprintf("v6node-windows-amd64-%s.exe", tag))
	if fi, err := os.Stat(cachePath); err == nil && !fi.IsDir() && fi.Size() > 1024 {
		return cachePath, nil
	}

	repo := strings.TrimSpace(os.Getenv("V6NODE_GITHUB_REPO"))
	if repo == "" {
		repo = "v6nodego/v6node"
	}

	baseURLs := make([]string, 0, 2)
	if strings.TrimSpace(s.cfg.ReleaseBaseURL) != "" {
		baseURLs = append(baseURLs, strings.TrimRight(strings.TrimSpace(s.cfg.ReleaseBaseURL), "/"))
	} else {
		if tag != "latest" {
			baseURLs = append(baseURLs, fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, tag))
		}
		baseURLs = append(baseURLs, fmt.Sprintf("https://github.com/%s/releases/latest/download", repo))
	}

	dlCli := &http.Client{Timeout: 3 * time.Minute}
	var lastErr error
	for _, baseURL := range baseURLs {
		expectedHash, err := fetchExpectedSHA256(ctx, dlCli, baseURL+"/SHA256SUMS.txt", windowsExitAssetName)
		if err != nil {
			lastErr = err
			continue
		}
		tmpPath := cachePath + ".tmp"
		if err := downloadAndVerifyFile(ctx, dlCli, baseURL+"/"+windowsExitAssetName, tmpPath, expectedHash); err != nil {
			_ = os.Remove(tmpPath)
			lastErr = err
			continue
		}
		_ = os.Remove(cachePath)
		if err := os.Rename(tmpPath, cachePath); err != nil {
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("lưu file cache windows exit binary thất bại: %w", err)
		}
		pruneOldWindowsCache(cacheDir, filepath.Base(cachePath))
		s.logger.Info("cached verified Windows Exit base binary", "path", cachePath, "sha256", expectedHash[:16]+"...")
		return cachePath, nil
	}

	if lastErr == nil {
		lastErr = errors.New("không thể tải v6node-windows-amd64.exe từ GitHub Releases")
	}
	return "", fmt.Errorf("không tải được binary nền %s (có thể cấu hình -windows-exit-bin nếu Hub chạy mạng kín): %w", windowsExitAssetName, lastErr)
}

func fetchExpectedSHA256(ctx context.Context, cli *http.Client, sumsURL, assetName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sumsURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tải SHA256SUMS.txt trả về HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 256<<10))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) >= 2 {
			h := strings.ToLower(fields[0])
			name := strings.TrimPrefix(fields[1], "*")
			if name == assetName && len(h) == 64 {
				return h, nil
			}
		}
	}
	return "", fmt.Errorf("không tìm thấy SHA-256 cho %s trong SHA256SUMS.txt", assetName)
}

func downloadAndVerifyFile(ctx context.Context, cli *http.Client, binURL, dstTmp, expectedHex string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, binURL, nil)
	if err != nil {
		return err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("tải %s trả về HTTP %d", binURL, resp.StatusCode)
	}

	f, err := os.OpenFile(dstTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	buf := make([]byte, 32*1024)
	_, copyErr := io.CopyBuffer(io.MultiWriter(f, h), resp.Body, buf)
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}

	gotHex := hex.EncodeToString(h.Sum(nil))
	if gotHex != strings.ToLower(expectedHex) {
		return fmt.Errorf("SHA-256 không khớp cho %s (want=%s got=%s)", windowsExitAssetName, expectedHex, gotHex)
	}
	return nil
}

func pruneOldWindowsCache(cacheDir, keepName string) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if name != keepName && strings.HasPrefix(name, "v6node-windows-amd64-") && strings.HasSuffix(name, ".exe") {
			_ = os.Remove(filepath.Join(cacheDir, name))
		}
	}
}

func (s *Service) resolveInstallerHubURL(r *http.Request) string {
	if raw, _ := s.repo.GetMeta(r.Context(), "public_api_url"); strings.TrimSpace(raw) != "" {
		if clean, err := validatePublicHubURL(raw); err == nil && clean != "" {
			return clean
		}
	}
	if strings.TrimSpace(s.cfg.PublicAPIURL) != "" {
		if clean, err := validatePublicHubURL(s.cfg.PublicAPIURL); err == nil && clean != "" {
			return clean
		}
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	return scheme + "://" + host
}

func slugifyInstallerFile(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 && (r == '-' || r == '_' || r == ' ' || unicode.IsSpace(r)) {
			b.WriteByte('-')
			lastDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 32 {
		s = strings.TrimRight(s[:32], "-")
	}
	if s == "" {
		return "setup"
	}
	return s
}

func (s *Service) attachInstallerDownloadURL(r *http.Request, inst *model.ExitInstaller) {
	if inst == nil {
		return
	}
	if !inst.PublicDownload || inst.Revoked || inst.ShareToken == "" {
		inst.DownloadURL = ""
		return
	}
	baseURL := s.resolveInstallerHubURL(r)
	if baseURL == "" {
		inst.DownloadURL = ""
		return
	}
	inst.DownloadURL = baseURL + "/api/v1/d/" + inst.ShareToken
}

func isLinkPreviewBot(ua string) bool {
	u := strings.ToLower(ua)
	for _, bot := range []string{
		"telegrambot", "slackbot", "discordbot", "whatsapp",
		"facebookexternalhit", "twitterbot", "linkedinbot",
		"skypeuripreview", "viber", "zalo",
	} {
		if strings.Contains(u, bot) {
			return true
		}
	}
	return false
}

func writePublicDownloadError(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_, _ = fmt.Fprintf(w, `<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>v6node — Không thể tải bộ cài</title></head><body style="font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px"><div style="max-width:460px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:28px;text-align:center"><h2 style="margin:0 0 12px;color:#fda4af;font-size:20px">Không thể tải bộ cài Windows</h2><p style="margin:0;color:#cbd5e1;font-size:14px;line-height:1.6">%s</p></div></body></html>`, html.EscapeString(msg))
		return
	}
	writeErr(w, code, msg)
}

// ServePublicExitInstaller streams a stamped Windows .exe installer via an unauthenticated
// 192-bit share link (/api/v1/d/{token}) with rate limiting, anti-bot preview guard,
// and revocation/expiry/max_uses enforcement.
func (s *Service) ServePublicExitInstaller(w http.ResponseWriter, r *http.Request, rawShareTok string) {
	if isLinkPreviewBot(r.UserAgent()) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>v6node — Bộ cài 1-Click Windows NAT Exit (.exe)</title><meta property="og:title" content="v6node — Bộ cài Windows NAT Exit (.exe)"><meta property="og:description" content="Mở liên kết trên trình duyệt máy Windows để tải xuống file cài đặt tự động."></head><body>v6node Windows NAT Exit Installer</body></html>`)
		return
	}

	clientIP := tunnel.ExtractClientIP(r)
	if !s.downloadLimiter.Allow(clientIP) {
		writePublicDownloadError(w, r, http.StatusTooManyRequests, "Quá nhiều lượt tải từ IP của bạn. Vui lòng thử lại sau 1 phút.")
		return
	}

	inst, rawTok, err := s.repo.GetExitInstallerByShareToken(r.Context(), rawShareTok)
	if err != nil {
		writePublicDownloadError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	if inst == nil {
		writePublicDownloadError(w, r, http.StatusNotFound, "Liên kết tải bộ cài không tồn tại hoặc đã bị quản trị viên thay đổi.")
		return
	}
	if !inst.PublicDownload {
		writePublicDownloadError(w, r, http.StatusForbidden, "Liên kết tải công khai của bộ cài này đang bị tắt.")
		return
	}
	if inst.Revoked {
		writePublicDownloadError(w, r, http.StatusGone, "Bộ cài Windows này đã bị thu hồi trên Central Hub.")
		return
	}
	if inst.ExpiresAt != nil && time.Now().UTC().After(*inst.ExpiresAt) {
		writePublicDownloadError(w, r, http.StatusGone, "Bộ cài Windows này đã hết hạn sử dụng.")
		return
	}
	if inst.MaxUses > 0 && inst.UsedCount >= inst.MaxUses {
		writePublicDownloadError(w, r, http.StatusGone, "Bộ cài Windows này đã đạt giới hạn lượt cài đặt tối đa.")
		return
	}

	s.streamStampedExitInstaller(w, r, inst, rawTok, true)
}

// ServeStampedExitInstaller streams a deterministic PE-overlay-stamped v6node-exit-<slug>.exe
// directly to the authenticated admin browser using ~32 KiB RAM and zero recompilation.
func (s *Service) ServeStampedExitInstaller(w http.ResponseWriter, r *http.Request, installerID string) {
	inst, rawTok, err := s.repo.GetExitInstallerWithToken(r.Context(), installerID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if inst == nil {
		writeErr(w, http.StatusNotFound, "không tìm thấy bộ cài Exit")
		return
	}
	if inst.Revoked {
		writeErr(w, http.StatusBadRequest, "bộ cài Exit này đã bị thu hồi — hãy tạo bộ cài mới")
		return
	}
	if inst.ExpiresAt != nil && time.Now().UTC().After(*inst.ExpiresAt) {
		writeErr(w, http.StatusBadRequest, "bộ cài Exit này đã hết hạn sử dụng")
		return
	}

	s.streamStampedExitInstaller(w, r, inst, rawTok, false)
}

func (s *Service) streamStampedExitInstaller(w http.ResponseWriter, r *http.Request, inst *model.ExitInstaller, rawTok string, publicView bool) {
	fail := func(code int, msg string) {
		if publicView {
			writePublicDownloadError(w, r, code, msg)
		} else {
			writeErr(w, code, msg)
		}
	}

	hubURL := s.resolveInstallerHubURL(r)
	if hubURL == "" {
		fail(http.StatusBadRequest, "chưa cấu hình public_api_url cho Hub")
		return
	}

	basePath, err := s.EnsureWindowsExitBaseBinary(r.Context())
	if err != nil {
		fail(http.StatusBadGateway, err.Error())
		return
	}
	f, err := os.Open(basePath)
	if err != nil {
		fail(http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()

	cfg := installer.EmbeddedExitConfig{
		HubURL:         hubURL,
		EnrollToken:    rawTok,
		RelayTransport: inst.RelayTransport,
		InstallMode:    inst.InstallMode,
		AllowInsecure:  strings.HasPrefix(hubURL, "http://"),
		InstallerName:  inst.Name,
	}
	totalLen, err := installer.StampedSize(f, cfg)
	if err != nil {
		fail(http.StatusInternalServerError, err.Error())
		return
	}

	fileName := fmt.Sprintf("v6node-exit-%s.exe", slugifyInstallerFile(inst.Name))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.Header().Set("Content-Length", strconv.FormatInt(totalLen, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	if r.Method == http.MethodHead {
		return
	}
	if _, err := installer.StampStream(w, f, cfg); err != nil {
		s.logger.Warn("stream stamped exit installer failed", "installer_id", inst.ID, "err", err)
	}
}
