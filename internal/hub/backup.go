package hub

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"v6node/internal/auth"
	"v6node/internal/db"
	"v6node/internal/model"
)

const (
	// BackupFileMagic prefixes every AES-256-GCM encrypted backup file (.db.gz.enc).
	BackupFileMagic = "V6NBAK01"

	maxTelegramDocumentBytes = 45 << 20 // 45 MiB safety cap below Telegram's 50 MiB limit
	defaultBackupIntervalHrs = 24
	defaultBackupRetention   = 7
)

// EncryptBackupFile encrypts srcPath (.db.gz) into dstPath (.db.gz.enc) using AES-256-GCM with BackupFileMagic header & AAD.
func EncryptBackupFile(box *auth.CipherBox, srcPath, dstPath string) error {
	if box == nil {
		return errors.New("master key cipher is nil")
	}
	plain, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("read backup source: %w", err)
	}
	sealed, err := box.EncryptBytes(plain, []byte(BackupFileMagic))
	if err != nil {
		return fmt.Errorf("encrypt backup: %w", err)
	}
	out := make([]byte, 0, len(BackupFileMagic)+len(sealed))
	out = append(out, BackupFileMagic...)
	out = append(out, sealed...)
	tmp := dstPath + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

// DecryptBackupFile decrypts srcPath (.db.gz.enc) back to dstPath (.db.gz) using the Hub master.key.
func DecryptBackupFile(box *auth.CipherBox, srcPath, dstPath string) error {
	if box == nil {
		return errors.New("master key cipher is nil")
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("đọc file backup mã hóa: %w", err)
	}
	if len(raw) <= len(BackupFileMagic) || string(raw[:len(BackupFileMagic)]) != BackupFileMagic {
		return errors.New("định dạng file không hợp lệ (thiếu header V6NBAK01)")
	}
	plain, err := box.DecryptBytes(raw[len(BackupFileMagic):], []byte(BackupFileMagic))
	if err != nil {
		return fmt.Errorf("giải mã thất bại (sai master.key hoặc file bị hỏng): %w", err)
	}
	tmp := dstPath + ".tmp"
	if err := os.WriteFile(tmp, plain, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

// BackupSettingsUpdateRequest carries optional fields to update scheduled Hub backup configuration.
type BackupSettingsUpdateRequest struct {
	Enabled         *bool   `json:"backup_enabled,omitempty"`
	IntervalHours   *int    `json:"backup_interval_hours,omitempty"`
	RetentionCount  *int    `json:"backup_retention_count,omitempty"`
	SendTelegram    *bool   `json:"backup_send_telegram,omitempty"`
	EncryptExternal *bool   `json:"backup_encrypt_external,omitempty"`
	S3Enabled       *bool   `json:"backup_s3_enabled,omitempty"`
	S3Endpoint      *string `json:"backup_s3_endpoint,omitempty"`
	S3Bucket        *string `json:"backup_s3_bucket,omitempty"`
	S3Region        *string `json:"backup_s3_region,omitempty"`
	S3Prefix        *string `json:"backup_s3_prefix,omitempty"`
	S3AccessKey     *string `json:"backup_s3_access_key,omitempty"`
	S3SecretKey     *string `json:"backup_s3_secret_key,omitempty"`
}

func (s *Service) backupDir() string {
	return filepath.Join(s.cfg.DataDir, "backups")
}

// GetBackupSettings loads the current Hub Auto-Backup configuration with safe defaults.
func (s *Service) GetBackupSettings(ctx context.Context) model.BackupSettings {
	enabledStr, _ := s.repo.GetMeta(ctx, "backup_enabled")
	intervalStr, _ := s.repo.GetMeta(ctx, "backup_interval_hours")
	retentionStr, _ := s.repo.GetMeta(ctx, "backup_retention_count")
	sendTgStr, _ := s.repo.GetMeta(ctx, "backup_send_telegram")
	encExtStr, _ := s.repo.GetMeta(ctx, "backup_encrypt_external")
	s3EnabledStr, _ := s.repo.GetMeta(ctx, "backup_s3_enabled")
	s3Endpoint, _ := s.repo.GetMeta(ctx, "backup_s3_endpoint")
	s3Bucket, _ := s.repo.GetMeta(ctx, "backup_s3_bucket")
	s3Region, _ := s.repo.GetMeta(ctx, "backup_s3_region")
	s3Prefix, _ := s.repo.GetMeta(ctx, "backup_s3_prefix")
	s3AccEnc, _ := s.repo.GetMeta(ctx, "backup_s3_access_key_enc")
	s3SecEnc, _ := s.repo.GetMeta(ctx, "backup_s3_secret_key_enc")

	intervalHrs, _ := strconv.Atoi(intervalStr)
	if intervalHrs <= 0 {
		intervalHrs = defaultBackupIntervalHrs
	}
	retention, _ := strconv.Atoi(retentionStr)
	if retention <= 0 {
		retention = defaultBackupRetention
	}
	// EncryptExternal defaults to true (zero plaintext DB leaves the Hub by default!)
	encExt := true
	if encExtStr != "" {
		encExt = encExtStr == "true" || encExtStr == "1"
	}
	if s3Region == "" {
		s3Region = "auto"
	}
	return model.BackupSettings{
		Enabled:         enabledStr == "true" || enabledStr == "1",
		IntervalHours:   intervalHrs,
		RetentionCount:  retention,
		SendTelegram:    sendTgStr == "true" || sendTgStr == "1",
		EncryptExternal: encExt,
		S3Enabled:       s3EnabledStr == "true" || s3EnabledStr == "1",
		S3Endpoint:      s3Endpoint,
		S3Bucket:        s3Bucket,
		S3Region:        s3Region,
		S3Prefix:        s3Prefix,
		S3HasAccessKey:  s3AccEnc != "",
		S3HasSecretKey:  s3SecEnc != "",
	}
}

// SaveBackupSettings validates and persists backup settings (encrypting S3 keys via AES-256-GCM).
func (s *Service) SaveBackupSettings(ctx context.Context, req BackupSettingsUpdateRequest) error {
	if req.IntervalHours != nil {
		v := *req.IntervalHours
		if v < 1 || v > 720 {
			return errors.New("backup_interval_hours phải nằm trong khoảng 1 đến 720 giờ")
		}
		if err := s.repo.SetMeta(ctx, "backup_interval_hours", strconv.Itoa(v)); err != nil {
			return err
		}
	}
	if req.RetentionCount != nil {
		v := *req.RetentionCount
		if v < 1 || v > 100 {
			return errors.New("backup_retention_count phải nằm trong khoảng 1 đến 100 bản")
		}
		if err := s.repo.SetMeta(ctx, "backup_retention_count", strconv.Itoa(v)); err != nil {
			return err
		}
	}
	if req.Enabled != nil {
		if err := s.repo.SetMeta(ctx, "backup_enabled", strconv.FormatBool(*req.Enabled)); err != nil {
			return err
		}
	}
	if req.SendTelegram != nil {
		if err := s.repo.SetMeta(ctx, "backup_send_telegram", strconv.FormatBool(*req.SendTelegram)); err != nil {
			return err
		}
	}
	if req.EncryptExternal != nil {
		if err := s.repo.SetMeta(ctx, "backup_encrypt_external", strconv.FormatBool(*req.EncryptExternal)); err != nil {
			return err
		}
	}
	if req.S3Endpoint != nil {
		ep := strings.TrimSpace(*req.S3Endpoint)
		if ep != "" {
			if _, err := ValidateS3Endpoint(ep, s.cfg.AllowInsecureBackupTests); err != nil {
				return err
			}
		}
		if err := s.repo.SetMeta(ctx, "backup_s3_endpoint", ep); err != nil {
			return err
		}
	}
	if req.S3Bucket != nil {
		if err := s.repo.SetMeta(ctx, "backup_s3_bucket", strings.TrimSpace(*req.S3Bucket)); err != nil {
			return err
		}
	}
	if req.S3Region != nil {
		if err := s.repo.SetMeta(ctx, "backup_s3_region", strings.TrimSpace(*req.S3Region)); err != nil {
			return err
		}
	}
	if req.S3Prefix != nil {
		if err := s.repo.SetMeta(ctx, "backup_s3_prefix", strings.TrimSpace(*req.S3Prefix)); err != nil {
			return err
		}
	}
	if req.S3AccessKey != nil {
		v := strings.TrimSpace(*req.S3AccessKey)
		if v != "" {
			if err := s.repo.SetSecretMeta(ctx, "backup_s3_access_key_enc", v); err != nil {
				return err
			}
		}
	}
	if req.S3SecretKey != nil {
		v := strings.TrimSpace(*req.S3SecretKey)
		if v != "" {
			if err := s.repo.SetSecretMeta(ctx, "backup_s3_secret_key_enc", v); err != nil {
				return err
			}
		}
	}
	if req.S3Enabled != nil {
		if *req.S3Enabled {
			cur := s.GetBackupSettings(ctx)
			if strings.TrimSpace(cur.S3Endpoint) == "" || strings.TrimSpace(cur.S3Bucket) == "" {
				return errors.New("cần điền S3 Endpoint và Bucket trước khi bật backup S3/R2")
			}
			if !cur.S3HasAccessKey || !cur.S3HasSecretKey {
				return errors.New("cần điền S3 Access Key và Secret Key trước khi bật backup S3/R2")
			}
		}
		if err := s.repo.SetMeta(ctx, "backup_s3_enabled", strconv.FormatBool(*req.S3Enabled)); err != nil {
			return err
		}
	}
	return nil
}

// ListBackupFiles returns all local backup archives in <DataDir>/backups/ sorted newest first.
func (s *Service) ListBackupFiles() ([]model.BackupFileInfo, error) {
	dir := s.backupDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.BackupFileInfo{}, nil
		}
		return nil, err
	}
	out := make([]model.BackupFileInfo, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !isAllowedBackupFilename(name) {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		out = append(out, model.BackupFileInfo{
			Filename:  name,
			SizeBytes: info.Size(),
			Encrypted: strings.HasSuffix(name, ".enc"),
			CreatedAt: info.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].Filename > out[j].Filename
	})
	return out, nil
}

func isAllowedBackupFilename(name string) bool {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
		return false
	}
	if !strings.HasPrefix(name, "v6node-hub-") {
		return false
	}
	return strings.HasSuffix(name, ".db.gz") || strings.HasSuffix(name, ".db.gz.enc")
}

// ResolveBackupFilePath validates a backup filename strictly against path traversal and returns its absolute path.
func (s *Service) ResolveBackupFilePath(filename string) (string, error) {
	clean := filepath.Base(strings.TrimSpace(filename))
	if clean != filename || !isAllowedBackupFilename(clean) {
		return "", errors.New("tên file backup không hợp lệ")
	}
	full := filepath.Join(s.backupDir(), clean)
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		return "", os.ErrNotExist
	}
	return full, nil
}

// DeleteBackupFile removes one local backup archive safely.
func (s *Service) DeleteBackupFile(filename string) error {
	full, err := s.ResolveBackupFilePath(filename)
	if err != nil {
		return err
	}
	return os.Remove(full)
}

// BackupStatus returns current backup settings, last run status, and local archive inventory.
func (s *Service) BackupStatus(ctx context.Context) model.BackupStatusResponse {
	files, _ := s.ListBackupFiles()
	resp := model.BackupStatusResponse{
		Settings: s.GetBackupSettings(ctx),
		Files:    files,
	}
	if raw, _ := s.repo.GetMeta(ctx, "backup_last_run_at"); raw != "" {
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			resp.LastRunAt = &t
		}
	}
	resp.LastStatus, _ = s.repo.GetMeta(ctx, "backup_last_status")
	resp.LastFile, _ = s.repo.GetMeta(ctx, "backup_last_file")
	if sz, _ := s.repo.GetMeta(ctx, "backup_last_size"); sz != "" {
		resp.LastSize, _ = strconv.ParseInt(sz, 10, 64)
	}
	resp.LastError, _ = s.repo.GetMeta(ctx, "backup_last_error")
	return resp
}

// RunBackupNow performs a hot SQLite VACUUM INTO backup, gzip compresses it, enforces local retention,
// and optionally encrypts (.db.gz.enc) & uploads to Telegram and/or S3/R2.
func (s *Service) RunBackupNow(ctx context.Context, trigger string) (model.BackupStatusResponse, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()

	if trigger == "" {
		trigger = "manual"
	}
	cfg := s.GetBackupSettings(ctx)
	dir := s.backupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return s.recordBackupOutcome(ctx, "failed", "", 0, err.Error()), err
	}

	now := time.Now().UTC()
	stamp := now.Format("20060102-150405Z")
	tmpDB := filepath.Join(dir, fmt.Sprintf(".tmp-%s-%d.db", stamp, now.UnixNano()%100000))
	defer os.Remove(tmpDB)

	// Hot online SQLite backup (WAL-safe, consistent snapshot without locking readers/writers).
	if err := db.VacuumInto(ctx, s.repo.DB(), tmpDB); err != nil {
		errMsg := fmt.Sprintf("VACUUM INTO thất bại: %v", err)
		s.logger.Error("hub backup vacuum failed", "trigger", trigger, "err", err)
		_ = s.repo.RecordAlert(ctx, "warning", "backup", "", "Sao lưu Hub DB thất bại: "+errMsg)
		return s.recordBackupOutcome(ctx, "failed", "", 0, errMsg), err
	}

	gzName := fmt.Sprintf("v6node-hub-%s.db.gz", stamp)
	gzPath := filepath.Join(dir, gzName)
	gzTmp := gzPath + ".tmp"
	shaHex, gzSize, err := gzipFileAndHash(tmpDB, gzTmp)
	if err != nil {
		_ = os.Remove(gzTmp)
		errMsg := fmt.Sprintf("nén gzip thất bại: %v", err)
		s.logger.Error("hub backup gzip failed", "trigger", trigger, "err", err)
		return s.recordBackupOutcome(ctx, "failed", "", 0, errMsg), err
	}
	if err := os.Chmod(gzTmp, 0o600); err != nil {
		// Best effort on Windows
		_ = err
	}
	if err := os.Rename(gzTmp, gzPath); err != nil {
		_ = os.Remove(gzTmp)
		return s.recordBackupOutcome(ctx, "failed", "", 0, err.Error()), err
	}
	// Remove temporary raw SQLite file immediately after compression.
	_ = os.Remove(tmpDB)

	// Rotate local backups beyond retention count.
	s.pruneLocalBackups(cfg.RetentionCount)

	// Count nodes & proxies for informative backup metadata.
	nodes, _ := s.repo.ListNodes(ctx)
	totalProxies := 0
	for _, n := range nodes {
		totalProxies += n.ProxyCount
	}

	// Prepare external upload file (.db.gz.enc when EncryptExternal is enabled).
	uploadPath := gzPath
	uploadName := gzName
	uploadSHA := shaHex
	uploadSize := gzSize
	var cleanupEnc string
	if (cfg.SendTelegram || cfg.S3Enabled) && cfg.EncryptExternal {
		encName := gzName + ".enc"
		encPath := filepath.Join(dir, ".upload-"+encName)
		if err := EncryptBackupFile(s.cipher, gzPath, encPath); err != nil {
			errMsg := fmt.Sprintf("mã hóa backup thất bại: %v", err)
			s.logger.Error("hub backup encrypt failed", "err", err)
			return s.recordBackupOutcome(ctx, "partial", gzName, gzSize, errMsg), err
		}
		cleanupEnc = encPath
		defer os.Remove(cleanupEnc)
		uploadPath = encPath
		uploadName = encName
		if st, serr := os.Stat(encPath); serr == nil {
			uploadSize = st.Size()
		}
		if h, herr := sha256FileHex(encPath); herr == nil {
			uploadSHA = h
		}
	}

	var extErrs []string

	// External destination #1: Telegram sendDocument
	if cfg.SendTelegram {
		if uploadSize > maxTelegramDocumentBytes {
			extErrs = append(extErrs, fmt.Sprintf("Telegram: file %s vượt giới hạn 45 MiB", formatBytesSimple(uploadSize)))
		} else {
			caption := fmt.Sprintf("💾 v6node Hub Backup (%s)\nFile: %s (%s)\nNodes: %d | Proxies: %d\nSHA-256: %s",
				now.Format("2006-01-02 15:04:05 UTC"),
				uploadName, formatBytesSimple(uploadSize),
				len(nodes), totalProxies,
				shortHex(uploadSHA, 16),
			)
			if cfg.EncryptExternal {
				caption += "\n🔐 Đã mã hóa AES-256-GCM (giải mã bằng: v6node-hub decrypt-backup)"
			}
			if err := s.sendTelegramDocument(ctx, uploadPath, uploadName, caption); err != nil {
				s.logger.Warn("hub backup telegram upload failed", "err", err)
				extErrs = append(extErrs, "Telegram: "+err.Error())
			}
		}
	}

	// External destination #2: S3 / Cloudflare R2 SigV4 PUT
	if cfg.S3Enabled {
		accKey, _ := s.repo.GetSecretMeta(ctx, "backup_s3_access_key_enc")
		secKey, _ := s.repo.GetSecretMeta(ctx, "backup_s3_secret_key_enc")
		err := UploadFileS3SigV4(ctx, S3PutConfig{
			Endpoint:              cfg.S3Endpoint,
			Bucket:                cfg.S3Bucket,
			Region:                cfg.S3Region,
			Prefix:                cfg.S3Prefix,
			AccessKeyID:           accKey,
			SecretAccessKey:       secKey,
			AllowInsecureForTests: s.cfg.AllowInsecureBackupTests,
		}, uploadName, uploadPath)
		if err != nil {
			s.logger.Warn("hub backup s3 upload failed", "err", err)
			extErrs = append(extErrs, "S3/R2: "+err.Error())
		}
	}

	if len(extErrs) > 0 {
		errSummary := strings.Join(extErrs, "; ")
		_ = s.repo.RecordAlert(ctx, "warning", "backup", "", "Sao lưu cục bộ thành công nhưng đẩy ra ngoài lỗi: "+errSummary)
		s.logger.Warn("hub backup completed partially", "trigger", trigger, "file", gzName, "size", gzSize, "err", errSummary)
		return s.recordBackupOutcome(ctx, "partial", gzName, gzSize, errSummary), nil
	}

	s.logger.Info("hub backup completed", "trigger", trigger, "file", gzName, "size", gzSize, "telegram", cfg.SendTelegram, "s3", cfg.S3Enabled, "encrypted", cfg.EncryptExternal)
	return s.recordBackupOutcome(ctx, "ok", gzName, gzSize, ""), nil
}

func (s *Service) recordBackupOutcome(ctx context.Context, status, filename string, size int64, errMsg string) model.BackupStatusResponse {
	now := time.Now().UTC()
	_ = s.repo.SetMeta(ctx, "backup_last_run_at", now.Format(time.RFC3339Nano))
	_ = s.repo.SetMeta(ctx, "backup_last_status", status)
	if filename != "" {
		_ = s.repo.SetMeta(ctx, "backup_last_file", filename)
		_ = s.repo.SetMeta(ctx, "backup_last_size", strconv.FormatInt(size, 10))
	}
	_ = s.repo.SetMeta(ctx, "backup_last_error", errMsg)
	return s.BackupStatus(ctx)
}

func (s *Service) pruneLocalBackups(retention int) {
	if retention < 1 {
		retention = defaultBackupRetention
	}
	files, err := s.ListBackupFiles()
	if err != nil || len(files) <= retention {
		return
	}
	for _, f := range files[retention:] {
		_ = os.Remove(filepath.Join(s.backupDir(), f.Filename))
	}
}

func (s *Service) sendTelegramDocument(ctx context.Context, filePath, fileName, caption string) error {
	token, _ := s.repo.GetSecretMeta(ctx, "telegram_bot_token")
	chatID, _ := s.repo.GetMeta(ctx, "telegram_chat_id")
	if token == "" || chatID == "" {
		return errors.New("chưa cấu hình Telegram Bot Token hoặc Chat ID")
	}

	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("chat_id", chatID)
	_ = mw.WriteField("caption", caption)
	part, err := mw.CreateFormFile("document", fileName)
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, f); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	apiBase := strings.TrimRight(s.cfg.TelegramAPIBase, "/")
	if apiBase == "" {
		apiBase = "https://api.telegram.org"
	}
	reqCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, apiBase+"/bot"+token+"/sendDocument", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	cli := &http.Client{Timeout: 90 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("telegram sendDocument HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (s *Service) backupLoop() {
	defer s.bgWG.Done()
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			cfg := s.GetBackupSettings(s.ctx)
			if !cfg.Enabled {
				continue
			}
			interval := time.Duration(cfg.IntervalHours) * time.Hour
			if interval < time.Hour {
				interval = time.Hour
			}
			lastStr, _ := s.repo.GetMeta(s.ctx, "backup_last_run_at")
			due := true
			if lastStr != "" {
				if lastRun, err := time.Parse(time.RFC3339Nano, lastStr); err == nil {
					if time.Since(lastRun) < interval {
						due = false
					}
				}
			}
			if !due {
				continue
			}
			runCtx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
			_, _ = s.RunBackupNow(runCtx, "scheduled")
			cancel()
		}
	}
}

func gzipFileAndHash(srcPath, dstPath string) (string, int64, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	hasher := sha256.New()
	cw := &countingBackupWriter{w: io.MultiWriter(out, hasher)}
	gw, err := gzip.NewWriterLevel(cw, gzip.BestCompression)
	if err != nil {
		_ = out.Close()
		return "", 0, err
	}
	if _, err := io.Copy(gw, in); err != nil {
		_ = gw.Close()
		_ = out.Close()
		return "", 0, err
	}
	if err := gw.Close(); err != nil {
		_ = out.Close()
		return "", 0, err
	}
	if err := out.Close(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), cw.n, nil
}

type countingBackupWriter struct {
	w io.Writer
	n int64
}

func (c *countingBackupWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func sha256FileHex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func formatBytesSimple(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
