package hub_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"v6node/internal/auth"
	"v6node/internal/db"
	"v6node/internal/hub"
	"v6node/internal/model"
)

func TestBackupEncryptDecryptRoundtripAndTamperRejection(t *testing.T) {
	dir := t.TempDir()
	box1, err := auth.LoadOrCreateMasterKey(filepath.Join(dir, "k1.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey k1: %v", err)
	}
	box2, err := auth.LoadOrCreateMasterKey(filepath.Join(dir, "k2.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey k2: %v", err)
	}

	plain := bytes.Repeat([]byte("v6node-backup-payload-0123456789"), 256)
	src := filepath.Join(dir, "sample.db.gz")
	enc := filepath.Join(dir, "sample.db.gz.enc")
	dec := filepath.Join(dir, "sample-out.db.gz")
	if err := os.WriteFile(src, plain, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := hub.EncryptBackupFile(box1, src, enc); err != nil {
		t.Fatalf("EncryptBackupFile: %v", err)
	}
	rawEnc, err := os.ReadFile(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(rawEnc, []byte(hub.BackupFileMagic)) {
		t.Fatalf("missing magic prefix %q", hub.BackupFileMagic)
	}
	if bytes.Contains(rawEnc, []byte("v6node-backup-payload")) {
		t.Fatalf("plaintext leaked inside encrypted backup file")
	}

	// Wrong key must fail
	if err := hub.DecryptBackupFile(box2, enc, dec); err == nil {
		t.Fatalf("expected wrong master key to fail decryption")
	}

	// Correct key must recover exact bytes
	if err := hub.DecryptBackupFile(box1, enc, dec); err != nil {
		t.Fatalf("DecryptBackupFile: %v", err)
	}
	got, err := os.ReadFile(dec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted content mismatch: got %d bytes want %d", len(got), len(plain))
	}

	// Tampered ciphertext must fail authentication
	rawEnc[len(rawEnc)-1] ^= 0xFF
	tampered := filepath.Join(dir, "tampered.db.gz.enc")
	_ = os.WriteFile(tampered, rawEnc, 0o600)
	if err := hub.DecryptBackupFile(box1, tampered, dec); err == nil {
		t.Fatalf("expected tampered backup to fail GCM authentication")
	}
}

func TestS3EndpointSSRFGuard(t *testing.T) {
	bad := []string{
		"http://s3.amazonaws.com",
		"https://127.0.0.1:9000",
		"https://169.254.169.254/latest",
		"https://10.0.0.1:9000",
		"https://localhost:9000",
		"ftp://example.com",
	}
	for _, ep := range bad {
		if _, err := hub.ValidateS3Endpoint(ep, false); err == nil {
			t.Fatalf("expected ValidateS3Endpoint(%q, false) to reject insecure/private endpoint", ep)
		}
	}
	if _, err := hub.ValidateS3Endpoint("https://abc123.r2.cloudflarestorage.com", false); err != nil {
		t.Fatalf("expected valid Cloudflare R2 HTTPS endpoint to pass, got %v", err)
	}
}

func TestHubAutoBackupLocalRetentionTelegramAndS3SigV4(t *testing.T) {
	var (
		mu         sync.Mutex
		tgFileName string
		tgCaption  string
		tgBytes    []byte
		s3Path     string
		s3Auth     string
		s3HashHdr  string
		s3DateHdr  string
		s3Bytes    []byte
	)

	// Mock Telegram Bot API (sendDocument)
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/sendDocument") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		file, hdr, err := r.FormFile("document")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		mu.Lock()
		tgFileName = hdr.Filename
		tgCaption = r.FormValue("caption")
		tgBytes = data
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	// Mock S3 / R2 HTTP PUT endpoint
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		s3Path = r.URL.Path
		s3Auth = r.Header.Get("Authorization")
		s3HashHdr = r.Header.Get("X-Amz-Content-Sha256")
		s3DateHdr = r.Header.Get("X-Amz-Date")
		s3Bytes = data
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer s3Srv.Close()

	hubDir := t.TempDir()
	keyPath := filepath.Join(hubDir, "master.key")
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:                  hubDir,
		MasterKeyPath:            keyPath,
		AdminUser:                "admin",
		AdminPass:                "BackupAdmin123!",
		TelegramAPIBase:          tgSrv.URL,
		AllowInsecureBackupTests: true,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	respLogin, rawLogin := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "BackupAdmin123!",
	})
	if respLogin.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", respLogin.StatusCode, string(rawLogin))
	}
	var sessCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var lb struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rawLogin, &lb)
	csrf := lb.CSRFToken

	// Configure Telegram + S3 + encrypted external backup + retention=2
	respCfg, rawCfg := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/settings", "", sessCookie, csrf, map[string]any{
		"telegram_bot_token":      "123456:TEST_BOT_TOKEN",
		"telegram_chat_id":        "-100999888",
		"backup_enabled":          true,
		"backup_interval_hours":   12,
		"backup_retention_count":  2,
		"backup_send_telegram":    true,
		"backup_encrypt_external": true,
		"backup_s3_enabled":       true,
		"backup_s3_endpoint":      s3Srv.URL,
		"backup_s3_bucket":        "v6backups",
		"backup_s3_region":        "auto",
		"backup_s3_prefix":        "prod/hub",
		"backup_s3_access_key":    "AKIAEXAMPLE",
		"backup_s3_secret_key":    "SECRETEXAMPLE123",
	})
	if respCfg.StatusCode != http.StatusOK {
		t.Fatalf("PUT /settings failed: %d %s", respCfg.StatusCode, string(rawCfg))
	}

	// Trigger backup via API
	respRun, rawRun := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/backups/run", "", sessCookie, csrf, nil)
	if respRun.StatusCode != http.StatusOK {
		t.Fatalf("POST /backups/run failed: %d %s", respRun.StatusCode, string(rawRun))
	}
	var st model.BackupStatusResponse
	if err := json.Unmarshal(rawRun, &st); err != nil {
		t.Fatalf("unmarshal backup status: %v", err)
	}
	if st.LastStatus != "ok" {
		t.Fatalf("expected backup last_status=ok, got %q (err=%q)", st.LastStatus, st.LastError)
	}
	if len(st.Files) != 1 || !strings.HasSuffix(st.Files[0].Filename, ".db.gz") {
		t.Fatalf("unexpected local backup files: %+v", st.Files)
	}

	// Verify Telegram received encrypted .db.gz.enc
	mu.Lock()
	gotTgName, gotTgCap, gotTgBytes := tgFileName, tgCaption, append([]byte(nil), tgBytes...)
	gotS3Path, gotS3Auth, gotS3Hash, gotS3Date, gotS3Bytes := s3Path, s3Auth, s3HashHdr, s3DateHdr, append([]byte(nil), s3Bytes...)
	mu.Unlock()

	if !strings.HasSuffix(gotTgName, ".db.gz.enc") {
		t.Fatalf("expected Telegram file to end in .db.gz.enc, got %q", gotTgName)
	}
	if !strings.Contains(gotTgCap, "AES-256-GCM") || !strings.Contains(gotTgCap, "SHA-256") {
		t.Fatalf("unexpected Telegram caption: %q", gotTgCap)
	}
	if !bytes.HasPrefix(gotTgBytes, []byte(hub.BackupFileMagic)) {
		t.Fatalf("Telegram upload missing V6NBAK01 header")
	}

	// Verify S3 SigV4 headers & payload hash
	if !strings.HasPrefix(gotS3Path, "/v6backups/prod/hub/v6node-hub-") || !strings.HasSuffix(gotS3Path, ".db.gz.enc") {
		t.Fatalf("unexpected S3 path: %q", gotS3Path)
	}
	if !strings.HasPrefix(gotS3Auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/") || !strings.Contains(gotS3Auth, "/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("invalid AWS SigV4 Authorization header: %q", gotS3Auth)
	}
	sum := sha256.Sum256(gotS3Bytes)
	if gotS3Hash != hex.EncodeToString(sum[:]) || gotS3Date == "" {
		t.Fatalf("S3 payload SHA-256 or date mismatch: hdr=%q actual=%q date=%q", gotS3Hash, hex.EncodeToString(sum[:]), gotS3Date)
	}

	// Decrypt the S3 .db.gz.enc with Hub master.key -> gunzip -> open SQLite and verify PRAGMA integrity_check = ok!
	restoreDir := t.TempDir()
	encPath := filepath.Join(restoreDir, "downloaded.db.gz.enc")
	gzPath := filepath.Join(restoreDir, "downloaded.db.gz")
	dbPath := filepath.Join(restoreDir, "restored.db")
	if err := os.WriteFile(encPath, gotS3Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	box, err := auth.LoadOrCreateMasterKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.DecryptBackupFile(box, encPath, gzPath); err != nil {
		t.Fatalf("DecryptBackupFile from S3 upload failed: %v", err)
	}
	gzFile, err := os.Open(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	gr, err := gzip.NewReader(gzFile)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	rawSQLite, err := io.ReadAll(gr)
	_ = gr.Close()
	_ = gzFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, rawSQLite, 0o600); err != nil {
		t.Fatal(err)
	}
	restoredDB, err := db.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("open restored sqlite db: %v", err)
	}
	defer restoredDB.Close()
	var integrity string
	if err := restoredDB.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("restored DB integrity_check failed: err=%v integrity=%q", err, integrity)
	}

	// Verify local retention rotation (retention=2 -> 3 backups yields 2 files)
	time.Sleep(1100 * time.Millisecond)
	if _, err := hubSvc.RunBackupNow(context.Background(), "test-2"); err != nil {
		t.Fatalf("backup #2: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	st3, err := hubSvc.RunBackupNow(context.Background(), "test-3")
	if err != nil {
		t.Fatalf("backup #3: %v", err)
	}
	if len(st3.Files) != 2 {
		t.Fatalf("expected retention=2 to keep exactly 2 local files, got %d (%+v)", len(st3.Files), st3.Files)
	}

	// Verify path traversal is rejected on download/delete
	reqTrav, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/backups/..%2Fhub.db", nil)
	reqTrav.AddCookie(sessCookie)
	respTrav, err := cli.Do(reqTrav)
	if err != nil {
		t.Fatal(err)
	}
	_ = respTrav.Body.Close()
	if respTrav.StatusCode != http.StatusBadRequest && respTrav.StatusCode != http.StatusNotFound {
		t.Fatalf("expected traversal download to be rejected, got HTTP %d", respTrav.StatusCode)
	}

	// Verify legit download & delete via API
	targetFile := st3.Files[0].Filename
	reqDL, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/backups/"+targetFile, nil)
	reqDL.AddCookie(sessCookie)
	respDL, err := cli.Do(reqDL)
	if err != nil {
		t.Fatal(err)
	}
	dlBytes, _ := io.ReadAll(respDL.Body)
	_ = respDL.Body.Close()
	if respDL.StatusCode != http.StatusOK || len(dlBytes) == 0 {
		t.Fatalf("download backup %s failed: HTTP %d len=%d", targetFile, respDL.StatusCode, len(dlBytes))
	}

	respDel, rawDel := doJSON(t, cli, http.MethodDelete, ts.URL+"/api/v1/backups/"+targetFile, "", sessCookie, csrf, nil)
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("DELETE backup %s failed: %d %s", targetFile, respDel.StatusCode, string(rawDel))
	}
}
