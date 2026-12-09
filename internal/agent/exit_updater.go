package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"v6node/internal/model"
)

const rollbackMarkerFilename = "update-rollback.json"

type rollbackMarker struct {
	FromVersion   string `json:"from_version"`
	TargetVersion string `json:"target_version"`
	Error         string `json:"error"`
	At            string `json:"at"`
}

func writeRollbackMarker(dataDir, fromVer, targetVer, errMsg string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	_ = os.MkdirAll(dataDir, 0o700)
	b, err := json.Marshal(rollbackMarker{
		FromVersion:   model.NormalizeVersion(fromVer),
		TargetVersion: model.NormalizeVersion(targetVer),
		Error:         errMsg,
		At:            time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dataDir, rollbackMarkerFilename), b, 0o600)
}

func consumeRollbackMarker(dataDir string) *rollbackMarker {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	p := filepath.Join(dataDir, rollbackMarkerFilename)
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return nil
	}
	_ = os.Remove(p)
	var m rollbackMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return &m
}

// ValidateWindowsPEFile performs a fast structural check ensuring path is a valid Windows PE executable
// (DOS 'MZ' header + valid e_lfanew pointing to 'PE\0\0' signature).
func ValidateWindowsPEFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < 128 {
		return fmt.Errorf("file thực thi quá nhỏ (%d bytes)", fi.Size())
	}
	var dos [64]byte
	if _, err := f.ReadAt(dos[:], 0); err != nil {
		return fmt.Errorf("đọc PE DOS header thất bại: %w", err)
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return errors.New("file tải về không phải Windows PE executable hợp lệ (thiếu MZ header)")
	}
	peOff := int64(binary.LittleEndian.Uint32(dos[0x3c:0x40]))
	if peOff < 64 || peOff+4 > fi.Size() {
		return fmt.Errorf("PE header offset không hợp lệ (%d / size=%d)", peOff, fi.Size())
	}
	var peSig [4]byte
	if _, err := f.ReadAt(peSig[:], peOff); err != nil {
		return fmt.Errorf("đọc PE signature thất bại: %w", err)
	}
	if peSig[0] != 'P' || peSig[1] != 'E' || peSig[2] != 0 || peSig[3] != 0 {
		return errors.New("file tải về thiếu chữ ký PE\\0\\0 hợp lệ")
	}
	return nil
}

// SmokeTestExitBinary runs `<binPath> version` with a 10s timeout (hidden window on Windows)
// to verify the binary executes cleanly (not corrupted or blocked by AV) and matches expectedVersion.
func SmokeTestExitBinary(ctx context.Context, binPath, expectedVersion string) error {
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, binPath, "version")
	hideExecCmd(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("smoke test `v6node.new.exe version` thất bại (có thể bị Antivirus chặn hoặc file lỗi): %w (%s)", err, strings.TrimSpace(string(out)))
	}
	want := model.NormalizeVersion(expectedVersion)
	if want != "" && want != "dev" {
		if !strings.Contains(string(out), want) {
			return fmt.Errorf("smoke test phiên bản không khớp: kỳ vọng %q, nhận được %q", want, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

type binarySwapHooks struct {
	StopOld       func() error
	StartNew      func() error
	StopBrokenNew func() error
	StartOld      func() error
	VerifyHealth  func(ctx context.Context) error
	ScheduleDel   func(path string)
	Logf          func(format string, args ...any)
}

// applyBinarySwapWithRollback executes the atomic NTFS rename swap + watchdog health check + auto-rollback.
// Separated with hooks so both production Windows Service/Portable modes and cross-platform unit tests
// exercise the exact same rollback state machine.
func applyBinarySwapWithRollback(ctx context.Context, targetExe, stagingExe, dataDir, fromVer, expectedVer string, hooks binarySwapHooks) error {
	logf := hooks.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if strings.TrimSpace(targetExe) == "" || strings.TrimSpace(stagingExe) == "" {
		return errors.New("thiếu đường dẫn target hoặc staging executable")
	}
	if _, err := os.Stat(stagingExe); err != nil {
		return fmt.Errorf("không tìm thấy file staging %s: %w", stagingExe, err)
	}

	if hooks.StopOld != nil {
		logf("stopping old exit process/service...")
		if err := hooks.StopOld(); err != nil {
			logf("stop old warning: %v", err)
		}
	}

	dir := filepath.Dir(targetExe)
	backupPath := filepath.Join(dir, "v6node.old.exe")
	if _, err := os.Stat(backupPath); err == nil {
		if rmErr := os.Remove(backupPath); rmErr != nil {
			// Old Tray may still hold a handle on v6node.old.exe; choose unique backup filename
			backupPath = filepath.Join(dir, fmt.Sprintf("v6node.old.%d.exe", time.Now().UnixNano()))
		}
	}

	// Step 1: Rename current target -> backup (NTFS allows renaming running executables!)
	if err := os.Rename(targetExe, backupPath); err != nil {
		logf("rename target -> backup failed: %v; restarting old binary", err)
		if hooks.StartOld != nil {
			_ = hooks.StartOld()
		}
		return fmt.Errorf("không đổi tên được binary cũ %s -> %s: %w", targetExe, backupPath, err)
	}

	// Step 2: Move verified staging binary -> target
	if err := os.Rename(stagingExe, targetExe); err != nil {
		logf("rename staging -> target failed: %v; restoring backup", err)
		_ = os.Rename(backupPath, targetExe)
		if hooks.StartOld != nil {
			_ = hooks.StartOld()
		}
		return fmt.Errorf("không di chuyển được binary mới %s -> %s: %w", stagingExe, targetExe, err)
	}

	// Step 3: Start new version
	startErr := error(nil)
	if hooks.StartNew != nil {
		logf("starting updated exit process/service...")
		startErr = hooks.StartNew()
	}

	// Step 4: Watchdog health check
	healthErr := startErr
	if healthErr == nil && hooks.VerifyHealth != nil {
		logf("waiting for updated exit health check (expected v%s)...", model.NormalizeVersion(expectedVer))
		healthErr = hooks.VerifyHealth(ctx)
	}

	if healthErr == nil {
		logf("updated exit verified healthy on v%s; cleaning backup %s", model.NormalizeVersion(expectedVer), backupPath)
		if rmErr := os.Remove(backupPath); rmErr != nil && hooks.ScheduleDel != nil {
			hooks.ScheduleDel(backupPath)
		}
		return nil
	}

	// Step 5: AUTO-ROLLBACK! Never leave a remote Windows PC bricked.
	logf("HEALTH CHECK FAILED (%v) -> initiating AUTO-ROLLBACK to v%s!", healthErr, model.NormalizeVersion(fromVer))
	if hooks.StopBrokenNew != nil {
		_ = hooks.StopBrokenNew()
	}
	brokenPath := filepath.Join(dir, fmt.Sprintf("v6node.broken.%d.exe", time.Now().UnixNano()))
	if err := os.Rename(targetExe, brokenPath); err == nil {
		if rmErr := os.Remove(brokenPath); rmErr != nil && hooks.ScheduleDel != nil {
			hooks.ScheduleDel(brokenPath)
		}
	}
	if err := os.Rename(backupPath, targetExe); err != nil {
		logf("CRITICAL rollback rename failed: %v", err)
		writeRollbackMarker(dataDir, fromVer, expectedVer, fmt.Sprintf("health failed (%v); rollback rename failed: %v", healthErr, err))
		return fmt.Errorf("rollback đổi tên thất bại: %w", err)
	}
	if hooks.StartOld != nil {
		if err := hooks.StartOld(); err != nil {
			logf("restart old version warning: %v", err)
		}
	}
	writeRollbackMarker(dataDir, fromVer, expectedVer, healthErr.Error())
	return fmt.Errorf("đã tự động rollback về v%s do bản mới v%s không khởi động được: %w",
		model.NormalizeVersion(fromVer), model.NormalizeVersion(expectedVer), healthErr)
}

// TriggerSelfUpdate downloads the Hub-cached verified Windows Exit binary over the authenticated yamux tunnel,
// runs 3-layer verification (SHA-256 + PE header + version smoke test), and launches the detached 2-stage helper.
func (s *ExitService) TriggerSelfUpdate(ctx context.Context, req model.ExitUpdateTriggerRequest) (*model.ExitUpdateTriggerResponse, error) {
	if !s.updating.CompareAndSwap(false, true) {
		return nil, errors.New("đang có tiến trình cập nhật khác đang chạy trên máy này")
	}
	keepLock := false
	defer func() {
		if !keepLock {
			s.updating.Store(false)
		}
	}()

	curVer := model.NormalizeVersion(s.effectiveVersion())
	if runtime.GOOS != "windows" && s.cfg.ApplyUpdateHook == nil {
		return nil, errors.New("cập nhật từ xa chỉ hỗ trợ Windows NAT Exit; trên Linux hãy chạy: sudo v6node update")
	}

	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() {
		return nil, errors.New("chưa kết nối tới Central Hub")
	}

	targetVer := model.NormalizeVersion(req.TargetVersion)
	expectedSHA := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))

	if targetVer == "" || expectedSHA == "" || req.CheckOnly {
		infoCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		var info model.ExitUpdateInfo
		err := cli.GetHubJSON(infoCtx, "/_tunnel/exit/update-info", &info)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("không kiểm tra được thông tin bản mới từ Hub: %w", err)
		}
		if targetVer == "" {
			targetVer = model.NormalizeVersion(info.TargetVersion)
		}
		if expectedSHA == "" {
			expectedSHA = strings.ToLower(strings.TrimSpace(info.SHA256))
		}
	}

	if targetVer == "" {
		return nil, errors.New("Hub chưa xác định được phiên bản đích")
	}

	if !req.Force && !model.IsOutdatedVersion(curVer, targetVer) {
		return &model.ExitUpdateTriggerResponse{
			Accepted:       false,
			AlreadyLatest:  true,
			CurrentVersion: curVer,
			TargetVersion:  targetVer,
			Message:        fmt.Sprintf("Đã ở phiên bản mới nhất (v%s)", curVer),
		}, nil
	}

	if req.CheckOnly {
		return &model.ExitUpdateTriggerResponse{
			Accepted:       false,
			AlreadyLatest:  false,
			CurrentVersion: curVer,
			TargetVersion:  targetVer,
			Message:        fmt.Sprintf("Có phiên bản mới sẵn sàng: v%s -> v%s", curVer, targetVer),
		}, nil
	}

	// Anti-boot-loop protection: do not re-apply a version that previously rolled back unless forced by Admin.
	if !req.Force {
		if prevFail, _ := s.repo.GetMeta(ctx, "update_failed_version"); prevFail != "" && model.NormalizeVersion(prevFail) == targetVer {
			return nil, fmt.Errorf("phiên bản v%s trước đó đã lỗi và tự rollback (bật Force từ Hub nếu muốn thử lại)", targetVer)
		}
	}

	if len(expectedSHA) != 64 {
		return nil, errors.New("thiếu mã xác thực SHA-256 hợp lệ từ Central Hub")
	}

	var targetExe, stageDir string
	if s.cfg.ApplyUpdateHook != nil {
		stageDir = s.cfg.DataDir
		targetExe = filepath.Join(s.cfg.DataDir, "v6node-mock-target.exe")
	} else {
		exePath, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("không xác định được đường dẫn v6node.exe hiện tại: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
			exePath = resolved
		}
		targetExe = exePath
		stageDir = filepath.Dir(exePath)
	}

	partPath := filepath.Join(stageDir, fmt.Sprintf("v6node.new.%d.part", time.Now().UnixNano()))
	stagingPath := filepath.Join(stageDir, "v6node.new.exe")
	_ = os.Remove(partPath)
	_ = os.Remove(stagingPath)

	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return nil, fmt.Errorf("không tạo được file tạm cập nhật tại %s: %w", stageDir, err)
	}
	dlCtx, dlCancel := context.WithTimeout(ctx, 3*time.Minute)
	gotSHA, _, _, dlErr := cli.DownloadFromHub(dlCtx, "/_tunnel/exit/binary", f, 128<<20)
	dlCancel()
	syncErr := f.Sync()
	closeErr := f.Close()
	if dlErr != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("tải bản cập nhật qua tunnel thất bại: %w", dlErr)
	}
	if syncErr != nil || closeErr != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("lưu file cập nhật thất bại: %v %v", syncErr, closeErr)
	}

	// Layer 1 verification: Exact SHA-256 match
	if !strings.EqualFold(gotSHA, expectedSHA) {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("SHA-256 không khớp! kỳ vọng=%s thực tế=%s", expectedSHA[:16]+"...", gotSHA[:16]+"...")
	}

	// Layer 2 verification: Valid Windows PE header (MZ + PE\0\0)
	if err := ValidateWindowsPEFile(partPath); err != nil {
		_ = os.Remove(partPath)
		return nil, err
	}

	if err := os.Rename(partPath, stagingPath); err != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("không chuẩn bị được file staging: %w", err)
	}

	// Test/E2E hook path: allows verifying download + SHA-256 + PE without overwriting go test binary
	if s.cfg.ApplyUpdateHook != nil {
		if err := s.cfg.ApplyUpdateHook(ctx, stagingPath, targetVer, gotSHA); err != nil {
			_ = os.Remove(stagingPath)
			return nil, err
		}
		keepLock = true
		return &model.ExitUpdateTriggerResponse{
			Accepted:       true,
			CurrentVersion: curVer,
			TargetVersion:  targetVer,
			Mode:           "mock",
			Message:        fmt.Sprintf("Đã tải & xác thực v%s (SHA-256 OK), đang khởi động lại...", targetVer),
		}, nil
	}

	// Layer 3 verification: Smoke test (`v6node.new.exe version`) before stopping live service!
	if err := SmokeTestExitBinary(ctx, stagingPath, targetVer); err != nil {
		_ = os.Remove(stagingPath)
		s.pushUpdateReport(context.Background(), model.ExitUpdateReport{
			Status:        "failed",
			FromVersion:   curVer,
			TargetVersion: targetVer,
			Error:         err.Error(),
		})
		return nil, err
	}

	_ = s.repo.SetMeta(ctx, "update_pending_version", targetVer)
	_ = s.repo.SetMeta(ctx, "update_prev_version", curVer)

	mode := "portable"
	if IsRunningAsWindowsService() {
		mode = "service"
	}

	if err := spawnWindowsExitApplyHelper(
		stagingPath,
		targetExe,
		mode,
		s.cfg.DataDir,
		s.cfg.SocketPath,
		s.cfg.TransportMode,
		s.cfg.AllowInsecureHub,
		curVer,
		targetVer,
	); err != nil {
		_ = os.Remove(stagingPath)
		return nil, fmt.Errorf("không khởi chạy được tiến trình áp dụng cập nhật: %w", err)
	}

	keepLock = true
	if mode == "portable" && s.cfg.OnSelfUpdateShutdown != nil {
		// Let HTTP 202 response flush back to Hub/Tray before Portable exits gracefully
		shutdownFn := s.cfg.OnSelfUpdateShutdown
		time.AfterFunc(450*time.Millisecond, shutdownFn)
	}

	return &model.ExitUpdateTriggerResponse{
		Accepted:       true,
		CurrentVersion: curVer,
		TargetVersion:  targetVer,
		Mode:           mode,
		Message:        fmt.Sprintf("Đang cập nhật v%s -> v%s (chế độ %s, tự khởi động lại trong vài giây)...", curVer, targetVer, mode),
	}, nil
}

func (s *ExitService) pushUpdateReport(ctx context.Context, rep model.ExitUpdateReport) {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() {
		return
	}
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = cli.PushToHub(rCtx, "/_tunnel/exit/update-report", rep)
}

// checkPendingRollbackReport inspects update-rollback.json / update_pending_version once connected to Hub.
func (s *ExitService) checkPendingRollbackReport(ctx context.Context) {
	if mk := consumeRollbackMarker(s.cfg.DataDir); mk != nil {
		_ = s.repo.SetMeta(ctx, "update_failed_version", mk.TargetVersion)
		_ = s.repo.SetMeta(ctx, "update_pending_version", "")
		s.logger.Error("detected automatic update rollback on previous boot",
			"from", mk.FromVersion, "target", mk.TargetVersion, "err", mk.Error)
		s.pushUpdateReport(ctx, model.ExitUpdateReport{
			Status:        "rolled_back",
			FromVersion:   mk.FromVersion,
			TargetVersion: mk.TargetVersion,
			Error:         mk.Error,
		})
		return
	}

	pend, _ := s.repo.GetMeta(ctx, "update_pending_version")
	if pend != "" {
		curVer := model.NormalizeVersion(s.effectiveVersion())
		prevVer, _ := s.repo.GetMeta(ctx, "update_prev_version")
		if model.CompareSemver(curVer, pend) >= 0 {
			_ = s.repo.SetMeta(ctx, "update_pending_version", "")
			_ = s.repo.SetMeta(ctx, "update_failed_version", "")
			s.pushUpdateReport(ctx, model.ExitUpdateReport{
				Status:        "succeeded",
				FromVersion:   prevVer,
				TargetVersion: curVer,
			})
		}
	}
}

// cleanupStaleUpdateFiles best-effort removes leftover v6node.old*.exe / v6node.new*.exe / v6node.broken*.exe files on boot.
func (s *ExitService) cleanupStaleUpdateFiles() {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	dir := filepath.Dir(exePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if strings.HasPrefix(name, "v6node.old") || strings.HasPrefix(name, "v6node.new") || strings.HasPrefix(name, "v6node.broken") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// autoUpdateLoop periodically polls Hub's auto-update policy (with random jitter to prevent thundering herd)
// and triggers self-update automatically only when enabled by Hub AND idle (if idle_only is enabled).
func (s *ExitService) autoUpdateLoop(ctx context.Context) {
	if runtime.GOOS != "windows" {
		return
	}
	// Initial delay: 5 minutes + random 0..3 minutes jitter
	firstWait := 5*time.Minute + time.Duration(rand.IntN(180))*time.Second
	timer := time.NewTimer(firstWait)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		nextWait := 6*time.Hour + time.Duration(rand.IntN(1800))*time.Second

		s.tunnelMu.RLock()
		cli := s.tunnelCli
		s.tunnelMu.RUnlock()
		if cli != nil && cli.IsConnected() && !s.updating.Load() {
			qCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			var info model.ExitUpdateInfo
			err := cli.GetHubJSON(qCtx, "/_tunnel/exit/update-info", &info)
			cancel()
			if err == nil && info.AutoUpdateEnabled && model.IsOutdatedVersion(s.effectiveVersion(), info.TargetVersion) {
				if prevFail, _ := s.repo.GetMeta(ctx, "update_failed_version"); prevFail != "" &&
					model.NormalizeVersion(prevFail) == model.NormalizeVersion(info.TargetVersion) {
					// Anti-boot-loop: skip automatically retrying previously rolled-back version
				} else if info.AutoUpdateIdleOnly && s.activeConns.Load() > 0 {
					// Busy serving active proxy traffic -> re-check in 15 minutes
					s.logger.Info("auto-update deferred while active proxy connections exist",
						"target", info.TargetVersion, "active_conns", s.activeConns.Load())
					nextWait = 15 * time.Minute
				} else {
					s.logger.Info("starting automatic Windows Exit update",
						"from", s.effectiveVersion(), "to", info.TargetVersion)
					if _, uerr := s.TriggerSelfUpdate(ctx, model.ExitUpdateTriggerRequest{
						TargetVersion:  info.TargetVersion,
						ExpectedSHA256: info.SHA256,
					}); uerr != nil {
						s.logger.Warn("automatic Windows Exit update failed", "err", uerr)
					}
				}
			}
		}

		timer.Reset(nextWait)
	}
}
