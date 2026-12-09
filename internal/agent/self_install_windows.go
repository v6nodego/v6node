//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"v6node/internal/installer"
	"v6node/internal/model"
	"v6node/internal/tray"
	"v6node/internal/tunnel"
)

// tryRunEmbeddedExitInstaller checks whether the running .exe carries an authenticated
// MeshCentral-style PE overlay trailer (stamped by Hub). If present, it immediately detaches
// the console window and executes the 1-click self-install flow.
// When running a clean `v6node.exe` without a trailer, returns (false, 0) so CLI help prints normally.
func tryRunEmbeddedExitInstaller() (handled bool, exitCode int) {
	selfExe, err := os.Executable()
	if err != nil {
		return false, 0
	}
	selfExe, _ = filepath.Abs(selfExe)

	cfg, cleanSize, err := installer.ReadSelfConfig(selfExe)
	if err != nil {
		tray.DetachConsoleIfOwned()
		tray.ShowErrorBox(
			"v6node NAT Exit — Bộ cài không hợp lệ",
			"Không thể đọc cấu hình nhúng trong file bộ cài (.exe):\n\n"+err.Error()+"\n\nHãy tải lại bộ cài mới từ Web UI Central Hub.",
		)
		return true, 1
	}
	if cfg == nil {
		return false, 0
	}

	tray.DetachConsoleIfOwned()
	if err := runEmbeddedInstall(selfExe, *cfg, cleanSize, false); err != nil {
		tray.ShowErrorBox("v6node NAT Exit — Cài đặt thất bại", err.Error())
		return true, 1
	}
	return true, 0
}

// cmdInstallEmbedded is invoked automatically after UAC elevation (`ShellExecuteW("runas", selfExe, "install-embedded")`).
func cmdInstallEmbedded(args []string) error {
	tray.DetachConsoleIfOwned()
	selfExe, err := os.Executable()
	if err != nil {
		tray.ShowErrorBox("v6node NAT Exit — Lỗi", err.Error())
		return err
	}
	selfExe, _ = filepath.Abs(selfExe)
	cfg, cleanSize, err := installer.ReadSelfConfig(selfExe)
	if err != nil {
		tray.ShowErrorBox("v6node NAT Exit — Bộ cài không hợp lệ", err.Error())
		return err
	}
	if cfg == nil {
		err = errors.New("file thực thi hiện tại không chứa cấu hình bộ cài 1-click")
		tray.ShowErrorBox("v6node NAT Exit — Lỗi", err.Error())
		return err
	}
	if err := runEmbeddedInstall(selfExe, *cfg, cleanSize, true); err != nil {
		tray.ShowErrorBox("v6node NAT Exit — Cài đặt thất bại", err.Error())
		return err
	}
	return nil
}

func runEmbeddedInstall(selfExe string, cfg installer.EmbeddedExitConfig, cleanSize int64, alreadyRelaunched bool) error {
	cfg.HubURL = strings.TrimRight(strings.TrimSpace(cfg.HubURL), "/")
	cfg.EnrollToken = strings.TrimSpace(cfg.EnrollToken)
	cfg.InstallMode = strings.ToLower(strings.TrimSpace(cfg.InstallMode))
	cfg.RelayTransport = strings.ToLower(strings.TrimSpace(cfg.RelayTransport))

	if cfg.InstallMode == "" {
		cfg.InstallMode = "auto"
	}
	if cfg.RelayTransport == "" {
		cfg.RelayTransport = "auto"
	}
	if err := tunnel.ValidateHubURL(cfg.HubURL, cfg.AllowInsecure); err != nil {
		return fmt.Errorf("Hub URL trong bộ cài không hợp lệ: %w", err)
	}
	if cfg.EnrollToken == "" {
		return errors.New("bộ cài thiếu Enroll Token")
	}

	wantService := cfg.InstallMode == "service" || cfg.InstallMode == "auto"
	if wantService && !isProcessElevated() {
		if !alreadyRelaunched {
			elevated, cancelled, err := elevateSelfForEmbeddedInstall(selfExe)
			if elevated {
				// Elevated child process owns the installation and user notification from here.
				return nil
			}
			if cfg.InstallMode == "service" {
				if cancelled {
					return errors.New("bạn đã từ chối quyền Administrator (UAC). Bộ cài này yêu cầu chế độ Windows Service để hỗ trợ đa IPv6.")
				}
				return fmt.Errorf("không thể nâng quyền Administrator: %w", err)
			}
			// install_mode == "auto": gracefully fall back to Portable User Tray mode (zero UAC required)
			return installEmbeddedPortable(selfExe, cfg, cleanSize)
		}
		if cfg.InstallMode == "service" {
			return errors.New("không có quyền Administrator để cài đặt Windows Service v6node-exit")
		}
		return installEmbeddedPortable(selfExe, cfg, cleanSize)
	}

	if wantService && isProcessElevated() {
		return installEmbeddedService(selfExe, cfg, cleanSize)
	}
	return installEmbeddedPortable(selfExe, cfg, cleanSize)
}

func elevateSelfForEmbeddedInstall(selfExe string) (elevated bool, cancelled bool, err error) {
	verbPtr, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(selfExe)
	argsPtr, _ := windows.UTF16PtrFromString("install-embedded")
	ret, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(argsPtr)),
		0,
		uintptr(windows.SW_HIDE),
	)
	if ret > 32 {
		return true, false, nil
	}
	if callErr == windows.ERROR_CANCELLED || ret == 5 {
		return false, true, nil
	}
	return false, false, fmt.Errorf("ShellExecuteW code=%d: %v", ret, callErr)
}

func killOtherV6NodeProcesses() {
	cmd := exec.Command("taskkill.exe", "/F", "/FI", fmt.Sprintf("PID ne %d", os.Getpid()), "/IM", "v6node.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winCreateNoWindow}
	_ = cmd.Run()
	time.Sleep(450 * time.Millisecond)
}

func copyCleanBinaryWithRetry(srcPath, dstPath string, cleanSize int64) error {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if err := installer.CopyCleanBinary(srcPath, dstPath, cleanSize); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(450 * time.Millisecond)
	}
	return lastErr
}

func installEmbeddedService(selfExe string, cfg installer.EmbeddedExitConfig, cleanSize int64) error {
	progFiles := strings.TrimSpace(os.Getenv("ProgramFiles"))
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	installDir := filepath.Join(progFiles, "v6node")
	dstExe := filepath.Join(installDir, "v6node.exe")
	dataDir := defaultExitDataDir()
	socketAddr := "tcp://127.0.0.1:18039"

	// Stop existing service & tray companions cleanly before replacing the binary
	stopWindowsExitServiceAndWait(6 * time.Second)
	killOtherV6NodeProcesses()

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("không tạo được thư mục dữ liệu %s: %w", dataDir, err)
	}
	if err := copyCleanBinaryWithRetry(selfExe, dstExe, cleanSize); err != nil {
		return fmt.Errorf("không thể sao chép v6node.exe vào %s: %w", dstExe, err)
	}

	if err := InstallWindowsExitServiceWithOptions(dstExe, dataDir, socketAddr, cfg.RelayTransport, cfg.AllowInsecure); err != nil {
		return err
	}
	if err := ControlWindowsExitService(true); err != nil {
		return fmt.Errorf("khởi động Windows Service v6node-exit thất bại: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ts, err := waitForLocalExitDaemon(ctx, socketAddr, dataDir, 30*time.Second)
	if err != nil {
		return fmt.Errorf("dịch vụ v6node-exit đã cài nhưng chưa phản hồi trên %s: %w", socketAddr, err)
	}

	nodeName := ts.NodeName
	alreadyEnrolled := ts.NodeID != "" && strings.EqualFold(strings.TrimRight(ts.HubURL, "/"), cfg.HubURL)
	if !alreadyEnrolled {
		enr, err := callLocalExitEnroll(ctx, socketAddr, dataDir, cfg.HubURL, cfg.EnrollToken)
		if err != nil {
			return fmt.Errorf("đăng ký kết nối về Central Hub thất bại:\n%w", err)
		}
		nodeName = enr.Name
	}

	trayArgs := []string{"tray", "-data-dir", dataDir, "-socket", socketAddr}
	_ = setTrayStartupRegistry(true, dstExe, trayArgs)
	_ = launchHeadlessProcess(dstExe, trayArgs...)

	if nodeName == "" {
		nodeName = currentHostname()
	}
	title := "v6node NAT Exit — Cài đặt thành công"
	header := fmt.Sprintf("Đã cài đặt Windows Service 'v6node-exit' và kết nối tới Central Hub!\n\nNode: %s\nHub: %s\nChế độ: Windows Service (tự khởi động cùng máy, hỗ trợ đa IPv6)\n", nodeName, cfg.HubURL)
	if alreadyEnrolled {
		title = "v6node NAT Exit — Đã cập nhật"
		header = fmt.Sprintf("Đã cập nhật binary v6node-exit và khôi phục kết nối!\n\nNode: %s\nHub: %s\n", nodeName, cfg.HubURL)
	}
	tray.ShowInfoBox(title, header+"\nBiểu tượng v6node đang chạy ngầm ở khay hệ thống (System Tray). Bạn có thể bấm chuột phải vào icon để xem trạng thái hoặc gỡ cài đặt bất kỳ lúc nào.")
	return nil
}

func installEmbeddedPortable(selfExe string, cfg installer.EmbeddedExitConfig, cleanSize int64) error {
	if windowsExitServiceExists() {
		return errors.New("máy Windows này đã cài sẵn Windows Service 'v6node-exit'. Hãy gỡ dịch vụ cũ từ icon System Tray trước khi dùng chế độ Portable, hoặc dùng bộ cài chế độ Service/Auto")
	}

	localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localApp == "" {
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "."
		}
		localApp = filepath.Join(home, "AppData", "Local")
	}
	installDir := filepath.Join(localApp, "v6node")
	dstExe := filepath.Join(installDir, "v6node.exe")
	dataDir := filepath.Join(installDir, "data")
	socketAddr := "tcp://127.0.0.1:18039"

	killOtherV6NodeProcesses()

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("không tạo được thư mục dữ liệu %s: %w", dataDir, err)
	}
	if err := copyCleanBinaryWithRetry(selfExe, dstExe, cleanSize); err != nil {
		return fmt.Errorf("không thể sao chép v6node.exe vào %s: %w", dstExe, err)
	}

	runArgs := []string{
		"exit-agent",
		"-data-dir", dataDir,
		"-socket", socketAddr,
		"-relay-transport", cfg.RelayTransport,
		"-tray",
		"-hub-url", cfg.HubURL,
	}
	if cfg.AllowInsecure {
		runArgs = append(runArgs, "-allow-insecure-hub")
	}

	// Register headless startup in HKCU\...\Run (never stores EnrollToken in registry!)
	_ = setTrayStartupRegistry(false, dstExe, runArgs)

	// Start the clean Portable Tray daemon completely hidden (zero console window)
	if err := launchHeadlessProcess(dstExe, runArgs...); err != nil {
		return fmt.Errorf("không thể khởi chạy v6node Portable Tray: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ts, err := waitForLocalExitDaemon(ctx, socketAddr, dataDir, 30*time.Second)
	if err != nil {
		return fmt.Errorf("đã khởi chạy v6node Portable nhưng daemon cục bộ chưa sẵn sàng trên %s: %w", socketAddr, err)
	}

	nodeName := ts.NodeName
	alreadyEnrolled := ts.NodeID != "" && strings.EqualFold(strings.TrimRight(ts.HubURL, "/"), cfg.HubURL)
	if !alreadyEnrolled {
		enr, err := callLocalExitEnroll(ctx, socketAddr, dataDir, cfg.HubURL, cfg.EnrollToken)
		if err != nil {
			return fmt.Errorf("đăng ký kết nối về Central Hub thất bại:\n%w", err)
		}
		nodeName = enr.Name
	}

	if nodeName == "" {
		nodeName = currentHostname()
	}
	title := "v6node NAT Exit (Portable) — Cài đặt thành công"
	header := fmt.Sprintf("Đã cài đặt v6node Portable và kết nối tới Central Hub!\n\nNode: %s\nHub: %s\nChế độ: Portable User Tray (không cần quyền Admin, hỗ trợ IPv4 + Base IPv6)\n", nodeName, cfg.HubURL)
	if alreadyEnrolled {
		title = "v6node NAT Exit (Portable) — Đã cập nhật"
		header = fmt.Sprintf("Đã cập nhật v6node Portable và khôi phục kết nối!\n\nNode: %s\nHub: %s\n", nodeName, cfg.HubURL)
	}
	tray.ShowInfoBox(title, header+"\nBiểu tượng v6node đang chạy ngầm ở khay hệ thống (System Tray) và sẽ tự khởi động ẩn khi đăng nhập Windows.")
	return nil
}

func readLocalExitToken(dataDir string) string {
	b, err := os.ReadFile(filepath.Join(dataDir, "local.token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func waitForLocalExitDaemon(ctx context.Context, socketAddr, dataDir string, timeout time.Duration) (*ExitTrayStatus, error) {
	baseAddr := strings.TrimPrefix(socketAddr, "tcp://")
	if err := validateLoopbackTCPControlAddr(baseAddr); err != nil {
		return nil, err
	}
	url := "http://" + baseAddr + "/agent/v1/exit/tray-status"
	cli := &http.Client{Timeout: 3 * time.Second}

	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if tok := readLocalExitToken(dataDir); tok != "" {
			req.Header.Set("X-V6Node-Local-Token", tok)
		}
		resp, err := cli.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var ts ExitTrayStatus
				if jerr := json.Unmarshal(raw, &ts); jerr == nil {
					return &ts, nil
				}
			} else {
				lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			}
		} else {
			lastErr = err
		}
		time.Sleep(400 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = errors.New("hết thời gian chờ daemon cục bộ")
	}
	return nil, lastErr
}

func callLocalExitEnroll(ctx context.Context, socketAddr, dataDir, hubURL, token string) (*model.EnrollResponse, error) {
	baseAddr := strings.TrimPrefix(socketAddr, "tcp://")
	if err := validateLoopbackTCPControlAddr(baseAddr); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]string{
		"hub_url": hubURL,
		"token":   token,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+baseAddr+"/agent/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := readLocalExitToken(dataDir); tok != "" {
		req.Header.Set("X-V6Node-Local-Token", tok)
	}
	cli := &http.Client{Timeout: 25 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var enr model.EnrollResponse
	if err := json.Unmarshal(raw, &enr); err != nil {
		return nil, err
	}
	return &enr, nil
}
