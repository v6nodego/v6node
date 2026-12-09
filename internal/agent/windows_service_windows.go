//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	windowsExitServiceName = "v6node-exit"
	trayRunRegistryPath    = `Software\Microsoft\Windows\CurrentVersion\Run`
	trayRunRegistryValue   = "v6nodeExitTray"
	winCreateNoWindow      = 0x08000000
)

var (
	modShell32Svc     = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW = modShell32Svc.NewProc("ShellExecuteW")
)

// IsRunningAsWindowsService reports whether the process was launched by the Windows Service Control Manager (SCM).
func IsRunningAsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type exitSvcHandler struct {
	cfg        ExitConfig
	socketPath string
}

func (h *exitSvcHandler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logInst, closeLog := newExitLogger(h.cfg.DataDir, true)
	defer closeLog()
	cfg := h.cfg
	cfg.Logger = logInst

	svcInst, err := NewExitService(ctx, cfg)
	if err != nil {
		s <- svc.Status{State: svc.Stopped}
		return true, 1
	}
	if err := svcInst.Start(ctx); err != nil {
		_ = svcInst.Close()
		s <- svc.Status{State: svc.Stopped}
		return true, 2
	}
	_, _ = svcInst.ServeLocalSocket(ctx, h.socketPath)

	s <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

loop:
	for {
		c := <-r
		switch c.Cmd {
		case svc.Interrogate:
			s <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			break loop
		}
	}

	s <- svc.Status{State: svc.StopPending}
	cancel()
	_ = svcInst.Close()
	s <- svc.Status{State: svc.Stopped}
	return false, 0
}

// RunExitAsWindowsService executes ExitService under Windows SCM lifecycle control.
func RunExitAsWindowsService(cfg ExitConfig, socketPath string) error {
	return svc.Run(windowsExitServiceName, &exitSvcHandler{cfg: cfg, socketPath: socketPath})
}

// InstallWindowsExitService registers v6node-exit as an auto-start Windows Service (LocalSystem -> multi-IPv6 ready).
func InstallWindowsExitService(exePath, dataDir, socketPath, transport string) error {
	return InstallWindowsExitServiceWithOptions(exePath, dataDir, socketPath, transport, false)
}

// InstallWindowsExitServiceWithOptions registers v6node-exit as an auto-start Windows Service
// with optional allowInsecureHub flag for local HTTP/WS development Hubs.
func InstallWindowsExitServiceWithOptions(exePath, dataDir, socketPath, transport string, allowInsecureHub bool) error {
	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return err
		}
	}
	exePath, _ = filepath.Abs(exePath)
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("không kết nối được Windows Service Manager (hãy chạy quyền Administrator): %w", err)
	}
	defer m.Disconnect()

	args := []string{"exit-agent", "-data-dir", dataDir}
	if socketPath != "" {
		args = append(args, "-socket", socketPath)
	}
	if transport != "" {
		args = append(args, "-relay-transport", transport)
	}
	if allowInsecureHub {
		args = append(args, "-allow-insecure-hub")
	}

	if existing, err := m.OpenService(windowsExitServiceName); err == nil {
		// Idempotent upgrade: stop if running, wait until stopped, delete old registration, recreate cleanly.
		_, _ = existing.Control(svc.Stop)
		waitServiceStopped(existing, 6*time.Second)
		_ = existing.Delete()
		_ = existing.Close()
		time.Sleep(500 * time.Millisecond)
	}

	s, err := m.CreateService(windowsExitServiceName, exePath, mgr.Config{
		DisplayName: "v6node NAT Exit Node",
		Description: "v6node NAT Exit Node — trung chuyển proxy IPv4/IPv6 qua Relay Node không cần mở port router",
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return fmt.Errorf("tạo Windows Service thất bại: %w", err)
	}
	defer s.Close()

	// Configure automatic restart on failure
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	return nil
}

func waitServiceStopped(s *mgr.Service, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func stopWindowsExitServiceAndWait(timeout time.Duration) {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(windowsExitServiceName)
	if err != nil {
		return
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	waitServiceStopped(s, timeout)
}

// UninstallWindowsExitService stops and removes the v6node-exit Windows Service.
func UninstallWindowsExitService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cần quyền Administrator để gỡ Windows Service: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(windowsExitServiceName)
	if err != nil {
		return errors.New("dịch vụ v6node-exit chưa được cài đặt")
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	time.Sleep(1 * time.Second)
	return s.Delete()
}

// ControlWindowsExitService starts or stops the v6node-exit Windows Service.
func ControlWindowsExitService(start bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cần quyền Administrator: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(windowsExitServiceName)
	if err != nil {
		return fmt.Errorf("không tìm thấy dịch vụ %s: %w", windowsExitServiceName, err)
	}
	defer s.Close()
	if start {
		return s.Start()
	}
	_, err = s.Control(svc.Stop)
	return err
}

func isProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func windowsExitServiceExists() bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	namePtr, err := windows.UTF16PtrFromString(windowsExitServiceName)
	if err != nil {
		return false
	}
	h, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	_ = windows.CloseServiceHandle(h)
	return true
}

func resolveConhostPath() string {
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	p := filepath.Join(sysRoot, "System32", "conhost.exe")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func quoteWinArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func formatHeadlessCommandLine(exePath string, args []string) string {
	parts := make([]string, 0, len(args)+3)
	if ch := resolveConhostPath(); ch != "" {
		parts = append(parts, `"`+ch+`"`, "--headless")
	}
	parts = append(parts, `"`+exePath+`"`)
	for _, a := range args {
		parts = append(parts, quoteWinArg(a))
	}
	return strings.Join(parts, " ")
}

// setTrayStartupRegistry registers v6nodeExitTray in HKLM (allUsers=true, Service mode)
// or HKCU (allUsers=false, Portable mode) using conhost.exe --headless so boot never flashes a console.
func setTrayStartupRegistry(allUsers bool, exePath string, args []string) error {
	root := registry.CURRENT_USER
	if allUsers {
		root = registry.LOCAL_MACHINE
	}
	k, _, err := registry.CreateKey(root, trayRunRegistryPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	val := formatHeadlessCommandLine(exePath, args)
	if err := k.SetStringValue(trayRunRegistryValue, val); err != nil {
		return err
	}
	if allUsers {
		// Clean any stale HKCU entry so the logged-in user does not launch two tray companions
		if uk, uerr := registry.OpenKey(registry.CURRENT_USER, trayRunRegistryPath, registry.SET_VALUE); uerr == nil {
			_ = uk.DeleteValue(trayRunRegistryValue)
			_ = uk.Close()
		}
	}
	return nil
}

// launchHeadlessProcess starts exePath with args completely hidden (zero console / Windows Terminal window).
func launchHeadlessProcess(exePath string, args ...string) error {
	var cmd *exec.Cmd
	if ch := resolveConhostPath(); ch != "" {
		cmdArgs := make([]string, 0, len(args)+2)
		cmdArgs = append(cmdArgs, "--headless", exePath)
		cmdArgs = append(cmdArgs, args...)
		cmd = exec.Command(ch, cmdArgs...)
	} else {
		cmd = exec.Command(exePath, args...)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winCreateNoWindow}
	return cmd.Start()
}

func removeTrayStartupRegistry() {
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, err := registry.OpenKey(root, trayRunRegistryPath, registry.SET_VALUE)
		if err != nil {
			continue
		}
		_ = k.DeleteValue(trayRunRegistryValue)
		_ = k.Close()
	}
}

// EnsureTrayStartupHeadless upgrades an existing HKCU or HKLM Run\v6nodeExitTray entry
// from direct `"v6node.exe" ...` to `"C:\Windows\System32\conhost.exe" --headless "v6node.exe" ...`
// so Windows never opens or flashes a console/Windows Terminal window on login.
func EnsureTrayStartupHeadless() {
	conhostPath := resolveConhostPath()
	if conhostPath == "" {
		return
	}
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	exePath, _ = filepath.Abs(exePath)
	quotedExe := `"` + exePath + `"`

	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, err := registry.OpenKey(root, trayRunRegistryPath, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		cur, _, gerr := k.GetStringValue(trayRunRegistryValue)
		if gerr == nil {
			trimmed := strings.TrimSpace(cur)
			if trimmed != "" && !strings.Contains(strings.ToLower(trimmed), "conhost.exe") {
				if strings.HasPrefix(strings.ToLower(trimmed), strings.ToLower(quotedExe)) ||
					strings.HasPrefix(strings.ToLower(trimmed), strings.ToLower(exePath)) {
					newVal := fmt.Sprintf(`"%s" --headless %s`, conhostPath, trimmed)
					_ = k.SetStringValue(trayRunRegistryValue, newVal)
				}
			}
		}
		_ = k.Close()
	}
}

func isProtectedInstallPath(p string) bool {
	lower := strings.ToLower(filepath.Clean(p))
	for _, envName := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			if strings.HasPrefix(lower, strings.ToLower(filepath.Clean(v))) {
				return true
			}
		}
	}
	return false
}

// UninstallWindowsExitAll completely uninstalls v6node Exit on Windows:
// removes HKCU Startup registry key, stops/deletes v6node-exit Windows Service (auto-requesting UAC if needed),
// removes DataDir, and schedules self-deletion of v6node.exe after process exit.
func UninstallWindowsExitAll(dataDir string, requestElevation bool) (cancelled bool, err error) {
	exePath, err := os.Executable()
	if err != nil {
		return false, err
	}
	exePath, _ = filepath.Abs(exePath)
	if dataDir == "" {
		dataDir = defaultExitDataDir()
	}
	dataDir, _ = filepath.Abs(dataDir)

	// Always remove the logged-in user's startup entry first (before any UAC switch)
	removeTrayStartupRegistry()

	needsAdmin := windowsExitServiceExists() || isProtectedInstallPath(exePath) || isProtectedInstallPath(dataDir)
	if needsAdmin && !isProcessElevated() {
		if !requestElevation {
			return false, errors.New("cần quyền Administrator để gỡ Windows Service v6node-exit và thư mục cài đặt")
		}
		verbPtr, _ := windows.UTF16PtrFromString("runas")
		filePtr, _ := windows.UTF16PtrFromString(exePath)
		argsStr := fmt.Sprintf(`uninstall-exit -data-dir "%s"`, dataDir)
		argsPtr, _ := windows.UTF16PtrFromString(argsStr)
		ret, _, callErr := procShellExecuteW.Call(
			0,
			uintptr(unsafe.Pointer(verbPtr)),
			uintptr(unsafe.Pointer(filePtr)),
			uintptr(unsafe.Pointer(argsPtr)),
			0,
			uintptr(windows.SW_HIDE),
		)
		if ret <= 32 {
			if callErr == windows.ERROR_CANCELLED || ret == 5 {
				return true, nil
			}
			return false, fmt.Errorf("không thể nâng quyền Administrator (ShellExecuteW code=%d): %v", ret, callErr)
		}
		return false, nil
	}

	// Stop & delete Windows Service if installed
	if windowsExitServiceExists() {
		if uerr := UninstallWindowsExitService(); uerr != nil {
			return false, uerr
		}
	}

	// Stop any other running v6node.exe instances (e.g. tray companion) so file locks are released
	killCmd := exec.Command("taskkill.exe", "/F", "/FI", fmt.Sprintf("PID ne %d", os.Getpid()), "/IM", "v6node.exe")
	killCmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winCreateNoWindow}
	_ = killCmd.Run()
	time.Sleep(500 * time.Millisecond)

	// Remove data directory (SQLite DB, identity.key, local.token)
	if dataDir != "" && dataDir != `\` && len(dataDir) > 4 {
		_ = os.RemoveAll(dataDir)
	}

	// Schedule detached self-deletion of v6node.exe (and installDir ONLY if empty via rmdir /q without /s)
	installDir := filepath.Dir(exePath)
	script := fmt.Sprintf(`ping -n 3 127.0.0.1 >nul & del /f /q "%s" >nul 2>&1 & rmdir /q "%s" >nul 2>&1`, exePath, installDir)
	cleanCmd := exec.Command("cmd.exe", "/C", script)
	cleanCmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winCreateNoWindow}
	_ = cleanCmd.Start()
	return false, nil
}
