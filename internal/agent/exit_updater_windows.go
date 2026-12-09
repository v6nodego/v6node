//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"v6node/internal/model"
)

const winDetachedProcess = 0x00000008

func hideExecCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winCreateNoWindow,
	}
}

func scheduleDeleteOnReboot(path string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func waitForPIDExit(pid int, timeout time.Duration) bool {
	if pid <= 0 {
		return true
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return true // process already exited
	}
	defer windows.CloseHandle(h)
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 100
	}
	event, _ := windows.WaitForSingleObject(h, ms)
	return event == windows.WAIT_OBJECT_0
}

func terminatePID(pid int) {
	if pid <= 0 {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.TerminateProcess(h, 1)
}

func spawnWindowsExitApplyHelper(stagingExe, targetExe, mode, dataDir, socketPath, transport string, allowInsecure bool, fromVer, expectedVer string) error {
	args := []string{
		"exit-apply-update",
		"-mode", mode,
		"-target", targetExe,
		"-staging", stagingExe,
		"-data-dir", dataDir,
		"-socket", socketPath,
		"-relay-transport", transport,
		"-from-version", fromVer,
		"-expected-version", expectedVer,
		"-parent-pid", strconv.Itoa(os.Getpid()),
	}
	if allowInsecure {
		args = append(args, "-allow-insecure-hub")
	}
	cmd := exec.Command(stagingExe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winCreateNoWindow | winDetachedProcess,
	}
	return cmd.Start()
}

// cmdExitApplyUpdate is the detached 2-stage helper invoked as `v6node.new.exe exit-apply-update ...`.
// It inherits LocalSystem (Service mode) or User (Portable mode) permissions with 0 UAC prompts,
// performs atomic NTFS rename swap, verifies health on the loopback socket, and auto-rolls back on failure.
func cmdExitApplyUpdate(args []string) error {
	fs := flag.NewFlagSet("exit-apply-update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		mode          = fs.String("mode", "service", "service | portable")
		targetExe     = fs.String("target", "", "Path to live v6node.exe")
		stagingExe    = fs.String("staging", "", "Path to verified v6node.new.exe")
		dataDir       = fs.String("data-dir", defaultExitDataDir(), "Data dir")
		socketPath    = fs.String("socket", "tcp://127.0.0.1:18039", "Loopback control socket")
		transport     = fs.String("relay-transport", "auto", "Relay transport mode")
		allowInsecure = fs.Bool("allow-insecure-hub", false, "Allow insecure hub")
		fromVer       = fs.String("from-version", "", "Previous version")
		expectedVer   = fs.String("expected-version", "", "Expected new version")
		parentPID     = fs.Int("parent-pid", 0, "PID of caller Exit process")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	_ = os.MkdirAll(*dataDir, 0o700)
	logFile, _ := os.OpenFile(filepath.Join(*dataDir, "exit-updater.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if logFile != nil {
		defer logFile.Close()
	}
	logf := func(format string, a ...any) {
		if logFile != nil {
			_, _ = fmt.Fprintf(logFile, "%s [exit-apply-update] "+format+"\n", append([]any{time.Now().Format(time.RFC3339)}, a...)...)
		}
	}

	// Give the HTTP 202 response time to flush cleanly over yamux before stopping the parent process/service.
	time.Sleep(450 * time.Millisecond)

	logf("starting apply mode=%s target=%s from=%s expected=%s parent_pid=%d",
		*mode, *targetExe, *fromVer, *expectedVer, *parentPID)

	baseAddr := strings.TrimPrefix(*socketPath, "tcp://")
	if baseAddr == "" {
		baseAddr = "127.0.0.1:18039"
	}

	verifyHealth := func(ctx context.Context) error {
		cli := &http.Client{Timeout: 3 * time.Second}
		deadline := time.Now().Add(25 * time.Second)
		wantVer := model.NormalizeVersion(*expectedVer)
		var lastErr error
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			tok := ""
			if b, err := os.ReadFile(filepath.Join(*dataDir, "local.token")); err == nil {
				tok = strings.TrimSpace(string(b))
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+baseAddr+"/agent/v1/exit/tray-status", nil)
			if tok != "" {
				req.Header.Set("X-V6Node-Local-Token", tok)
			}
			resp, err := cli.Do(req)
			if err == nil {
				var ts ExitTrayStatus
				decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ts)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && decErr == nil {
					gotVer := model.NormalizeVersion(ts.Version)
					if wantVer == "" || wantVer == "dev" || gotVer == wantVer {
						return nil
					}
					lastErr = fmt.Errorf("phiên bản sau khởi động chưa khớp (got=%q want=%q)", gotVer, wantVer)
				} else {
					lastErr = fmt.Errorf("tray-status HTTP %d (%v)", resp.StatusCode, decErr)
				}
			} else {
				lastErr = err
			}
			time.Sleep(500 * time.Millisecond)
		}
		if lastErr == nil {
			lastErr = errors.New("quá thời gian chờ 25s nhưng tiến trình mới không mở local control socket")
		}
		return lastErr
	}

	var hooks binarySwapHooks
	hooks.Logf = logf
	hooks.ScheduleDel = scheduleDeleteOnReboot
	hooks.VerifyHealth = verifyHealth

	if strings.EqualFold(*mode, "service") {
		hooks.StopOld = func() error {
			stopWindowsExitServiceAndWait(15 * time.Second)
			_ = waitForPIDExit(*parentPID, 5*time.Second)
			time.Sleep(300 * time.Millisecond)
			return nil
		}
		hooks.StartNew = func() error {
			return ControlWindowsExitService(true)
		}
		hooks.StopBrokenNew = func() error {
			stopWindowsExitServiceAndWait(10 * time.Second)
			time.Sleep(300 * time.Millisecond)
			return nil
		}
		hooks.StartOld = func() error {
			return ControlWindowsExitService(true)
		}
	} else {
		portableArgs := []string{"exit-agent", "-tray", "-data-dir", *dataDir, "-socket", *socketPath}
		if *transport != "" {
			portableArgs = append(portableArgs, "-relay-transport", *transport)
		}
		if *allowInsecure {
			portableArgs = append(portableArgs, "-allow-insecure-hub")
		}
		hooks.StopOld = func() error {
			if !waitForPIDExit(*parentPID, 15*time.Second) {
				logf("parent portable pid %d did not exit in 15s; terminating", *parentPID)
				terminatePID(*parentPID)
				_ = waitForPIDExit(*parentPID, 3*time.Second)
			}
			time.Sleep(400 * time.Millisecond)
			return nil
		}
		hooks.StartNew = func() error {
			return launchHeadlessProcess(*targetExe, portableArgs...)
		}
		hooks.StopBrokenNew = func() error {
			killOtherV6NodeProcesses()
			time.Sleep(400 * time.Millisecond)
			return nil
		}
		hooks.StartOld = func() error {
			return launchHeadlessProcess(*targetExe, portableArgs...)
		}
	}

	err := applyBinarySwapWithRollback(context.Background(), *targetExe, *stagingExe, *dataDir, *fromVer, *expectedVer, hooks)
	if err != nil {
		logf("exit-apply-update finished with error: %v", err)
		return err
	}
	logf("exit-apply-update completed successfully!")
	return nil
}
