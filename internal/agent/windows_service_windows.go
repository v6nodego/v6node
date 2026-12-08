//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsExitServiceName = "v6node-exit"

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

	svcInst, err := NewExitService(ctx, h.cfg)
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

	if existing, err := m.OpenService(windowsExitServiceName); err == nil {
		_ = existing.Close()
		return fmt.Errorf("dịch vụ %s đã tồn tại (hãy chạy 'v6node service uninstall' trước)", windowsExitServiceName)
	}

	args := []string{"exit-agent", "-data-dir", dataDir}
	if socketPath != "" {
		args = append(args, "-socket", socketPath)
	}
	if transport != "" {
		args = append(args, "-relay-transport", transport)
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
