package agent

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/tray"
)

func cmdRelayAgent(args []string) error {
	fs := flag.NewFlagSet("relay-agent", flag.ExitOnError)
	var (
		dataDir         = fs.String("data-dir", "/var/lib/v6node-relay", "Thư mục dữ liệu Relay Node")
		socketPath      = fs.String("socket", "", "Unix/TCP control socket cục bộ")
		listenHost      = fs.String("listen-host", "0.0.0.0", "IP bind cổng proxy công cộng")
		portStart       = fs.Int("port-start", 50000, "Port bắt đầu (>= 1024, không dùng port thấp)")
		maxProxies      = fs.Int("max-proxies", 1000, "Số lượng port proxy tối đa")
		relayListen     = fs.String("relay-listen", "0.0.0.0:8443", "Cổng lắng nghe Dual-Stack QUIC UDP + TLS/yamux TCP cho Exit Node")
		relayPublicAddr = fs.String("relay-public-addr", "", "Địa chỉ công khai host:port để Exit Node kết nối (vd: 103.1.2.3:8443)")
		ipv4Public      = fs.String("ipv4-public", "", "IPv4 công khai của VPS Relay (tự phát hiện nếu bỏ trống)")
		hubURL          = fs.String("hub-url", "", "URL Central Hub")
		enrollToken     = fs.String("enroll-token", "", "Enroll Token dùng 1 lần để tự đăng ký ngay khi khởi động")
		blockPort25     = fs.Bool("block-port-25", true, "Chặn SMTP port 25")
		idleTimeout     = fs.Int("idle-timeout", 300, "Idle timeout cho kết nối proxy (giây)")
		maxConnsGlobal  = fs.Int("max-conns", 10000, "Giới hạn tổng kết nối đồng thời")
		maxConnsPerPort = fs.Int("max-conns-per-port", 1000, "Giới hạn kết nối trên mỗi port")
		zeroCopy        = fs.Bool("zero-copy", false, "Bật zero-copy splice trên Linux")
		allowInsecure   = fs.Bool("allow-insecure-hub", false, "Cho phép ws:// / http:// khi chạy local dev")
		insecureSkip    = fs.Bool("insecure-skip-verify", false, "Bỏ qua kiểm tra TLS cert Hub (dev)")
	)
	_ = fs.Parse(args)

	if *socketPath == "" {
		if runtime.GOOS == "linux" {
			*socketPath = "/run/v6node-relay/agent.sock"
		} else {
			*socketPath = filepath.Join(*dataDir, "relay.sock")
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	svc, err := NewRelayService(ctx, RelayConfig{
		DataDir:            *dataDir,
		SocketPath:         *socketPath,
		ListenHost:         *listenHost,
		PortStart:          *portStart,
		MaxProxies:         *maxProxies,
		RelayListenAddr:    *relayListen,
		RelayPublicAddr:    *relayPublicAddr,
		IPv4Public:         *ipv4Public,
		HubURL:             *hubURL,
		BlockPort25:        *blockPort25,
		IdleTimeoutSec:     *idleTimeout,
		MaxConnsGlobal:     *maxConnsGlobal,
		MaxConnsPerPort:    *maxConnsPerPort,
		ZeroCopy:           *zeroCopy,
		AllowInsecureHub:   *allowInsecure,
		InsecureSkipVerify: *insecureSkip,
		Logger:             logger,
	})
	if err != nil {
		return err
	}
	defer svc.Close()

	if err := svc.Start(ctx); err != nil {
		return err
	}
	if _, err := svc.ServeLocalSocket(ctx, *socketPath); err != nil {
		logger.Warn("relay local socket warning", "err", err)
	}

	if *enrollToken != "" && *hubURL != "" {
		st := svc.Status(ctx)
		if !st.Enrolled {
			enr, err := svc.Enroll(ctx, *hubURL, *enrollToken)
			if err != nil {
				return fmt.Errorf("đăng ký Relay Node thất bại: %w", err)
			}
			logger.Info("enrolled relay node", "node_id", enr.NodeID, "name", enr.Name, "port_start", enr.PortStart)
		}
	}

	logger.Info("v6node relay-agent running", "version", Version, "relay_listen", svc.RelayServer().Addr(), "port_start", *portStart)
	<-ctx.Done()
	logger.Info("v6node relay-agent shutting down")
	return nil
}

func defaultExitDataDir() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "v6node-exit")
		}
		return `.v6node-exit-data`
	}
	return "/var/lib/v6node-exit"
}

func defaultExitSocketPath(dataDir string) string {
	if runtime.GOOS == "windows" {
		return "tcp://127.0.0.1:18039"
	}
	return "/run/v6node-exit/agent.sock"
}

func cmdExitAgent(args []string) error {
	fs := flag.NewFlagSet("exit-agent", flag.ExitOnError)
	var (
		dataDir       = fs.String("data-dir", defaultExitDataDir(), "Thư mục dữ liệu NAT Exit Node")
		socketPath    = fs.String("socket", "", "Control socket cục bộ (mặc định tcp://127.0.0.1:18039 trên Windows)")
		driverMode    = fs.String("driver", "auto", "Chế độ mạng: auto | mock")
		iface         = fs.String("iface", "", "Ghi đè tên card mạng (vd: Ethernet, Wi-Fi, eth0)")
		ipv6Subnet    = fs.String("ipv6-subnet", "", "Ghi đè IPv6 subnet /64 nếu cần")
		transport     = fs.String("relay-transport", "auto", "Giao thức tunnel tới Relay: auto (QUIC->TCP) | quic | tcp")
		tcpPool       = fs.Int("tcp-pool", 2, "Số kết nối TCP song song khi fallback TLS+yamux (1-4)")
		hubURL        = fs.String("hub-url", "", "URL Central Hub")
		enrollToken   = fs.String("enroll-token", "", "Enroll Token dùng 1 lần để tự đăng ký")
		blockPort25   = fs.Bool("block-port-25", true, "Chặn SMTP port 25")
		idleTimeout   = fs.Int("idle-timeout", 300, "Idle timeout (giây)")
		cleanupV6     = fs.Bool("cleanup-ipv6-on-exit", true, "Tự gỡ các IPv6 phụ khỏi card mạng khi tắt dịch vụ")
		withTray      = fs.Bool("tray", false, "Chạy kèm Windows System Tray icon trong cùng tiến trình (chế độ Portable)")
		allowInsecure = fs.Bool("allow-insecure-hub", false, "Cho phép ws:// / http:// khi chạy local dev")
		insecureSkip  = fs.Bool("insecure-skip-verify", false, "Bỏ qua kiểm tra TLS cert Hub (dev)")
	)
	_ = fs.Parse(args)

	if *socketPath == "" {
		*socketPath = defaultExitSocketPath(*dataDir)
	}

	useTray := *withTray && runtime.GOOS == "windows"
	if useTray {
		// Detach console immediately before any network/DB init so no terminal window ever hangs on boot
		tray.DetachConsoleIfOwned()
		EnsureTrayStartupHeadless()
	}

	logger, closeLog := newExitLogger(*dataDir, useTray)
	defer closeLog()

	cfg := ExitConfig{
		DataDir:            *dataDir,
		SocketPath:         *socketPath,
		DriverMode:         *driverMode,
		Iface:              *iface,
		IPv6Subnet:         *ipv6Subnet,
		TransportMode:      *transport,
		TCPPoolSize:        *tcpPool,
		HubURL:             *hubURL,
		BlockPort25:        *blockPort25,
		IdleTimeoutSec:     *idleTimeout,
		CleanupIPv6OnExit:  *cleanupV6,
		AllowInsecureHub:   *allowInsecure,
		InsecureSkipVerify: *insecureSkip,
		Logger:             logger,
	}

	// Auto-detect Windows Service Control Manager (Session 0)
	if IsRunningAsWindowsService() {
		return RunExitAsWindowsService(cfg, *socketPath)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if useTray {
		cfg.OnSelfUpdateShutdown = func() { cancel() }
	}

	svc, err := NewExitService(ctx, cfg)
	if err != nil {
		return err
	}

	if useTray {
		// Start network probing, local socket, and Hub/Relay tunnels in the background
		// so the System Tray icon appears instantaneously even when offline at Windows boot!
		startDone := make(chan struct{})
		go func() {
			defer close(startDone)
			if serr := svc.Start(ctx); serr != nil {
				logger.Error("exit-agent start failed", "err", serr)
				return
			}
			if _, serr := svc.ServeLocalSocket(ctx, *socketPath); serr != nil {
				logger.Warn("exit local socket warning", "err", serr)
			}
			if *enrollToken != "" && *hubURL != "" {
				st := svc.Status(ctx)
				if !st.Enrolled {
					enr, eerr := svc.Enroll(ctx, *hubURL, *enrollToken)
					if eerr != nil {
						logger.Error("đăng ký NAT Exit Node thất bại", "err", eerr)
					} else {
						logger.Info("enrolled exit node", "node_id", enr.NodeID, "name", enr.Name)
					}
				}
			}
			st := svc.Status(ctx)
			logger.Info("v6node exit-agent running (portable tray)",
				"version", Version,
				"os", st.OSType,
				"driver", st.Driver,
				"ipv6_multi_ready", st.IPv6MultiReady,
				"ipv6_subnet", st.IPv6Subnet,
			)
		}()

		var closeSvcOnce sync.Once
		closeSvc := func() {
			closeSvcOnce.Do(func() {
				_ = svc.Close()
			})
		}

		defer func() {
			cancel()
			<-startDone
			closeSvc()
		}()

		return tray.Run(ctx, tray.Callbacks{
			FetchStatus: func(c context.Context) tray.Snapshot {
				return formatExitTraySnapshot(svc.TrayStatus(c), "Dừng Exit Agent & Thoát")
			},
			OnProbeIPv6: func(c context.Context) string {
				caps := svc.ProbeCapabilities(c)
				if caps.IPv6MultiReady {
					return fmt.Sprintf("Đa IPv6 SẴN SÀNG (%s trên %s)!", caps.IPv6Subnet, caps.Iface)
				}
				return "Chưa bật đa IPv6: " + caps.IPv6MultiReason
			},
			OnCheckUpdate: func(c context.Context) string {
				res, err := svc.TriggerSelfUpdate(c, model.ExitUpdateTriggerRequest{})
				if err != nil {
					return "Lỗi cập nhật: " + err.Error()
				}
				if res.Message != "" {
					return res.Message
				}
				return "Đã kiểm tra cập nhật xong."
			},
			OnUninstall: func() (bool, error) {
				// Release in-process ExitService first (without cancelling tray message loop yet)
				select {
				case <-startDone:
				case <-time.After(2 * time.Second):
				}
				closeSvc()
				return UninstallWindowsExitAll(*dataDir, true)
			},
			OnQuit: func() { cancel() },
		})
	}

	defer svc.Close()

	if err := svc.Start(ctx); err != nil {
		return err
	}
	if _, err := svc.ServeLocalSocket(ctx, *socketPath); err != nil {
		logger.Warn("exit local socket warning", "err", err)
	}

	if *enrollToken != "" && *hubURL != "" {
		st := svc.Status(ctx)
		if !st.Enrolled {
			enr, err := svc.Enroll(ctx, *hubURL, *enrollToken)
			if err != nil {
				return fmt.Errorf("đăng ký NAT Exit Node thất bại: %w", err)
			}
			logger.Info("enrolled exit node", "node_id", enr.NodeID, "name", enr.Name)
		}
	}

	st := svc.Status(ctx)
	logger.Info("v6node exit-agent running",
		"version", Version,
		"os", st.OSType,
		"driver", st.Driver,
		"ipv6_multi_ready", st.IPv6MultiReady,
		"ipv6_subnet", st.IPv6Subnet,
	)

	<-ctx.Done()
	logger.Info("v6node exit-agent shutting down")
	return nil
}

// newExitLogger writes structured logs to <dataDir>/exit-agent.log when running headless/tray/service
// (so users can inspect logs from the tray menu and nothing writes to a detached console).
func newExitLogger(dataDir string, toFile bool) (*slog.Logger, func()) {
	if !toFile || strings.TrimSpace(dataDir) == "" {
		return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})), func() {}
	}
	_ = os.MkdirAll(dataDir, 0o700)
	logPath := filepath.Join(dataDir, "exit-agent.log")
	// Keep log file compact across reboots (truncate if > 5 MiB)
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > 5<<20 {
		_ = os.Truncate(logPath, 0)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})), func() {}
	}
	return slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo})), func() { _ = f.Close() }
}

// cmdTray launches the lightweight Windows System Tray Companion connected to the background v6node-exit Service.
func cmdTray(args []string) error {
	fs := flag.NewFlagSet("tray", flag.ExitOnError)
	var (
		dataDir    = fs.String("data-dir", defaultExitDataDir(), "Thư mục dữ liệu của v6node-exit Service")
		socketPath = fs.String("socket", "tcp://127.0.0.1:18039", "Địa chỉ loopback control socket của v6node-exit Service")
	)
	_ = fs.Parse(args)

	// Immediately hide/detach console window if launched standalone (e.g. Windows Startup)
	tray.DetachConsoleIfOwned()
	EnsureTrayStartupHeadless()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	baseAddr := strings.TrimPrefix(*socketPath, "tcp://")
	if err := validateLoopbackTCPControlAddr(baseAddr); err != nil {
		return err
	}
	baseURL := "http://" + baseAddr
	httpCli := &http.Client{Timeout: 4 * time.Second}

	readToken := func() string {
		b, err := os.ReadFile(filepath.Join(*dataDir, "local.token"))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}

	var (
		reloadMu      sync.Mutex
		mismatchCount int
		reloading     bool
	)

	return tray.Run(ctx, tray.Callbacks{
		FetchStatus: func(c context.Context) tray.Snapshot {
			req, _ := http.NewRequestWithContext(c, http.MethodGet, baseURL+"/agent/v1/exit/tray-status", nil)
			if tok := readToken(); tok != "" {
				req.Header.Set("X-V6Node-Local-Token", tok)
			}
			resp, err := httpCli.Do(req)
			if err != nil {
				return tray.Snapshot{
					Color:       tray.StateRed,
					Tooltip:     "v6node Exit — Dịch vụ chưa chạy",
					StatusLine:  "v6node Exit — Dịch vụ v6node-exit chưa chạy",
					NetworkLine: "Không kết nối được local daemon (" + baseAddr + ")",
					TrafficLine: "Kiểm tra Windows Service: v6node-exit",
					DataDir:     *dataDir,
					QuitLabel:   "Thoát khay hệ thống",
				}
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			var ts ExitTrayStatus
			if err := json.Unmarshal(raw, &ts); err != nil {
				return tray.Snapshot{
					Color:      tray.StateRed,
					Tooltip:    "v6node Exit — Lỗi đọc trạng thái",
					StatusLine: "v6node Exit — Lỗi đọc trạng thái",
					DataDir:    *dataDir,
					QuitLabel:  "Thoát khay hệ thống",
				}
			}
			// Seamless Session-1 Tray Companion auto-reload when background Windows Service upgraded to a newer version!
			if runtime.GOOS == "windows" && ts.Version != "" && model.CompareSemver(ts.Version, Version) != 0 {
				reloadMu.Lock()
				mismatchCount++
				shouldReload := mismatchCount >= 2 && !reloading
				if shouldReload {
					reloading = true
				}
				reloadMu.Unlock()
				if shouldReload {
					go func() {
						if exePath, eerr := os.Executable(); eerr == nil {
							newExe := filepath.Join(filepath.Dir(exePath), "v6node.exe")
							if _, serr := os.Stat(newExe); serr == nil {
								if lerr := launchHeadlessProcess(newExe, "tray", "-data-dir", *dataDir, "-socket", *socketPath); lerr == nil {
									time.Sleep(300 * time.Millisecond)
									cancel()
									return
								}
							}
						}
						reloadMu.Lock()
						reloading = false
						reloadMu.Unlock()
					}()
				}
			} else if ts.Version != "" {
				reloadMu.Lock()
				mismatchCount = 0
				reloadMu.Unlock()
			}
			return formatExitTraySnapshot(ts, "Thoát khay hệ thống")
		},
		OnProbeIPv6: func(c context.Context) string {
			req, _ := http.NewRequestWithContext(c, http.MethodPost, baseURL+"/agent/v1/exit/probe", nil)
			if tok := readToken(); tok != "" {
				req.Header.Set("X-V6Node-Local-Token", tok)
			}
			resp, err := httpCli.Do(req)
			if err != nil {
				return "Không kết nối được dịch vụ v6node-exit: " + err.Error()
			}
			defer resp.Body.Close()
			var caps netmgr.ExitCapabilities
			if err := json.NewDecoder(resp.Body).Decode(&caps); err != nil {
				return "Lỗi đọc kết quả kiểm tra IPv6"
			}
			if caps.IPv6MultiReady {
				return fmt.Sprintf("Đa IPv6 SẴN SÀNG (%s trên %s)!", caps.IPv6Subnet, caps.Iface)
			}
			return "Chưa bật đa IPv6: " + caps.IPv6MultiReason
		},
		OnCheckUpdate: func(c context.Context) string {
			updCli := &http.Client{Timeout: 3 * time.Minute}
			req, _ := http.NewRequestWithContext(c, http.MethodPost, baseURL+"/agent/v1/exit/update", strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			if tok := readToken(); tok != "" {
				req.Header.Set("X-V6Node-Local-Token", tok)
			}
			resp, err := updCli.Do(req)
			if err != nil {
				return "Không kết nối được dịch vụ v6node-exit: " + err.Error()
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if resp.StatusCode >= 300 {
				var errObj struct {
					Error string `json:"error"`
				}
				if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
					return errObj.Error
				}
				return fmt.Sprintf("Cập nhật thất bại (HTTP %d)", resp.StatusCode)
			}
			var res model.ExitUpdateTriggerResponse
			if err := json.Unmarshal(raw, &res); err != nil {
				return "Đã gửi lệnh cập nhật."
			}
			if res.Message != "" {
				return res.Message
			}
			return "Đã kiểm tra cập nhật xong."
		},
		OnUninstall: func() (bool, error) {
			return UninstallWindowsExitAll(*dataDir, true)
		},
		OnQuit: func() { cancel() },
	})
}

func formatExitTraySnapshot(ts ExitTrayStatus, quitLabel string) tray.Snapshot {
	color := tray.StateRed
	statusStr := "Offline"
	if ts.HubConnected && ts.RelayConnected {
		color = tray.StateGreen
		tr := strings.ToUpper(ts.RelayTransport)
		if tr == "" {
			tr = "TUNNEL"
		}
		statusStr = fmt.Sprintf("Online (%s)", tr)
	} else if ts.HubConnected || ts.RelayConnected {
		color = tray.StateYellow
		if ts.HubConnected {
			statusStr = "Hub OK · Đang nối Relay..."
		} else {
			statusStr = "Relay OK · Đang nối Hub..."
		}
	}

	title := ts.NodeName
	if title == "" {
		title = "v6node Exit"
	}

	netLine := fmt.Sprintf("IPv4: OK · %d proxy", ts.SlotCount)
	if ts.Capabilities.IPv6MultiReady {
		netLine = fmt.Sprintf("Đa IPv6: Sẵn sàng (%s) · %d proxy", ts.Capabilities.IPv6Subnet, ts.SlotCount)
	} else if ts.Capabilities.IPv6BaseReady {
		netLine = fmt.Sprintf("IPv4 + Base IPv6 · %d proxy", ts.SlotCount)
	}

	trafficLine := fmt.Sprintf("Đang kết nối: %d conn · ↓%s ↑%s",
		ts.ActiveConns, formatHumanBytes(ts.BytesOut), formatHumanBytes(ts.BytesIn))

	hubHost := extractHubDomain(ts.HubURL)
	ver := model.NormalizeVersion(ts.Version)
	var hubLine string
	switch {
	case hubHost != "" && ver != "":
		hubLine = fmt.Sprintf("Hub: %s · v%s", hubHost, ver)
	case hubHost != "":
		hubLine = fmt.Sprintf("Hub: %s", hubHost)
	case ver != "":
		hubLine = fmt.Sprintf("Phiên bản: v%s", ver)
	}

	return tray.Snapshot{
		Color:       color,
		Tooltip:     fmt.Sprintf("%s — %s (%d proxy)", title, statusStr, ts.SlotCount),
		StatusLine:  fmt.Sprintf("%s — %s", title, statusStr),
		NetworkLine: netLine,
		TrafficLine: trafficLine,
		HubLine:     hubLine,
		DataDir:     ts.DataDir,
		QuitLabel:   quitLabel,
	}
}

func extractHubDomain(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return u.Host
	}
	s := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	return s
}

func formatHumanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return errors.New("sử dụng: v6node service <install|uninstall|start|stop> [flags]")
	}
	action := strings.ToLower(args[0])
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	var (
		dataDir    = fs.String("data-dir", defaultExitDataDir(), "Thư mục dữ liệu v6node-exit")
		socketPath = fs.String("socket", "tcp://127.0.0.1:18039", "Loopback control socket")
		transport  = fs.String("relay-transport", "auto", "Giao thức tunnel: auto | quic | tcp")
	)
	_ = fs.Parse(args[1:])

	switch action {
	case "install":
		if err := InstallWindowsExitService("", *dataDir, *socketPath, *transport); err != nil {
			return err
		}
		fmt.Println("Đã cài đặt Windows Service 'v6node-exit' (tự khởi động cùng Windows, quyền LocalSystem hỗ trợ đa IPv6).")
		return nil
	case "uninstall":
		if err := UninstallWindowsExitService(); err != nil {
			return err
		}
		fmt.Println("Đã gỡ Windows Service 'v6node-exit'.")
		return nil
	case "start":
		if err := ControlWindowsExitService(true); err != nil {
			return err
		}
		fmt.Println("Đã khởi động dịch vụ 'v6node-exit'.")
		return nil
	case "stop":
		if err := ControlWindowsExitService(false); err != nil {
			return err
		}
		fmt.Println("Đã dừng dịch vụ 'v6node-exit'.")
		return nil
	default:
		return fmt.Errorf("hành động service không hợp lệ %q (hỗ trợ: install, uninstall, start, stop)", action)
	}
}

func cmdUninstallExit(args []string) error {
	fs := flag.NewFlagSet("uninstall-exit", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultExitDataDir(), "Thư mục dữ liệu v6node-exit cần xóa")
	_ = fs.Parse(args)

	cancelled, err := UninstallWindowsExitAll(*dataDir, false)
	if err != nil {
		return err
	}
	if cancelled {
		return nil
	}
	fmt.Println("Đã gỡ cài đặt hoàn toàn v6node Exit khỏi Windows.")
	return nil
}
