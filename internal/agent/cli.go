package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/tunnel"
)

// DefaultSocketPath returns the platform-appropriate CLI control socket path.
func DefaultSocketPath(dataDir string) string {
	if env := os.Getenv("V6NODE_SOCKET"); env != "" {
		return env
	}
	if runtime.GOOS == "linux" {
		return "/run/v6node/agent.sock"
	}
	if dataDir == "" {
		dataDir = filepath.Join(os.TempDir(), "v6node")
	}
	return filepath.Join(dataDir, "agent.sock")
}

// RunCLI executes the `v6node` command line entrypoint.
func RunCLI(args []string) int {
	if len(args) == 0 {
		if handled, code := tryRunEmbeddedExitInstaller(); handled {
			return code
		}
		printRootHelp()
		return 0
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRootHelp()
		return 0
	}

	cmd := args[0]
	subArgs := args[1:]

	var err error
	switch cmd {
	case "agent":
		err = cmdAgent(subArgs)
	case "vpn-agent":
		err = cmdVPNAgent(subArgs)
	case "relay-agent":
		err = cmdRelayAgent(subArgs)
	case "exit-agent":
		err = cmdExitAgent(subArgs)
	case "tray":
		err = cmdTray(subArgs)
	case "service":
		err = cmdService(subArgs)
	case "uninstall-exit":
		err = cmdUninstallExit(subArgs)
	case "install-embedded":
		err = cmdInstallEmbedded(subArgs)
	case "status":
		err = cmdStatus(subArgs)
	case "quota":
		err = cmdQuota(subArgs)
	case "list":
		err = cmdList(subArgs)
	case "create":
		err = cmdCreate(subArgs)
	case "bulk":
		err = cmdBulk(subArgs)
	case "rotate":
		err = cmdRotate(subArgs)
	case "edit":
		err = cmdEdit(subArgs)
	case "delete":
		err = cmdDelete(subArgs)
	case "check":
		err = cmdCheck(subArgs)
	case "export":
		err = cmdExport(subArgs)
	case "import-3proxy":
		err = cmdImport3Proxy(subArgs)
	case "creds":
		err = cmdCreds(subArgs)
	case "logs":
		err = cmdLogs(subArgs)
	case "sync":
		err = cmdSync(subArgs)
	case "enroll":
		err = cmdEnroll(subArgs)
	case "restore":
		err = cmdRestore(subArgs)
	case "update":
		err = cmdUpdate(subArgs)
	case "exit-apply-update":
		err = cmdExitApplyUpdate(subArgs)
	case "version":
		fmt.Printf("v6node %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printRootHelp()
		return 2
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func printRootHelp() {
	fmt.Print(`v6node — Headless IPv6 Proxy Node Daemon & CLI (v` + Version + `)

Sử dụng:
  v6node <command> [flags]

Lệnh chính:
  agent          Chạy daemon v6node (IPv6 Proxy Engine + Netlink Reconciler + WSS Tunnel)
  vpn-agent      Chạy daemon v6node-vpn độc lập (Geo-IPv4 VPN Proxy + sing-box supervisor + WSS Tunnel)
  relay-agent    Chạy daemon v6node-relay trên VPS công cộng (Dual-Stack QUIC/TCP trung chuyển NAT Exit Node)
  exit-agent     Chạy daemon v6node-exit trên Windows/Linux sau router NAT (0 port mở, hỗ trợ đa IPv6 & IPv4)
  tray           Mở Windows System Tray icon theo dõi dịch vụ v6node-exit chạy nền
  service        Quản lý Windows Service v6node-exit (install | uninstall | start | stop)
  uninstall-exit Gỡ cài đặt hoàn toàn v6node Exit trên Windows (Service + Startup + dữ liệu)
  status         Xem trạng thái node, driver, subnet, quota, kết nối Hub
  quota          Xem hoặc cập nhật giới hạn port (--port-start, --max-proxies, --force-local)
  list           Liệt kê toàn bộ proxy đang quản lý trên node
  create         Tạo 1 proxy mới (--port, --proto, --user, --pass, --reuse-creds, --mode)
  bulk           Tạo hàng loạt N proxy (--count, --proto, --user, --pass, --random-pass, --mode)
  rotate         Xoay IPv6 tức thì (<5ms) cho 1 hoặc nhiều port (--ports 60001,60002 | --all | --force)
  edit           Sửa cấu hình proxy (--port, --proto, --user, --pass, --enable/--disable, --auto-rotate)
  delete         Xóa proxy theo danh sách port (--ports 60001,60002, --force)
  check          Kiểm tra egress IPv6 thực tế của port (--port, --echo-url)
  export         Xuất danh sách proxy (--format user:pass@host:port|host:port:user:pass|url|json)
  import-3proxy  Di trú từ 3proxy cũ (chạy bằng sudo; có auto-rollback & --adopt-orphans)
  creds          Xem Credential Vault (user:pass gần nhất theo từng port)
  logs           Xem lịch sử xoay IPv6 (--port, --limit)
  sync           Xem trạng thái (db_epoch, rev) đồng bộ về Hub
  enroll         Ghi danh node vào Central Hub (--hub-url, --token)
  restore        Khôi phục node sau khi rebuild VPS (--hub-url, --node-id, --restore-token)
  update         Tự cập nhật binary v6node từ GitHub Releases có verify SHA-256 (sudo v6node update)
  version        In phiên bản binary

Biến môi trường:
  V6NODE_SOCKET  Đường dẫn Unix socket control (mặc định: /run/v6node/agent.sock)
`)
}

func newLocalClient(socketPath string) *http.Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath("")
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if strings.HasPrefix(socketPath, "tcp://") {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", strings.TrimPrefix(socketPath, "tcp://"))
				}
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

func callDaemon(socketPath, method, path string, reqBody any, out any) ([]byte, error) {
	cli := newLocalClient(socketPath)
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://agent.local"+path, body)
	if err != nil {
		return nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if strings.HasPrefix(socketPath, "tcp://") {
		tok := strings.TrimSpace(os.Getenv("V6NODE_LOCAL_TOKEN"))
		if tok == "" {
			if b, err := os.ReadFile(filepath.Join(defaultExitDataDir(), "local.token")); err == nil {
				tok = strings.TrimSpace(string(b))
			}
		}
		if tok != "" {
			req.Header.Set("X-V6Node-Local-Token", tok)
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("không thể kết nối daemon (%s): %w", socketPath, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s", e.Error)
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return raw, err
		}
	}
	return raw, nil
}

func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	var (
		dataDir         string
		socketPath      string
		driverMode      string
		iface           string
		ipv6Subnet      string
		ipv4Public      string
		listenHost      string
		portStart       int
		maxProxies      int
		hubURL          string
		enrollToken     string
		restoreNodeID   string
		restoreToken     string
		insecureTLS      bool
		allowInsecureHub bool
		zeroCopy         bool
		blockPort25     bool
		idleTimeoutSec  int
		graceDrainSec   int
		maxConnsGlobal  int
		maxConnsPerPort int
		allowlistCSV    string
	)
	defaultData := "/var/lib/v6node"
	if runtime.GOOS != "linux" {
		defaultData = filepath.Join(".", ".v6node-data")
	}
	fs.StringVar(&dataDir, "data-dir", defaultData, "Thư mục lưu SQLite và identity.key")
	fs.StringVar(&socketPath, "socket", "", "Unix socket path (hoặc tcp://127.0.0.1:18038)")
	fs.StringVar(&driverMode, "driver", model.DriverAuto, "NetDriver: auto | routed | onlink | mock")
	fs.StringVar(&iface, "iface", "", "Override tên interface mạng (vd: eth0)")
	fs.StringVar(&ipv6Subnet, "subnet", "", "Override IPv6 subnet CIDR (vd: 2001:db8:1::/64)")
	fs.StringVar(&ipv4Public, "ipv4-public", "", "Override địa chỉ IPv4 public")
	fs.StringVar(&listenHost, "listen-host", "0.0.0.0", "Địa chỉ bind listener proxy")
	fs.IntVar(&portStart, "port-start", 60000, "Port bắt đầu quota")
	fs.IntVar(&maxProxies, "max-proxies", 1000, "Số lượng proxy tối đa quota")
	fs.StringVar(&hubURL, "hub-url", "", "URL API của Central Hub (vd: https://api.domain.com)")
	fs.StringVar(&enrollToken, "enroll-token", "", "Enroll token 1 lần để tự động ghi danh lúc khởi động")
	fs.StringVar(&restoreNodeID, "restore-from-hub", "", "Node ID cần khôi phục từ Hub")
	fs.StringVar(&restoreToken, "restore-token", "", "Restore token 1 lần từ Hub")
	fs.BoolVar(&insecureTLS, "insecure", false, "Bỏ qua verify TLS khi kết nối Hub (chỉ dùng dev/local)")
	fs.BoolVar(&allowInsecureHub, "allow-insecure-hub", false, "Cho phép hub_url dùng http/ws không mã hóa cho host ngoài localhost (chỉ dùng dev)")
	fs.BoolVar(&zeroCopy, "zero-copy", false, "Bật chế độ splice(2) zero-copy cho VPS RAM thấp")
	fs.BoolVar(&blockPort25, "block-port-25", true, "Chặn outbound SMTP port 25")
	fs.IntVar(&idleTimeoutSec, "idle-timeout", 300, "Idle timeout giây (300-1800)")
	fs.IntVar(&graceDrainSec, "grace-drain", 10, "Thời gian drain kết nối cũ khi xoay IP (giây)")
	fs.IntVar(&maxConnsGlobal, "max-conns", 10000, "Giới hạn tổng kết nối đồng thời")
	fs.IntVar(&maxConnsPerPort, "max-conns-per-port", 1000, "Giới hạn kết nối mỗi port")
	fs.StringVar(&allowlistCSV, "client-allowlist", "", "Danh sách IP/CIDR client được phép (cách nhau dấu phẩy)")
	_ = fs.Parse(args)

	if socketPath == "" {
		socketPath = DefaultSocketPath(dataDir)
	}
	var allowlist []string
	if allowlistCSV != "" {
		for _, s := range strings.Split(allowlistCSV, ",") {
			if t := strings.TrimSpace(s); t != "" {
				allowlist = append(allowlist, t)
			}
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	svc, err := NewService(ctx, Config{
		DataDir:            dataDir,
		SocketPath:         socketPath,
		DriverMode:         driverMode,
		Iface:              iface,
		IPv6Subnet:         ipv6Subnet,
		IPv4Public:         ipv4Public,
		ListenHost:         listenHost,
		PortStart:          portStart,
		MaxProxies:         maxProxies,
		HubURL:             hubURL,
		InsecureSkipVerify: insecureTLS,
		AllowInsecureHub:   allowInsecureHub,
		ZeroCopy:           zeroCopy,
		BlockPort25:        blockPort25,
		IdleTimeoutSec:     idleTimeoutSec,
		GraceDrainSec:      graceDrainSec,
		MaxConnsGlobal:     maxConnsGlobal,
		MaxConnsPerPort:    maxConnsPerPort,
		ClientAllowlist:    allowlist,
		Logger:             logger,
	})
	if err != nil {
		return err
	}
	defer svc.Close()

	if err := svc.Start(ctx); err != nil {
		return err
	}
	if _, err := svc.ServeLocalSocket(ctx, socketPath); err != nil {
		return err
	}

	// Optional one-shot enroll or restore on startup
	if restoreNodeID != "" && restoreToken != "" && hubURL != "" {
		res, err := svc.RestoreFromHub(ctx, hubURL, restoreNodeID, restoreToken)
		if err != nil {
			return fmt.Errorf("restore-from-hub failed: %w", err)
		}
		logger.Info("restored node from hub", "node_id", res.NodeID, "proxies", len(res.Proxies), "regenerated_ipv6", res.RegenerateIPv6)
	} else if enrollToken != "" && hubURL != "" && !svc.isEnrolled(ctx) {
		res, err := svc.Enroll(ctx, hubURL, enrollToken)
		if err != nil {
			return fmt.Errorf("enroll failed: %w", err)
		}
		logger.Info("enrolled node with hub", "node_id", res.NodeID, "name", res.Name)
	}

	st := svc.Status(ctx)
	logger.Info("v6node agent started",
		"driver", st.Driver,
		"subnet", st.IPv6Subnet,
		"base", st.IPv6Base,
		"quota", fmt.Sprintf("%d..%d (%d)", st.PortStart, st.PortStart+st.MaxProxies-1, st.MaxProxies),
		"socket", socketPath,
	)

	<-ctx.Done()
	logger.Info("v6node agent shutting down...")
	return nil
}

func cmdVPNAgent(args []string) error {
	fs := flag.NewFlagSet("vpn-agent", flag.ExitOnError)
	var (
		dataDir         string
		socketPath      string
		singBoxBin      string
		ipv4Public      string
		listenHost      string
		portStart       int
		maxProxies      int
		hubURL          string
		enrollToken     string
		restoreNodeID   string
		restoreToken     string
		insecureTLS      bool
		allowInsecureHub bool
		zeroCopy         bool
		blockPort25     bool
		idleTimeoutSec  int
		graceDrainSec   int
		maxConnsGlobal  int
		maxConnsPerPort int
		allowlistCSV    string
	)
	defaultData := "/var/lib/v6node-vpn"
	if runtime.GOOS != "linux" {
		defaultData = filepath.Join(".", ".v6node-vpn-data")
	}
	fs.StringVar(&dataDir, "data-dir", defaultData, "Thư mục lưu SQLite và identity.key của VPN agent")
	fs.StringVar(&socketPath, "socket", "", "Unix socket path (mặc định: /run/v6node-vpn/agent.sock)")
	fs.StringVar(&singBoxBin, "singbox-bin", "/usr/local/bin/sing-box", "Đường dẫn binary sing-box 1.14.x")
	fs.StringVar(&ipv4Public, "ipv4-public", "", "Override địa chỉ IPv4 public")
	fs.StringVar(&listenHost, "listen-host", "0.0.0.0", "Địa chỉ bind listener proxy")
	fs.IntVar(&portStart, "port-start", 61000, "Port bắt đầu quota VPN")
	fs.IntVar(&maxProxies, "max-proxies", 30, "Số lượng VPN proxy tối đa trên node")
	fs.StringVar(&hubURL, "hub-url", "", "URL API của Central Hub")
	fs.StringVar(&enrollToken, "enroll-token", "", "Enroll token 1 lần để tự động ghi danh lúc khởi động")
	fs.StringVar(&restoreNodeID, "restore-node-id", "", "Node ID cần khôi phục khi dựng lại VPN VPS")
	fs.StringVar(&restoreToken, "restore-token", "", "Restore token 1 lần để khôi phục VPN node từ Hub")
	fs.BoolVar(&insecureTLS, "insecure", false, "Bỏ qua verify TLS khi kết nối Hub (chỉ dùng dev/local)")
	fs.BoolVar(&allowInsecureHub, "allow-insecure-hub", false, "Cho phép hub_url dùng http/ws không mã hóa cho host ngoài localhost (chỉ dùng dev)")
	fs.BoolVar(&zeroCopy, "zero-copy", false, "Bật chế độ splice(2) zero-copy")
	fs.BoolVar(&blockPort25, "block-port-25", true, "Chặn outbound SMTP port 25")
	fs.IntVar(&idleTimeoutSec, "idle-timeout", 300, "Idle timeout giây")
	fs.IntVar(&graceDrainSec, "grace-drain", 10, "Thời gian drain kết nối cũ khi xoay VPN Blue/Green (giây)")
	fs.IntVar(&maxConnsGlobal, "max-conns", 5000, "Giới hạn tổng kết nối đồng thời")
	fs.IntVar(&maxConnsPerPort, "max-conns-per-port", 500, "Giới hạn kết nối mỗi port")
	fs.StringVar(&allowlistCSV, "client-allowlist", "", "Danh sách IP/CIDR client được phép")
	_ = fs.Parse(args)

	if socketPath == "" {
		socketPath = DefaultVPNSocketPath(dataDir)
	}
	var allowlist []string
	if allowlistCSV != "" {
		for _, s := range strings.Split(allowlistCSV, ",") {
			if t := strings.TrimSpace(s); t != "" {
				allowlist = append(allowlist, t)
			}
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	svc, err := NewVPNService(ctx, VPNConfig{
		DataDir:            dataDir,
		SocketPath:         socketPath,
		SingBoxBin:         singBoxBin,
		IPv4Public:         ipv4Public,
		ListenHost:         listenHost,
		PortStart:          portStart,
		MaxProxies:         maxProxies,
		HubURL:             hubURL,
		InsecureSkipVerify: insecureTLS,
		AllowInsecureHub:   allowInsecureHub,
		ZeroCopy:           zeroCopy,
		BlockPort25:        blockPort25,
		IdleTimeoutSec:     idleTimeoutSec,
		GraceDrainSec:      graceDrainSec,
		MaxConnsGlobal:     maxConnsGlobal,
		MaxConnsPerPort:    maxConnsPerPort,
		ClientAllowlist:    allowlist,
		Logger:             logger,
	})
	if err != nil {
		return err
	}
	defer svc.Close()

	if err := svc.Start(ctx); err != nil {
		return err
	}
	if _, err := svc.ServeLocalSocket(ctx, socketPath); err != nil {
		return err
	}

	if restoreNodeID != "" && restoreToken != "" && hubURL != "" {
		res, err := svc.RestoreFromHub(ctx, hubURL, restoreNodeID, restoreToken)
		if err != nil {
			return fmt.Errorf("vpn restore-from-hub failed: %w", err)
		}
		logger.Info("restored vpn node from hub", "node_id", res.NodeID, "proxies", len(res.Proxies))
	} else if enrollToken != "" && hubURL != "" && !svc.isEnrolled(ctx) {
		res, err := svc.Enroll(ctx, hubURL, enrollToken)
		if err != nil {
			return fmt.Errorf("vpn enroll failed: %w", err)
		}
		logger.Info("enrolled vpn node with hub", "node_id", res.NodeID, "name", res.Name)
	}

	st := svc.Status(ctx)
	logger.Info("v6node vpn-agent started",
		"singbox", st.SingBoxVersion,
		"mem_avail_mb", st.MemAvailMB,
		"quota", fmt.Sprintf("%d..%d (%d)", st.PortStart, st.PortStart+st.MaxProxies-1, st.MaxProxies),
		"socket", socketPath,
	)

	<-ctx.Done()
	logger.Info("v6node vpn-agent shutting down...")
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	asJSON := fs.Bool("json", false, "In định dạng JSON")
	_ = fs.Parse(args)

	var st model.NodeStatus
	raw, err := callDaemon(*sock, http.MethodGet, "/agent/v1/status", nil, &st)
	if err != nil {
		return err
	}
	if *asJSON {
		fmt.Println(string(raw))
		return nil
	}
	fmt.Printf("Node ID      : %s (%s) [kind=%s]\n", fallback(st.NodeID, "<chưa enroll>"), fallback(st.Name, "standalone"), fallback(st.NodeKind, model.NodeKindIPv6))
	fmt.Printf("Version      : %s | Uptime: %ds\n", st.Version, st.UptimeSec)
	fmt.Printf("Hub Tunnel   : %v (enrolled=%v)\n", st.HubConnected, st.Enrolled)
	if st.NodeKind == model.NodeKindVPN {
		fmt.Printf("Driver       : %s (sing-box=%s, mem_avail=%dMiB)\n", st.Driver, st.SingBoxVersion, st.MemAvailMB)
	} else {
		fmt.Printf("Driver       : %s (iface=%s)\n", st.Driver, st.Iface)
		fmt.Printf("IPv6         : Base=%s | Subnet=%s (/%d)\n", st.IPv6Base, st.IPv6Subnet, st.PrefixLen)
	}
	fmt.Printf("IPv4         : LAN=%s | Public=%s\n", st.IPv4LAN, st.IPv4Public)
	fmt.Printf("Quota        : %d..%d (max=%d, active=%d/%d)\n", st.PortStart, st.PortStart+st.MaxProxies-1, st.MaxProxies, st.ActiveProxies, st.TotalProxies)
	fmt.Printf("Sync State   : db_epoch=%s | rev=%d\n", st.DBEpoch, st.Rev)
	fmt.Printf("Connections  : active=%d (cap global=%d, per-port=%d, port25_blocked=%v)\n", st.ActiveConns, st.MaxConnsGlobal, st.MaxConnsPerPort, st.BlockPort25)
	return nil
}

func cmdQuota(args []string) error {
	fs := flag.NewFlagSet("quota", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	portStart := fs.Int("port-start", 0, "Port bắt đầu mới")
	maxProxies := fs.Int("max-proxies", 0, "Số lượng proxy tối đa mới")
	forceLocal := fs.Bool("force-local", false, "Ghi đè quota cục bộ ngay cả khi đã enroll Hub (ghi audit log)")
	_ = fs.Parse(args)

	if *portStart == 0 && *maxProxies == 0 {
		var q model.QuotaConfig
		if _, err := callDaemon(*sock, http.MethodGet, "/agent/v1/quota", nil, &q); err != nil {
			return err
		}
		fmt.Printf("Port Start  : %d\nMax Proxies : %d\nRange       : %d-%d\n", q.PortStart, q.MaxProxies, q.PortStart, q.PortStart+q.MaxProxies-1)
		return nil
	}
	var cur model.QuotaConfig
	_, _ = callDaemon(*sock, http.MethodGet, "/agent/v1/quota", nil, &cur)
	ps := *portStart
	if ps == 0 {
		ps = cur.PortStart
	}
	mp := *maxProxies
	if mp == 0 {
		mp = cur.MaxProxies
	}
	var res model.QuotaConfig
	if _, err := callDaemon(*sock, http.MethodPut, "/agent/v1/quota", map[string]any{
		"port_start":  ps,
		"max_proxies": mp,
		"force_local": *forceLocal,
	}, &res); err != nil {
		return err
	}
	fmt.Printf("✅ Đã cập nhật quota: %d-%d (max=%d)\n", res.PortStart, res.PortStart+res.MaxProxies-1, res.MaxProxies)
	return nil
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	asJSON := fs.Bool("json", false, "In JSON")
	_ = fs.Parse(args)

	var list []model.Proxy
	raw, err := callDaemon(*sock, http.MethodGet, "/agent/v1/proxies", nil, &list)
	if err != nil {
		return err
	}
	if *asJSON {
		fmt.Println(string(raw))
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tPROTO\tUSER\tFAMILY\tEGRESS IP\tGEN\tAUTO-ROT\tENABLED")
	for _, p := range list {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%d\t%dm\t%v\n",
			p.Port, p.Protocol, p.Username, p.EgressFamily, p.EgressIP, p.Generation, p.AutoRotateMin, p.Enabled)
	}
	return tw.Flush()
}

func cmdCreate(args []string) error {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	port := fs.Int("port", 0, "Port cụ thể (0 = tự cấp)")
	proto := fs.String("proto", model.ProtoSOCKS5, "Giao thức: socks5|http|mixed")
	user := fs.String("user", "", "Username")
	pass := fs.String("pass", "", "Password")
	reuse := fs.Bool("reuse-creds", false, "Dùng lại user:pass gần nhất của port từ Credential Vault")
	family := fs.String("family", model.FamilyIPv6, "ipv6 | ipv4")
	mode := fs.String("mode", "random", "random | sequential")
	ipv6Only := fs.Bool("ipv6-only", false, "Tắt IPv4 fallback (-64)")
	autoRot := fs.Int("auto-rotate", 0, "Tự xoay mỗi N phút (0 = tắt)")
	note := fs.String("note", "", "Ghi chú")
	_ = fs.Parse(args)

	fb := !*ipv6Only
	var res model.MutationResponse
	if _, err := callDaemon(*sock, http.MethodPost, "/agent/v1/proxies", model.CreateProxyRequest{
		Port:          *port,
		Protocol:      *proto,
		Username:      *user,
		Password:      *pass,
		ReuseCreds:    *reuse,
		EgressFamily:  *family,
		IPv6Mode:      *mode,
		IPv4Fallback:  &fb,
		AutoRotateMin: *autoRot,
		Note:          *note,
	}, &res); err != nil {
		return err
	}
	fmt.Printf("✅ Tạo proxy thành công: port=%d proto=%s user=%s pass=%s egress=%s (rev=%d)\n",
		res.Proxy.Port, res.Proxy.Protocol, res.Proxy.Username, res.Proxy.Password, res.Proxy.EgressIP, res.Rev)
	return nil
}

func cmdBulk(args []string) error {
	fs := flag.NewFlagSet("bulk", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	count := fs.Int("count", 10, "Số lượng proxy cần tạo")
	startPort := fs.Int("start-port", 0, "Port bắt đầu (mặc định theo quota)")
	proto := fs.String("proto", model.ProtoSOCKS5, "socks5|http|mixed")
	user := fs.String("user", "proxy", "Tiền tố username")
	pass := fs.String("pass", "", "Password chung (để trống nếu random)")
	randPass := fs.Bool("random-pass", false, "Tạo password ngẫu nhiên riêng từng port")
	reuse := fs.Bool("reuse-creds", false, "Dùng lại user:pass cũ nếu port đã từng tồn tại")
	mode := fs.String("mode", "random", "random | sequential")
	ipv6Only := fs.Bool("ipv6-only", false, "Tắt IPv4 fallback")
	autoRot := fs.Int("auto-rotate", 0, "Tự xoay mỗi N phút")
	includeV4 := fs.Bool("include-ipv4", false, "Port đầu tiên dùng IPv4 egress")
	_ = fs.Parse(args)

	fb := !*ipv6Only
	var res model.MutationResponse
	if _, err := callDaemon(*sock, http.MethodPost, "/agent/v1/proxies/bulk", model.BulkCreateRequest{
		Count:          *count,
		StartPort:      *startPort,
		Protocol:       *proto,
		UsernamePrefix: *user,
		SamePassword:   *pass,
		RandomPassword: *randPass,
		ReuseCreds:     *reuse,
		IPv6Mode:       *mode,
		IPv4Fallback:   &fb,
		AutoRotateMin:  *autoRot,
		IncludeIPv4:    *includeV4,
	}, &res); err != nil {
		return err
	}
	fmt.Printf("✅ Đã tạo %d proxy (rev=%d)\n", len(res.Proxies), res.Rev)
	return nil
}

func cmdRotate(args []string) error {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	portsCSV := fs.String("ports", "", "Danh sách port cách nhau dấu phẩy (vd: 60001,60002)")
	all := fs.Bool("all", false, "Xoay toàn bộ proxy IPv6")
	force := fs.Bool("force", false, "Cắt ngay kết nối cũ (deadline=0) thay vì grace drain 10s")
	_ = fs.Parse(args)

	ports := parsePortsCSV(*portsCSV)
	if !*all && len(ports) == 0 {
		return fmt.Errorf("cần truyền --ports <p1,p2> hoặc --all")
	}
	var res model.RotateResponse
	if _, err := callDaemon(*sock, http.MethodPost, "/agent/v1/proxies/rotate", model.RotateRequest{
		Ports:  ports,
		All:    *all,
		Force:  *force,
		Reason: "cli",
	}, &res); err != nil {
		return err
	}
	for _, r := range res.Results {
		if r.Error != "" {
			fmt.Printf("❌ Port %d: %s\n", r.Port, r.Error)
		} else {
			fmt.Printf("🔄 Port %d: %s -> %s (gen=%d)\n", r.Port, r.OldIP, r.NewIP, r.Generation)
		}
	}
	return nil
}

func cmdEdit(args []string) error {
	fs := flag.NewFlagSet("edit", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	port := fs.Int("port", 0, "Port cần sửa")
	proto := fs.String("proto", "", "Giao thức mới")
	egressMode := fs.String("egress-mode", "", "Chế độ egress: 64 | 6 | 4 | 46")
	user := fs.String("user", "", "Username mới")
	pass := fs.String("pass", "", "Password mới")
	autoRot := fs.Int("auto-rotate", -1, "Chu kỳ tự xoay (phút)")
	enable := fs.Bool("enable", false, "Bật proxy")
	disable := fs.Bool("disable", false, "Tắt proxy")
	note := fs.String("note", "", "Ghi chú")
	_ = fs.Parse(args)

	if *port <= 0 {
		return fmt.Errorf("cần truyền --port")
	}
	req := model.EditProxyRequest{}
	if *proto != "" {
		req.Protocol = proto
	}
	if *egressMode != "" {
		req.EgressMode = egressMode
	}
	if *user != "" {
		req.Username = user
	}
	if *pass != "" {
		req.Password = pass
	}
	if *autoRot >= 0 {
		req.AutoRotateMin = autoRot
	}
	if *enable {
		v := true
		req.Enabled = &v
	} else if *disable {
		v := false
		req.Enabled = &v
	}
	if *note != "" {
		req.Note = note
	}
	var res model.MutationResponse
	if _, err := callDaemon(*sock, http.MethodPatch, fmt.Sprintf("/agent/v1/proxies/%d", *port), req, &res); err != nil {
		return err
	}
	fmt.Printf("✅ Đã cập nhật port %d (rev=%d)\n", res.Proxy.Port, res.Rev)
	return nil
}

func cmdDelete(args []string) error {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	portsCSV := fs.String("ports", "", "Danh sách port cần xóa (vd: 60001,60002)")
	force := fs.Bool("force", false, "Ngắt kết nối ngay lập tức")
	_ = fs.Parse(args)

	ports := parsePortsCSV(*portsCSV)
	if len(ports) == 0 {
		return fmt.Errorf("cần truyền --ports")
	}
	var res model.MutationResponse
	if _, err := callDaemon(*sock, http.MethodPost, "/agent/v1/proxies/delete", map[string]any{
		"ports": ports,
		"force": *force,
	}, &res); err != nil {
		return err
	}
	fmt.Printf("✅ Đã xóa %d proxy: %v (rev=%d)\n", len(res.Deleted), res.Deleted, res.Rev)
	return nil
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	port := fs.Int("port", 0, "Port cần kiểm tra")
	echoURL := fs.String("echo-url", "", "Echo URL tùy chọn")
	_ = fs.Parse(args)

	if *port <= 0 {
		return fmt.Errorf("cần truyền --port")
	}
	var res model.ProxyCheckResult
	if _, err := callDaemon(*sock, http.MethodPost, fmt.Sprintf("/agent/v1/proxies/%d/check", *port), map[string]string{
		"echo_url": *echoURL,
	}, &res); err != nil {
		return err
	}
	fmt.Printf("Port %d | Expected=%s | Observed=%s | OK=%v | Latency=%dms | Err=%s\n",
		res.Port, res.ExpectedEgressIP, res.ObservedEgressIP, res.EgressOK, res.EgressLatencyMs, res.EgressError)
	return nil
}

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	format := fs.String("format", "user:pass@host:port", "user:pass@host:port | host:port:user:pass | url | json")
	host := fs.String("host", "", "Override host/domain khi export")
	_ = fs.Parse(args)

	raw, err := callDaemon(*sock, http.MethodGet, fmt.Sprintf("/agent/v1/export?format=%s&host=%s", *format, *host), nil, nil)
	if err != nil {
		return err
	}
	fmt.Print(string(raw))
	return nil
}

// cmdImport3Proxy runs with root privileges via SSH CLI (F1/M2):
// parses /usr/local/3proxy/conf/3proxy.cfg, stops 3proxy, pushes to v6node daemon,
// rolls back 3proxy automatically if daemon fails to bind, and cleans legacy installer script on success.
func cmdImport3Proxy(args []string) error {
	fs := flag.NewFlagSet("import-3proxy", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	cfgPath := fs.String("config", "/usr/local/3proxy/conf/3proxy.cfg", "Đường dẫn 3proxy.cfg")
	adoptOrphans := fs.Bool("adopt-orphans", false, "Nhận quản lý và dọn IPv6 mồ côi không có trong 3proxy.cfg")
	expandQuota := fs.Bool("expand-quota", true, "Tự nới quota nếu số port 3proxy vượt quota hiện tại")
	forceLocal := fs.Bool("force-local", false, "Cho phép nới quota cục bộ khi đã enroll Hub (ghi audit log)")
	skipSystemd := fs.Bool("skip-systemd", false, "Không gọi systemctl stop/disable 3proxy (dùng cho test)")
	_ = fs.Parse(args)

	if runtime.GOOS == "linux" && !*skipSystemd && os.Geteuid() != 0 {
		return fmt.Errorf("import-3proxy cần chạy với quyền root (sudo v6node import-3proxy)")
	}

	// Fetch current node ipv6_base from daemon to detect base+0 shared_base
	var st model.NodeStatus
	if _, err := callDaemon(*sock, http.MethodGet, "/agent/v1/status", nil, &st); err != nil {
		return err
	}
	baseIP, _ := netip.ParseAddr(st.IPv6Base)

	f, err := os.Open(*cfgPath)
	if err != nil {
		return fmt.Errorf("không mở được %s: %w", *cfgPath, err)
	}
	entries, err := netmgr.Parse3ProxyConfig(f, baseIP)
	_ = f.Close()
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("không tìm thấy proxy nào trong %s", *cfgPath)
	}
	fmt.Printf("🔍 Đã parse %d proxy từ %s\n", len(entries), *cfgPath)

	stopped3Proxy := false
	if runtime.GOOS == "linux" && !*skipSystemd {
		fmt.Println("🛑 Đang dừng và vô hiệu hóa 3proxy.service & 3proxy-autorun.service...")
		_ = exec.Command("systemctl", "stop", "3proxy.service").Run()
		_ = exec.Command("systemctl", "disable", "3proxy.service").Run()
		_ = exec.Command("systemctl", "stop", "3proxy-autorun.service").Run()
		_ = exec.Command("systemctl", "disable", "3proxy-autorun.service").Run()
		stopped3Proxy = true
	}

	var res model.Import3ProxyResponse
	_, err = callDaemon(*sock, http.MethodPost, "/agent/v1/import-3proxy", model.Import3ProxyRequest{
		Entries:      entries,
		AdoptOrphans: *adoptOrphans,
		ExpandQuota:  *expandQuota,
		ForceLocal:   *forceLocal,
	}, &res)
	if err != nil {
		if stopped3Proxy {
			fmt.Fprintln(os.Stderr, "⚠️  Import thất bại! Đang tự động rollback bật lại 3proxy.service...")
			_ = exec.Command("systemctl", "enable", "--now", "3proxy.service").Run()
		}
		return err
	}

	if runtime.GOOS == "linux" && !*skipSystemd {
		_ = os.Remove("/usr/local/bin/install-socks5-general-ipv6.sh")
	}

	fmt.Printf("✅ Import thành công %d proxy sang v6node (rev=%d)!\n", res.Imported, res.Rev)
	if len(res.OrphanIPs) > 0 {
		fmt.Printf("⚠️  Phát hiện %d IPv6 mồ côi trên interface (không có trong 3proxy.cfg)\n", len(res.OrphanIPs))
		if len(res.AdoptedIPs) > 0 {
			fmt.Printf("🧹 Đã nhận quản lý và dọn sạch %d IPv6 mồ côi.\n", len(res.AdoptedIPs))
		} else {
			fmt.Println("   Chạy lại với --adopt-orphans nếu muốn v6node dọn sạch các IPv6 mồ côi này.")
		}
	}
	return nil
}

func cmdCreds(args []string) error {
	fs := flag.NewFlagSet("creds", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	_ = fs.Parse(args)

	var list []model.CredentialHistory
	if _, err := callDaemon(*sock, http.MethodGet, "/agent/v1/creds", nil, &list); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tUSERNAME\tPASSWORD\tUPDATED")
	for _, c := range list {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", c.Port, c.Username, c.Password, c.UpdatedAt.Format(time.RFC3339))
	}
	return tw.Flush()
}

func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	port := fs.Int("port", 0, "Lọc theo port")
	limit := fs.Int("limit", 50, "Số dòng tối đa")
	_ = fs.Parse(args)

	var list []model.RotationLog
	if _, err := callDaemon(*sock, http.MethodGet, fmt.Sprintf("/agent/v1/logs?port=%d&limit=%d", *port, *limit), nil, &list); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tPORT\tOLD IP\tNEW IP\tREASON")
	for _, l := range list {
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", l.CreatedAt.Format(time.RFC3339), l.Port, l.OldIP, l.NewIP, l.Reason)
	}
	return tw.Flush()
}

func cmdSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	_ = fs.Parse(args)

	var st model.NodeStatus
	if _, err := callDaemon(*sock, http.MethodGet, "/agent/v1/status", nil, &st); err != nil {
		return err
	}
	fmt.Printf("Node ID      : %s\nHub Connected: %v\nDB Epoch     : %s\nCurrent Rev  : %d\n", st.NodeID, st.HubConnected, st.DBEpoch, st.Rev)
	return nil
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	hubURL := fs.String("hub-url", "", "Hub API URL")
	token := fs.String("token", "", "Enroll token 1 lần")
	_ = fs.Parse(args)

	var res model.EnrollResponse
	if _, err := callDaemon(*sock, http.MethodPost, "/agent/v1/enroll", map[string]string{
		"hub_url": *hubURL,
		"token":   *token,
	}, &res); err != nil {
		return err
	}
	if res.PortStart > 0 {
		fmt.Printf("✅ Enroll thành công! Node ID=%s Name=%s Quota=%d..%d\n", res.NodeID, res.Name, res.PortStart, res.PortStart+res.MaxProxies-1)
	} else {
		fmt.Printf("✅ Enroll thành công! Node ID=%s Name=%s\n", res.NodeID, res.Name)
	}
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	sock := fs.String("socket", "", "Socket path")
	hubURL := fs.String("hub-url", "", "Hub API URL")
	nodeID := fs.String("node-id", "", "Node ID cũ cần khôi phục")
	token := fs.String("restore-token", "", "Restore token 1 lần")
	_ = fs.Parse(args)

	var res model.RestoreNodeResponse
	if _, err := callDaemon(*sock, http.MethodPost, "/agent/v1/restore", map[string]string{
		"hub_url":       *hubURL,
		"node_id":       *nodeID,
		"restore_token": *token,
	}, &res); err != nil {
		return err
	}
	fmt.Printf("✅ Khôi phục thành công Node %s (%s): %d proxies (regenerate_ipv6=%v)\n",
		res.NodeID, res.Name, len(res.Proxies), res.RegenerateIPv6)
	return nil
}

// cmdUpdate self-updates the v6node binary from GitHub Releases over tcp4, verifying SHA256SUMS.txt,
// atomically swapping the binary, and restarting v6node.service without touching node.db/sysctl/UFW.
func cmdUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	repo := fs.String("repo", "v6nodego/v6node", "GitHub repository (owner/name)")
	ver := fs.String("version", "latest", "Phiên bản cần cập nhật (latest hoặc v1.x.y)")
	force := fs.Bool("force", false, "Tải và ghi đè ngay cả khi trùng phiên bản hiện tại")
	noRestart := fs.Bool("no-restart", false, "Không tự động restart v6node.service")
	skipVerify := fs.Bool("skip-verify", false, "Bỏ qua kiểm tra SHA256SUMS.txt (không khuyến nghị)")
	_ = fs.Parse(args)

	if runtime.GOOS != "linux" {
		return fmt.Errorf("v6node update hiện chỉ hỗ trợ Linux (OS hiện tại: %s)", runtime.GOOS)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("cần quyền root để cập nhật binary & restart service (chạy: sudo v6node update)")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return fmt.Errorf("kiến trúc chưa hỗ trợ: %s", runtime.GOARCH)
	}

	cli := tunnel.NewTCP4HTTPClient(60*time.Second, false)
	targetTag := strings.TrimSpace(*ver)
	if targetTag == "" || targetTag == "latest" {
		fmt.Printf("🔍 Đang kiểm tra bản phát hành mới nhất từ %s...\n", *repo)
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", *repo), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "v6node/"+Version)
		resp, err := cli.Do(req)
		if err != nil {
			return fmt.Errorf("không kiểm tra được GitHub Releases: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("GitHub API trả về HTTP %d", resp.StatusCode)
		}
		var rel struct {
			TagName string `json:"tag_name"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil || rel.TagName == "" {
			return fmt.Errorf("không đọc được tag_name từ GitHub Releases")
		}
		targetTag = rel.TagName
	}

	curNorm := strings.TrimPrefix(Version, "v")
	targetNorm := strings.TrimPrefix(targetTag, "v")
	if !*force && curNorm == targetNorm {
		fmt.Printf("✅ v6node đã ở phiên bản mới nhất (%s). Dùng --force nếu muốn tải lại.\n", Version)
		return nil
	}

	assetName := fmt.Sprintf("v6node-linux-%s", runtime.GOARCH)
	baseURL := fmt.Sprintf("https://github.com/%s/releases/download/%s", *repo, targetTag)

	// Step 1: Fetch SHA256SUMS.txt for integrity verification
	expectedHash := ""
	if !*skipVerify {
		sumURL := baseURL + "/SHA256SUMS.txt"
		resp, err := cli.Get(sumURL)
		if err == nil && resp.StatusCode == http.StatusOK {
			rawSum, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			for _, line := range strings.Split(string(rawSum), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == assetName {
					expectedHash = strings.ToLower(fields[0])
					break
				}
			}
		} else if resp != nil {
			_ = resp.Body.Close()
		}
		if expectedHash == "" {
			return fmt.Errorf("không tìm thấy checksum cho %s trong %s (truyền --skip-verify để bỏ qua)", assetName, sumURL)
		}
	}

	// Step 2: Resolve current executable path & write temp file in the SAME directory for atomic rename
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("không xác định được đường dẫn binary hiện tại: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	tmpPath := filepath.Join(filepath.Dir(exePath), fmt.Sprintf(".v6node.update.%d", os.Getpid()))
	defer os.Remove(tmpPath)

	binURL := baseURL + "/" + assetName
	fmt.Printf("📥 Đang tải %s (%s -> %s)...\n", assetName, Version, targetTag)
	resp, err := cli.Get(binURL)
	if err != nil {
		return fmt.Errorf("tải binary thất bại: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("tải %s thất bại (HTTP %d)", binURL, resp.StatusCode)
	}

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return fmt.Errorf("tạo file tạm %s thất bại: %w", tmpPath, err)
	}
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, hasher), resp.Body); err != nil {
		_ = f.Close()
		return fmt.Errorf("lỗi khi lưu binary: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}

	gotHash := hex.EncodeToString(hasher.Sum(nil))
	if expectedHash != "" && gotHash != expectedHash {
		return fmt.Errorf("SHA-256 không khớp! kỳ vọng=%s thực tế=%s", expectedHash, gotHash)
	}
	if expectedHash != "" {
		fmt.Printf("🔐 Đã xác thực SHA-256 khớp (%s...)\n", gotHash[:16])
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		return fmt.Errorf("thay binary %s thất bại: %w", exePath, err)
	}
	fmt.Printf("✅ Đã cài binary mới vào %s\n", exePath)

	if !*noRestart {
		restarted := 0
		for _, unit := range []struct {
			name string
			sock string
		}{
			{"v6node.service", DefaultSocketPath("")},
			{"v6node-vpn.service", DefaultVPNSocketPath("")},
			{"v6node-relay.service", "/run/v6node-relay/agent.sock"},
			{"v6node-exit.service", "/run/v6node-exit/agent.sock"},
		} {
			if _, statErr := os.Stat("/etc/systemd/system/" + unit.name); statErr != nil {
				continue
			}
			fmt.Printf("🔄 Đang khởi động lại %s...\n", unit.name)
			if out, err := exec.Command("systemctl", "restart", unit.name).CombinedOutput(); err != nil {
				return fmt.Errorf("systemctl restart %s thất bại: %v (%s)", unit.name, err, strings.TrimSpace(string(out)))
			}
			for i := 0; i < 25; i++ {
				if _, err := os.Stat(unit.sock); err == nil {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			restarted++
		}
		if restarted == 0 {
			fmt.Println("ℹ️  Không phát hiện dịch vụ v6node nào (v6node / v6node-vpn / v6node-relay / v6node-exit) đang cài trên máy.")
		}
	}

	fmt.Printf("🎉 Nâng cấp hoàn tất: %s -> %s (giữ nguyên toàn bộ proxy, quota & cấu hình mạng)\n", Version, targetTag)
	return nil
}

func parsePortsCSV(csv string) []int {
	var out []int
	for _, tok := range strings.Split(csv, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			parts := strings.SplitN(tok, "-", 2)
			s, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			e, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && s <= e {
				for p := s; p <= e; p++ {
					out = append(out, p)
				}
			}
			continue
		}
		if p, err := strconv.Atoi(tok); err == nil && p > 0 {
			out = append(out, p)
		}
	}
	return out
}

func fallback(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
