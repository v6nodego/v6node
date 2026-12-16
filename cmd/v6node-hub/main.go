package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"v6node/internal/auth"
	"v6node/internal/hub"
)

func main() {
	defaultData := "/var/lib/v6node-hub"
	defaultKey := "/etc/v6node-hub/master.key"
	if runtime.GOOS != "linux" {
		defaultData = filepath.Join(".", ".v6node-hub-data")
		defaultKey = filepath.Join(defaultData, "master.key")
	}

	if len(os.Args) > 1 && os.Args[1] == "decrypt-backup" {
		runDecryptBackup(os.Args[2:], defaultKey)
		return
	}

	var (
		listenAddr    string
		dataDir       string
		masterKeyPath string
		adminUser     string
		adminPass     string
		publicAPIURL   string
		publicUIURL    string
		windowsExitBin string
		secureCookies  bool
		showVersion    bool
	)
	flag.StringVar(&listenAddr, "listen", "127.0.0.1:8038", "Địa chỉ lắng nghe HTTP (mặc định 127.0.0.1:8038 sau cloudflared)")
	flag.StringVar(&dataDir, "data-dir", defaultData, "Thư mục lưu hub.db và backups")
	flag.StringVar(&masterKeyPath, "master-key", defaultKey, "Đường dẫn master.key AES-256-GCM (0600)")
	flag.StringVar(&adminUser, "admin-user", "admin", "Username admin khởi tạo lần đầu")
	flag.StringVar(&adminPass, "admin-pass", os.Getenv("V6NODE_ADMIN_PASS"), "Mật khẩu admin khởi tạo lần đầu (mặc định random)")
	flag.StringVar(&publicAPIURL, "public-api-url", os.Getenv("V6NODE_PUBLIC_API_URL"), "URL công khai cho Agent/API (vd: https://api.domain.com)")
	flag.StringVar(&publicUIURL, "public-ui-url", os.Getenv("V6NODE_PUBLIC_UI_URL"), "URL công khai cho Web UI (vd: https://hub.domain.com)")
	flag.StringVar(&windowsExitBin, "windows-exit-bin", os.Getenv("V6NODE_WINDOWS_EXIT_BIN"), "Đường dẫn file v6node-windows-amd64.exe cục bộ làm mẫu cho bộ cài 1-click (mặc định tự tải từ GitHub Releases)")
	flag.BoolVar(&secureCookies, "secure-cookies", runtime.GOOS == "linux", "Bật cờ Secure trên session cookie")
	flag.BoolVar(&showVersion, "version", false, "Hiển thị phiên bản")
	flag.Parse()

	if showVersion {
		fmt.Printf("v6node-hub %s (%s/%s)\n", hub.HubVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	svc, err := hub.NewService(hub.Config{
		ListenAddr:    listenAddr,
		DataDir:       dataDir,
		MasterKeyPath: masterKeyPath,
		AdminUser:     adminUser,
		AdminPass:     adminPass,
		PublicAPIURL:   publicAPIURL,
		PublicUIURL:    publicUIURL,
		WindowsExitBin: windowsExitBin,
		SecureCookies:  secureCookies,
		Logger:        logger,
	})
	if err != nil {
		logger.Error("failed to initialize hub service", "err", err)
		os.Exit(1)
	}
	defer svc.Close()

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           svc.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	go func() {
		logger.Info("v6node-hub listening", "addr", listenAddr, "data_dir", dataDir)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http server failed", "err", err)
			cancel()
		}
	}()

	<-ctx.Done()
	logger.Info("v6node-hub shutting down...")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
}

func runDecryptBackup(args []string, defaultKey string) {
	fs := flag.NewFlagSet("decrypt-backup", flag.ExitOnError)
	inPath := fs.String("in", "", "Đường dẫn file backup đã mã hóa (.db.gz.enc)")
	outPath := fs.String("out", "", "Đường dẫn file đầu ra (.db.gz, mặc định bỏ đuôi .enc)")
	keyPath := fs.String("master-key", defaultKey, "Đường dẫn master.key AES-256-GCM của Central Hub")
	_ = fs.Parse(args)

	if strings.TrimSpace(*inPath) == "" {
		fmt.Fprintln(os.Stderr, "Cách dùng: v6node-hub decrypt-backup -in <file.db.gz.enc> [-out <file.db.gz>] [-master-key <path>]")
		os.Exit(2)
	}
	dst := strings.TrimSpace(*outPath)
	if dst == "" {
		if strings.HasSuffix(*inPath, ".enc") {
			dst = strings.TrimSuffix(*inPath, ".enc")
		} else {
			dst = *inPath + ".decrypted"
		}
	}
	if _, err := os.Stat(*keyPath); err != nil {
		fmt.Fprintf(os.Stderr, "Không tìm thấy master.key tại %s: %v\n", *keyPath, err)
		os.Exit(1)
	}
	box, err := auth.LoadOrCreateMasterKey(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Không thể nạp master.key: %v\n", err)
		os.Exit(1)
	}
	if err := hub.DecryptBackupFile(box, *inPath, dst); err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi giải mã: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Đã giải mã thành công: %s -> %s\n", *inPath, dst)
}
