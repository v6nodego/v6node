package installer

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// trailerMagic marks an embedded v6node Exit Installer PE overlay trailer at EOF.
	trailerMagic = "V6NCFG01"
	// maxPayloadSize caps embedded JSON config to 8 KiB.
	maxPayloadSize = 8192
	// trailerFooterSize = uint32 len (4) + sha256(payload) (32) + magic (8).
	trailerFooterSize = 4 + sha256.Size + len(trailerMagic)
)

// ErrCorruptOverlay indicates a binary carries our magic marker but fails length/hash/JSON validation.
var ErrCorruptOverlay = errors.New("cấu hình nhúng trong bộ cài bị hỏng hoặc không hợp lệ")

// EmbeddedExitConfig is stamped as a PE overlay trailer onto v6node-windows-amd64.exe
// so double-clicking the downloaded binary installs and enrolls automatically (MeshCentral-style).
type EmbeddedExitConfig struct {
	HubURL         string `json:"hub_url"`
	EnrollToken    string `json:"enroll_token"`
	RelayTransport string `json:"relay_transport,omitempty"` // auto | quic | tcp
	InstallMode    string `json:"install_mode,omitempty"`    // auto | service | portable
	AllowInsecure  bool   `json:"allow_insecure,omitempty"`
	InstallerName  string `json:"installer_name,omitempty"`
}

func (c EmbeddedExitConfig) normalizeAndValidate() (EmbeddedExitConfig, error) {
	c.HubURL = strings.TrimRight(strings.TrimSpace(c.HubURL), "/")
	c.EnrollToken = strings.TrimSpace(c.EnrollToken)
	c.RelayTransport = strings.ToLower(strings.TrimSpace(c.RelayTransport))
	if c.RelayTransport == "" {
		c.RelayTransport = "auto"
	}
	switch c.RelayTransport {
	case "auto", "quic", "tcp":
	default:
		return c, fmt.Errorf("relay_transport không hợp lệ: %q", c.RelayTransport)
	}
	c.InstallMode = strings.ToLower(strings.TrimSpace(c.InstallMode))
	if c.InstallMode == "" {
		c.InstallMode = "auto"
	}
	switch c.InstallMode {
	case "auto", "service", "portable":
	default:
		return c, fmt.Errorf("install_mode không hợp lệ: %q", c.InstallMode)
	}
	c.InstallerName = strings.TrimSpace(c.InstallerName)
	if c.HubURL == "" || c.EnrollToken == "" {
		return c, errors.New("hub_url và enroll_token là bắt buộc")
	}
	return c, nil
}

// InspectCleanSize examines rs for a valid V6NCFG01 PE overlay trailer at EOF.
// If no trailer is present, returns (totalSize, nil, nil).
// If a valid trailer is present, returns (cleanSizeBeforeTrailer, cfg, nil).
func InspectCleanSize(rs io.ReadSeeker) (int64, *EmbeddedExitConfig, error) {
	totalSize, err := rs.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, nil, err
	}
	if totalSize < int64(trailerFooterSize) {
		return totalSize, nil, nil
	}
	if _, err := rs.Seek(totalSize-int64(trailerFooterSize), io.SeekStart); err != nil {
		return 0, nil, err
	}
	var footer [trailerFooterSize]byte
	if _, err := io.ReadFull(rs, footer[:]); err != nil {
		return 0, nil, err
	}
	if string(footer[4+sha256.Size:]) != trailerMagic {
		return totalSize, nil, nil
	}

	payloadLen := binary.LittleEndian.Uint32(footer[0:4])
	if payloadLen == 0 || payloadLen > maxPayloadSize || int64(payloadLen)+int64(trailerFooterSize) > totalSize {
		return 0, nil, fmt.Errorf("%w: invalid payload length %d", ErrCorruptOverlay, payloadLen)
	}

	cleanSize := totalSize - int64(trailerFooterSize) - int64(payloadLen)
	if _, err := rs.Seek(cleanSize, io.SeekStart); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(rs, payload); err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrCorruptOverlay, err)
	}

	gotSum := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(gotSum[:], footer[4:4+sha256.Size]) != 1 {
		return 0, nil, fmt.Errorf("%w: checksum mismatch", ErrCorruptOverlay)
	}

	var cfg EmbeddedExitConfig
	if err := json.Unmarshal(payload, &cfg); err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrCorruptOverlay, err)
	}
	cfg, err = cfg.normalizeAndValidate()
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrCorruptOverlay, err)
	}
	return cleanSize, &cfg, nil
}

// ReadSelfConfig reads an embedded exit installer config from exePath if present.
// Returns (nil, totalSize, nil) when the binary does not have an embedded config.
func ReadSelfConfig(exePath string) (*EmbeddedExitConfig, int64, error) {
	f, err := os.Open(exePath)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	cleanSize, cfg, err := InspectCleanSize(f)
	if err != nil {
		return nil, 0, err
	}
	return cfg, cleanSize, nil
}

func marshalTrailer(cfg EmbeddedExitConfig) ([]byte, error) {
	norm, err := cfg.normalizeAndValidate()
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(norm)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 || len(payload) > maxPayloadSize {
		return nil, fmt.Errorf("embedded config payload exceeds %d bytes", maxPayloadSize)
	}
	sum := sha256.Sum256(payload)
	out := make([]byte, 0, len(payload)+trailerFooterSize)
	out = append(out, payload...)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	out = append(out, lenBuf[:]...)
	out = append(out, sum[:]...)
	out = append(out, trailerMagic...)
	return out, nil
}

// StampedSize computes the exact byte length of StampStream(dst, src, cfg)
// so HTTP handlers can emit an accurate Content-Length header.
func StampedSize(src io.ReadSeeker, cfg EmbeddedExitConfig) (int64, error) {
	cleanSize, _, err := InspectCleanSize(src)
	if err != nil {
		return 0, err
	}
	trailer, err := marshalTrailer(cfg)
	if err != nil {
		return 0, err
	}
	return cleanSize + int64(len(trailer)), nil
}

// StampStream copies the clean base binary from src into dst using a 32 KiB streaming buffer
// (stripping any existing trailer first) and appends the new authenticated PE overlay trailer.
func StampStream(dst io.Writer, src io.ReadSeeker, cfg EmbeddedExitConfig) (int64, error) {
	cleanSize, _, err := InspectCleanSize(src)
	if err != nil {
		return 0, err
	}
	trailer, err := marshalTrailer(cfg)
	if err != nil {
		return 0, err
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	buf := make([]byte, 32*1024)
	nBase, err := io.CopyBuffer(dst, io.LimitReader(src, cleanSize), buf)
	if err != nil {
		return nBase, err
	}
	if nBase != cleanSize {
		return nBase, io.ErrUnexpectedEOF
	}
	nTail, err := dst.Write(trailer)
	return nBase + int64(nTail), err
}

// CopyCleanBinary writes ONLY the first cleanSize bytes of srcPath (excluding any embedded token trailer)
// atomically into dstPath so the installed binary contains zero embedded tokens.
func CopyCleanBinary(srcPath, dstPath string, cleanSize int64) error {
	if cleanSize <= 0 {
		return errors.New("invalid clean binary size")
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	tmpPath := dstPath + ".tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	n, err := io.CopyBuffer(dst, io.LimitReader(src, cleanSize), buf)
	if err == nil && n != cleanSize {
		err = io.ErrUnexpectedEOF
	}
	if err == nil {
		err = dst.Sync()
	}
	closeErr := dst.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	// On Windows os.Rename fails if dstPath exists; remove old file before renaming.
	_ = os.Remove(dstPath)
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
