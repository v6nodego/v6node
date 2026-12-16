package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// HashPassword hashes an admin password with bcrypt.
func HashPassword(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	return string(b), err
}

// VerifyPassword compares a bcrypt hash with plaintext.
func VerifyPassword(hash, plain string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// RandomHex returns n random bytes encoded as hex (2*n characters).
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RandomTokenURL returns a URL-safe base64 token of n random bytes (128-bit = 16 bytes).
func RandomTokenURL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// RandomAlnum returns a cryptographically random alphanumeric string of length n.
func RandomAlnum(n int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b), nil
}

const (
	// MinProxyPasswordLen is the minimum required length for proxy passwords.
	MinProxyPasswordLen = 8
	// MaxProxyPasswordLen is the maximum allowed length for proxy passwords.
	MaxProxyPasswordLen = 128
	// MaxProxyUsernameLen is the maximum allowed length for proxy usernames.
	MaxProxyUsernameLen = 64
)

// ValidateProxyUsername verifies a proxy username is non-empty and safe for HTTP/SOCKS5 auth headers and URLs.
func ValidateProxyUsername(username string) error {
	if username == "" {
		return errors.New("tên tài khoản proxy không được để trống")
	}
	if len(username) > MaxProxyUsernameLen {
		return fmt.Errorf("tên tài khoản proxy tối đa %d ký tự", MaxProxyUsernameLen)
	}
	for i := 0; i < len(username); i++ {
		c := username[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("tên tài khoản proxy không được chứa khoảng trắng hoặc ký tự điều khiển")
		}
		if c == ':' || c == '@' {
			return errors.New("tên tài khoản proxy không được chứa ký tự ':' hoặc '@'")
		}
	}
	return nil
}

// ValidateProxyPassword enforces strong proxy passwords:
// at least MinProxyPasswordLen (8) chars, containing uppercase (A-Z), lowercase (a-z), digit (0-9), and no whitespace.
func ValidateProxyPassword(password string) error {
	if len(password) < MinProxyPasswordLen {
		return fmt.Errorf("mật khẩu proxy phải có tối thiểu %d ký tự", MinProxyPasswordLen)
	}
	if len(password) > MaxProxyPasswordLen {
		return fmt.Errorf("mật khẩu proxy tối đa %d ký tự", MaxProxyPasswordLen)
	}
	var hasUpper, hasLower, hasDigit bool
	for i := 0; i < len(password); i++ {
		c := password[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("mật khẩu proxy không được chứa khoảng trắng hoặc ký tự điều khiển")
		}
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return fmt.Errorf("mật khẩu proxy phải có tối thiểu %d ký tự, gồm ít nhất 1 chữ viết hoa (A-Z), 1 chữ viết thường (a-z) và 1 chữ số (0-9)", MinProxyPasswordLen)
	}
	return nil
}

// RandomStrongPassword generates a cryptographically random alphanumeric password of length n (>= 8)
// guaranteed to contain at least one uppercase letter, one lowercase letter, and one digit.
func RandomStrongPassword(n int) (string, error) {
	if n < MinProxyPasswordLen {
		n = MinProxyPasswordLen
	}
	const (
		upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		lower = "abcdefghijklmnopqrstuvwxyz"
		digit = "0123456789"
		all   = upper + lower + digit
	)
	pickChar := func(charset string) (byte, error) {
		var buf [1]byte
		limit := 256 - (256 % len(charset))
		for {
			if _, err := rand.Read(buf[:]); err != nil {
				return 0, err
			}
			if int(buf[0]) < limit {
				return charset[int(buf[0])%len(charset)], nil
			}
		}
	}

	out := make([]byte, n)
	var err error
	if out[0], err = pickChar(upper); err != nil {
		return "", err
	}
	if out[1], err = pickChar(lower); err != nil {
		return "", err
	}
	if out[2], err = pickChar(digit); err != nil {
		return "", err
	}
	for i := 3; i < n; i++ {
		if out[i], err = pickChar(all); err != nil {
			return "", err
		}
	}
	// Fisher-Yates shuffle using crypto/rand
	var rb [1]byte
	for i := n - 1; i > 0; i-- {
		limit := 256 - (256 % (i + 1))
		for {
			if _, err := rand.Read(rb[:]); err != nil {
				return "", err
			}
			if int(rb[0]) < limit {
				j := int(rb[0]) % (i + 1)
				out[i], out[j] = out[j], out[i]
				break
			}
		}
	}
	return string(out), nil
}

// CipherBox provides AES-256-GCM encryption for Hub Mirror passwords & Cloudflare tokens.
type CipherBox struct {
	aead cipher.AEAD
}

// LoadOrCreateMasterKey loads a 32-byte master key from path (creating with 0600 if missing).
func LoadOrCreateMasterKey(path string) (*CipherBox, error) {
	if path == "" {
		// Ephemeral in-memory key for tests
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		return NewCipherBox(key)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read master key: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create master key dir: %w", err)
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		encoded := base64.StdEncoding.EncodeToString(raw) + "\n"
		if err := os.WriteFile(path, []byte(encoded), 0o600); err != nil {
			return nil, fmt.Errorf("write master key: %w", err)
		}
		return NewCipherBox(raw)
	}

	trimmed := strings.TrimSpace(string(data))
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(raw) != 32 {
		// Also accept raw 32-byte binary key
		if len(data) == 32 {
			raw = data
		} else {
			return nil, fmt.Errorf("invalid master key format in %s (expected 32 bytes base64)", path)
		}
	}
	return NewCipherBox(raw)
}

// NewCipherBox wraps a 32-byte AES-256 key.
func NewCipherBox(key []byte) (*CipherBox, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &CipherBox{aead: aead}, nil
}

// Encrypt encrypts plaintext into base64(nonce || ciphertext).
func (c *CipherBox) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt decrypts base64(nonce || ciphertext) back to plaintext.
func (c *CipherBox) Decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	ns := c.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := c.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// EncryptBytes encrypts raw bytes into (nonce || ciphertext) with optional additional authenticated data (AAD).
func (c *CipherBox) EncryptBytes(plain, aad []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, plain, aad), nil
}

// DecryptBytes decrypts raw (nonce || ciphertext) with optional additional authenticated data (AAD).
func (c *CipherBox) DecryptBytes(raw, aad []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	if len(raw) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return c.aead.Open(nil, raw[:ns], raw[ns:], aad)
}

// LoadOrCreateEd25519Key loads a Node's Ed25519 identity key (0600) or generates one.
func LoadOrCreateEd25519Key(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if path == "" {
		return ed25519.GenerateKey(rand.Reader)
	}
	data, err := os.ReadFile(path)
	if err == nil {
		raw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if decErr != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, nil, fmt.Errorf("invalid ed25519 key in %s", path)
		}
		priv := ed25519.PrivateKey(raw)
		pub := priv.Public().(ed25519.PublicKey)
		return pub, priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	return RegenerateEd25519Key(path)
}

// GenerateEd25519Key generates a new Ed25519 keypair in memory without touching disk.
func GenerateEd25519Key() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// SaveEd25519KeyAtomic atomically writes an Ed25519 private key to path with mode 0600 (tmp + fsync + rename).
func SaveEd25519KeyAtomic(path string, priv ed25519.PrivateKey) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(priv) + "\n"
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// RegenerateEd25519Key generates a brand-new Ed25519 keypair and saves it atomically with mode 0600.
func RegenerateEd25519Key(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := SaveEd25519KeyAtomic(path, priv); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

// SignChallenge signs a tunnel auth payload (nodeID|nonce|machineID|bootID|sessionEpoch) with Ed25519.
func SignChallenge(priv ed25519.PrivateKey, nodeID, nonce, machineID, bootID string, sessionEpoch int64) string {
	msg := fmt.Sprintf("v6node-tunnel-v1|%s|%s|%s|%s|%d", nodeID, nonce, machineID, bootID, sessionEpoch)
	sig := ed25519.Sign(priv, []byte(msg))
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyChallenge verifies an Agent's Ed25519 signature over the tunnel challenge.
func VerifyChallenge(pubB64, sigB64, nodeID, nonce, machineID, bootID string, sessionEpoch int64) bool {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := fmt.Sprintf("v6node-tunnel-v1|%s|%s|%s|%s|%d", nodeID, nonce, machineID, bootID, sessionEpoch)
	return ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig)
}
