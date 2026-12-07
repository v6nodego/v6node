package tunnel

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/google/uuid"
)

var (
	bootIDOnce sync.Once
	bootIDVal  string
)

// ReadMachineID reads Linux /etc/machine-id (or /var/lib/dbus/machine-id), falling back
// to a persistent UUID stored in dataDir (for Windows dev or minimal containers).
func ReadMachineID(dataDir string) string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	if dataDir != "" {
		fallback := filepath.Join(dataDir, "machine-id")
		if b, err := os.ReadFile(fallback); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
		id := strings.ReplaceAll(uuid.NewString(), "-", "")
		_ = os.MkdirAll(dataDir, 0o700)
		_ = os.WriteFile(fallback, []byte(id+"\n"), 0o600)
		return id
	}
	return strings.ReplaceAll(uuid.NewString(), "-", "")
}

// ReadBootID reads Linux /proc/sys/kernel/random/boot_id, falling back to a process-scoped UUID.
func ReadBootID() string {
	bootIDOnce.Do(func() {
		if b, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				bootIDVal = s
				return
			}
		}
		bootIDVal = uuid.NewString()
	})
	return bootIDVal
}
