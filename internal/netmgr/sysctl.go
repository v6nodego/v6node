package netmgr

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type portInterval struct {
	start int
	end   int
}

// ValidatePortRange enforces 1024 <= portStart and portStart + maxProxies - 1 <= 65535.
func ValidatePortRange(portStart, maxProxies int) error {
	if portStart < 1024 || portStart > 65535 {
		return fmt.Errorf("port_start %d must be between 1024 and 65535", portStart)
	}
	if maxProxies < 1 {
		return fmt.Errorf("max_proxies %d must be >= 1", maxProxies)
	}
	endPort := portStart + maxProxies - 1
	if endPort > 65535 {
		return fmt.Errorf("port range %d-%d exceeds 65535 (max_proxies=%d)", portStart, endPort, maxProxies)
	}
	return nil
}

// MergeReservedPorts merges [portStart..portStart+maxProxies-1] into an existing
// Linux net.ipv4.ip_local_reserved_ports value without clobbering prior entries.
func MergeReservedPorts(existing string, portStart, maxProxies int) (string, error) {
	if err := ValidatePortRange(portStart, maxProxies); err != nil {
		return "", err
	}
	intervals := parsePortIntervals(existing)
	intervals = append(intervals, portInterval{start: portStart, end: portStart + maxProxies - 1})
	merged := coalesceIntervals(intervals)

	parts := make([]string, 0, len(merged))
	for _, iv := range merged {
		if iv.start == iv.end {
			parts = append(parts, strconv.Itoa(iv.start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", iv.start, iv.end))
		}
	}
	return strings.Join(parts, ","), nil
}

func parsePortIntervals(raw string) []portInterval {
	var out []portInterval
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			bounds := strings.SplitN(tok, "-", 2)
			s, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			e, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || s < 1 || e > 65535 || s > e {
				continue
			}
			out = append(out, portInterval{start: s, end: e})
		} else {
			p, err := strconv.Atoi(tok)
			if err != nil || p < 1 || p > 65535 {
				continue
			}
			out = append(out, portInterval{start: p, end: p})
		}
	}
	return out
}

func coalesceIntervals(intervals []portInterval) []portInterval {
	if len(intervals) == 0 {
		return nil
	}
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].start == intervals[j].start {
			return intervals[i].end < intervals[j].end
		}
		return intervals[i].start < intervals[j].start
	})
	merged := []portInterval{intervals[0]}
	for _, iv := range intervals[1:] {
		last := &merged[len(merged)-1]
		if iv.start <= last.end+1 {
			if iv.end > last.end {
				last.end = iv.end
			}
		} else {
			merged = append(merged, iv)
		}
	}
	return merged
}

// WriteSysctlReservedPorts reads existing reserved ports from procPath and confPath,
// merges the new port range, and writes /etc/sysctl.d/90-v6node.conf cleanly.
func WriteSysctlReservedPorts(confPath, procPath string, portStart, maxProxies int) (string, error) {
	var existingParts []string
	if procPath != "" {
		if b, err := os.ReadFile(procPath); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				existingParts = append(existingParts, v)
			}
		}
	}
	if confPath != "" {
		if b, err := os.ReadFile(confPath); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "net.ipv4.ip_local_reserved_ports") {
					if idx := strings.Index(line, "="); idx >= 0 {
						v := strings.TrimSpace(line[idx+1:])
						if v != "" {
							existingParts = append(existingParts, v)
						}
					}
				}
			}
		}
	}

	merged, err := MergeReservedPorts(strings.Join(existingParts, ","), portStart, maxProxies)
	if err != nil {
		return "", err
	}

	content := fmt.Sprintf("# Managed by v6node — reserve proxy listening ports from Linux ephemeral range\nnet.ipv4.ip_local_reserved_ports = %s\n", merged)
	if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
		return "", err
	}
	tmpPath := confPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(content), 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, confPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return merged, nil
}
