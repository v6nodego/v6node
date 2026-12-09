package model

import (
	"strconv"
	"strings"
)

// NormalizeVersion strips any leading "v"/"V" prefix and whitespace from a version string.
func NormalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   string
	valid bool
}

func parseSemver(raw string) parsedSemver {
	s := NormalizeVersion(raw)
	if s == "" || strings.EqualFold(s, "dev") {
		return parsedSemver{}
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return parsedSemver{}
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat := 0
	var err3 error
	if len(parts) == 3 {
		pat, err3 = strconv.Atoi(parts[2])
	}
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return parsedSemver{}
	}
	return parsedSemver{major: maj, minor: min, patch: pat, pre: pre, valid: true}
}

// CompareSemver compares semantic version strings a and b.
// Returns -1 if a < b, 0 if a == b, and +1 if a > b.
// Invalid/empty/"dev" versions sort lower than any valid semver.
func CompareSemver(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	if !pa.valid && !pb.valid {
		na, nb := NormalizeVersion(a), NormalizeVersion(b)
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
		return 0
	}
	if !pa.valid {
		return -1
	}
	if !pb.valid {
		return 1
	}
	if pa.major != pb.major {
		if pa.major < pb.major {
			return -1
		}
		return 1
	}
	if pa.minor != pb.minor {
		if pa.minor < pb.minor {
			return -1
		}
		return 1
	}
	if pa.patch != pb.patch {
		if pa.patch < pb.patch {
			return -1
		}
		return 1
	}
	if pa.pre == pb.pre {
		return 0
	}
	// Release version without pre-release tag sorts higher than pre-release tag
	if pa.pre == "" {
		return 1
	}
	if pb.pre == "" {
		return -1
	}
	if pa.pre < pb.pre {
		return -1
	}
	return 1
}

// IsOutdatedVersion returns true if target is a valid release version strictly newer than current.
func IsOutdatedVersion(current, target string) bool {
	pt := parseSemver(target)
	if !pt.valid {
		return false
	}
	return CompareSemver(current, target) < 0
}
