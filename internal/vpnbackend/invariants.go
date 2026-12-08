package vpnbackend

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"v6node/internal/proxyengine"
)

// AssertConfigInvariants exhaustively validates a rendered sing-box JSON config
// (ported from proxy-farm invariants.ts + hardened for C4 SSRF/Port-25, M1 no clash_api, M2 loopback auth).
func AssertConfigInvariants(raw []byte) error {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("invariants: invalid json: %w", err)
	}
	if parsed == nil {
		return errors.New("invariants: config is null")
	}

	if err := assertLog(parsed); err != nil {
		return err
	}
	if err := assertEndpoint(parsed); err != nil {
		return err
	}
	if err := assertOutbounds(parsed); err != nil {
		return err
	}
	if err := assertDNS(parsed); err != nil {
		return err
	}
	if err := assertInbound(parsed); err != nil {
		return err
	}
	if err := assertRoute(parsed); err != nil {
		return err
	}
	if err := assertNoExtraSurface(parsed); err != nil {
		return err
	}
	return nil
}

func assertLog(cfg map[string]any) error {
	logObj, _ := cfg["log"].(map[string]any)
	if logObj == nil || logObj["level"] != "info" {
		return fmt.Errorf("invariants: log.level must be \"info\"")
	}
	return nil
}

func assertEndpoint(cfg map[string]any) error {
	eps, _ := cfg["endpoints"].([]any)
	if len(eps) != 1 {
		return fmt.Errorf("invariants: expected exactly 1 endpoint, got %d", len(eps))
	}
	ep, _ := eps[0].(map[string]any)
	if ep == nil {
		return errors.New("invariants: endpoint must be object")
	}
	if ep["tag"] != EndpointTag {
		return fmt.Errorf("invariants: endpoint tag must be %q", EndpointTag)
	}
	if sys, ok := ep["system"].(bool); !ok || sys {
		return errors.New("invariants: endpoint must set system:false (userspace only)")
	}
	if badKey := findPathKey(ep); badKey != "" {
		return fmt.Errorf("invariants: endpoint must not contain file path key %q (must inline certs/keys)", badKey)
	}
	return nil
}

func findPathKey(v any) string {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if strings.HasSuffix(strings.ToLower(k), "_path") {
				return k
			}
			if found := findPathKey(val); found != "" {
				return found
			}
		}
	case []any:
		for _, item := range x {
			if found := findPathKey(item); found != "" {
				return found
			}
		}
	}
	return ""
}

func assertOutbounds(cfg map[string]any) error {
	obs, _ := cfg["outbounds"].([]any)
	if len(obs) != 1 {
		return fmt.Errorf("invariants: expected exactly 1 block outbound, got %d", len(obs))
	}
	ob, _ := obs[0].(map[string]any)
	if len(ob) != 2 || ob["type"] != BlockTag || ob["tag"] != BlockTag {
		return fmt.Errorf("invariants: outbound must be exact {type:%q,tag:%q}", BlockTag, BlockTag)
	}
	return nil
}

func assertDNS(cfg map[string]any) error {
	dnsObj, _ := cfg["dns"].(map[string]any)
	if dnsObj == nil || dnsObj["strategy"] != "ipv4_only" {
		return errors.New("invariants: dns.strategy must be ipv4_only")
	}
	servers, _ := dnsObj["servers"].([]any)
	if len(servers) == 0 {
		return errors.New("invariants: dns.servers must be non-empty")
	}
	tags := make(map[string]bool)
	for _, s := range servers {
		sm, _ := s.(map[string]any)
		if sm == nil {
			return errors.New("invariants: invalid dns server entry")
		}
		if sm["type"] == "local" {
			return errors.New("invariants: local DNS server forbidden (would leak host DNS)")
		}
		if sm["detour"] != EndpointTag {
			return fmt.Errorf("invariants: dns server must detour through %q", EndpointTag)
		}
		if t, _ := sm["tag"].(string); t != "" {
			tags[t] = true
		}
	}
	finalTag, _ := dnsObj["final"].(string)
	if !tags[finalTag] {
		return fmt.Errorf("invariants: dns.final %q does not reference any server tag", finalTag)
	}
	return nil
}

func assertInbound(cfg map[string]any) error {
	ins, _ := cfg["inbounds"].([]any)
	if len(ins) != 1 {
		return fmt.Errorf("invariants: expected exactly 1 inbound, got %d", len(ins))
	}
	inb, _ := ins[0].(map[string]any)
	if inb == nil || inb["type"] != "mixed" {
		return errors.New("invariants: inbound must be type \"mixed\"")
	}
	listen, _ := inb["listen"].(string)
	if !IsLoopbackIPv4(listen) {
		return fmt.Errorf("invariants: sing-box inbound must bind loopback 127.0.0.0/8 only, got %q", listen)
	}
	users, _ := inb["users"].([]any)
	if len(users) == 0 {
		return errors.New("invariants: loopback sing-box inbound must require per-process random auth (M2)")
	}
	for _, u := range users {
		um, _ := u.(map[string]any)
		un, _ := um["username"].(string)
		pw, _ := um["password"].(string)
		if un == "" || pw == "" {
			return errors.New("invariants: inbound user must have non-empty username and password")
		}
	}
	return nil
}

// assertRoute enforces C4/M8: resolve(ipv4_only) -> ip_is_private reject -> extended ip_cidr SSRF reject -> port 25 reject BEFORE outbound ep, and final=block.
func assertRoute(cfg map[string]any) error {
	route, _ := cfg["route"].(map[string]any)
	if route == nil || route["final"] != BlockTag {
		return errors.New("invariants: route.final must be \"block\"")
	}
	rules, _ := route["rules"].([]any)
	if len(rules) < 5 {
		return errors.New("invariants: route.rules missing mandatory C4/M8 SSRF/Port-25 guard rules")
	}

	requiredCIDRs := proxyengine.DefaultDeniedCIDRs()
	resolveIdx, privRejectIdx, cidrRejectIdx, port25RejectIdx, epIdx := -1, -1, -1, -1, -1
	for i, rawRule := range rules {
		r, _ := rawRule.(map[string]any)
		if r == nil {
			return fmt.Errorf("invariants: route rule %d is not an object", i)
		}
		// Never permit routing to any unexpected outbound
		if ob, hasOB := r["outbound"]; hasOB {
			if ob != EndpointTag && ob != BlockTag {
				return fmt.Errorf("invariants: route rule %d has forbidden outbound %v", i, ob)
			}
			if ob == EndpointTag && epIdx == -1 {
				epIdx = i
			}
		}
		if r["action"] == "resolve" && r["strategy"] == "ipv4_only" && resolveIdx == -1 {
			resolveIdx = i
		}
		if priv, _ := r["ip_is_private"].(bool); priv && r["action"] == "reject" && privRejectIdx == -1 {
			privRejectIdx = i
		}
		if r["action"] == "reject" && containsAllCIDRs(r["ip_cidr"], requiredCIDRs) && cidrRejectIdx == -1 {
			cidrRejectIdx = i
		}
		if r["action"] == "reject" && containsPort25(r["port"]) && port25RejectIdx == -1 {
			port25RejectIdx = i
		}
	}

	if epIdx == -1 {
		return errors.New("invariants: route.rules missing endpoint forwarding rule")
	}
	if resolveIdx == -1 || resolveIdx > privRejectIdx {
		return errors.New("invariants: C4 requires resolve(ipv4_only) rule before ip_is_private reject")
	}
	if privRejectIdx == -1 || privRejectIdx >= epIdx {
		return errors.New("invariants: C4 requires ip_is_private reject rule before endpoint rule")
	}
	if cidrRejectIdx == -1 || cidrRejectIdx <= resolveIdx || cidrRejectIdx >= epIdx {
		return errors.New("invariants: M8 requires ip_cidr SSRF reject rule after resolve and before endpoint rule")
	}
	if port25RejectIdx == -1 || port25RejectIdx >= epIdx {
		return errors.New("invariants: C4 requires port 25 reject rule before endpoint rule")
	}
	return nil
}

func containsAllCIDRs(v any, required []string) bool {
	arr, ok := v.([]any)
	if !ok || len(arr) < len(required) {
		return false
	}
	present := make(map[string]bool, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			present[s] = true
		}
	}
	for _, req := range required {
		if !present[req] {
			return false
		}
	}
	return true
}

func containsPort25(v any) bool {
	switch x := v.(type) {
	case float64:
		return int(x) == 25
	case []any:
		for _, el := range x {
			if f, ok := el.(float64); ok && int(f) == 25 {
				return true
			}
		}
	}
	return false
}

func assertNoExtraSurface(cfg map[string]any) error {
	if svcs, ok := cfg["services"].([]any); ok && len(svcs) > 0 {
		return errors.New("invariants: services must be empty or absent")
	}
	if exp, ok := cfg["experimental"].(map[string]any); ok && len(exp) > 0 {
		if _, has := exp["v2ray_api"]; has {
			return errors.New("invariants: experimental.v2ray_api is forbidden")
		}
		if _, has := exp["clash_api"]; has {
			return errors.New("invariants: experimental.clash_api must be disabled at v1 (M1)")
		}
		if _, has := exp["cache_file"]; has {
			return errors.New("invariants: experimental.cache_file is forbidden under ProtectSystem=strict (H2)")
		}
	}
	return nil
}
