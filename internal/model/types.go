package model

import (
	"encoding/json"
	"time"
)

// Protocol versions for Hub <-> Agent yamux tunnel negotiation.
const (
	TunnelProtocolMin = 1
	TunnelProtocolMax = 2
)

// Node service kinds (separated systemd units: v6node.service, v6node-vpn.service, v6node-relay.service, v6node-exit).
const (
	NodeKindIPv6  = "ipv6"
	NodeKindVPN   = "vpn"
	NodeKindRelay = "relay"
	NodeKindExit  = "exit"
)

// Proxy egress backends.
const (
	BackendNative = "native"
	BackendVPN    = "vpn"
	BackendRelay  = "relay"
)

// Relay tunnel health states (for BackendRelay ports).
const (
	RelayStateOnline      = "online"
	RelayStateFailover    = "failover"
	RelayStateOverloaded  = "overloaded"
	RelayStateExitOffline = "exit_offline"
	RelayStateTunnelDown  = "tunnel_down"
)

// Relay multi-exit routing strategies (per-port on Relay Node).
const (
	RelayStrategyPinned        = "pinned"         // default: strictly pinned to 1 primary Exit Node
	RelayStrategyFailover      = "failover"       // ordered priority list; auto-switch to next online & non-saturated Exit
	RelayStrategyRoundRobin    = "round_robin"    // distribute each new connection round-robin across online pool Exits
	RelayStrategyLeastConns    = "least_conns"    // pick online Exit with lowest active connection load / ratio
	RelayStrategyLowestLatency = "lowest_latency" // pick online Exit with lowest QUIC/TCP ping RTT
	RelayStrategyRandom        = "random"         // pick a random online Exit in pool per connection
)

// Relay exit pool sources.
const (
	RelayPoolExplicit    = "explicit"     // explicit ordered exit_node_id list in relay_exit_pool
	RelayPoolAllAttached = "all_attached" // all Exit Nodes attached to this Relay Node
	RelayPoolTag         = "tag"          // attached Exit Nodes matching any tag in relay_tag_filter
)

// Relay failback modes (when primary Exit recovers after a failover).
const (
	RelayFailbackAuto   = "auto"   // return to primary after 10s continuous healthy debounce
	RelayFailbackSticky = "sticky" // keep active backup Exit until it fails or is rotated
)

// Relay IP rotation modes (when Rotate / Auto-Rotate / Quick Rotate Link fires).
const (
	RelayRotateIPv6ThenExit = "ipv6_then_exit" // rotate IPv6 on active Exit if multi-IPv6 ready; else switch to next online Exit
	RelayRotateSwitchExit   = "switch_exit"    // always switch to the next online Exit Node in the pool
	RelayRotateSameExitOnly = "same_exit_only" // only rotate IPv6 on current Exit; never switch Exit
)

// Supported VPN providers.
const (
	VPNProviderFile       = "file"
	VPNProviderNordVPN    = "nordvpn"
	VPNProviderHMA        = "hma"
	VPNProviderExpressVPN = "expressvpn"
	VPNProviderZoogVPN    = "zoogvpn"
	VPNProviderSurfshark  = "surfshark"
	VPNProviderWARP       = "warp"
	VPNProviderMicroWARP  = "microwarp"

	// AutoWARPLeasePrefix identifies node-owned per-port auto-registered Cloudflare WARP leases
	// stored encrypted in node.db (owner='node') without requiring a Hub VPN account or lease.
	AutoWARPLeasePrefix   = "auto-warp:"
	AutoWARPLeaseSentinel = "auto-warp"

	// LocalMicroWARPLeasePrefix identifies node-owned per-port local MicroWARP sidecar leases
	// stored encrypted in node.db (owner='node') pointing to loopback 127.0.0.1:<port>.
	LocalMicroWARPLeasePrefix   = "local-microwarp:"
	LocalMicroWARPLeaseSentinel = "local-microwarp"
)

// VPN rotation strategies (per-port).
const (
	VPNRotateSameLocation = "same_location" // default: rotate server IP inside current city/location
	VPNRotateSameCountry  = "same_country"  // rotate across cities within the same country
	VPNRotateAnyGeo       = "any_geo"       // rotate across any location available on the lease
	VPNRotatePool         = "pool"          // rotate across an explicit list of locations
)

// VPN tunnel health state machine states.
const (
	VPNStateQueued     = "queued"
	VPNStateConnecting = "connecting"
	VPNStateVerifying  = "verifying"
	VPNStateOnline     = "online"
	VPNStateSleeping   = "sleeping"
	VPNStateForwarding = "forwarding"
	VPNStateRetrying   = "retrying"
	VPNStateFailed     = "failed"
	VPNStateStopped    = "stopped"
)

// ProxyForwardInfo stores public (non-secret) metadata when a VPN proxy port is
// temporarily forwarding traffic to another upstream proxy (Fleet proxy or Custom upstream).
type ProxyForwardInfo struct {
	Kind         string     `json:"kind"`                     // "fleet" | "custom"
	Label        string     `json:"label,omitempty"`          // human-readable label (e.g. "vps-sg:60001")
	TargetNodeID string     `json:"target_node_id,omitempty"` // populated when Kind == "fleet"
	TargetPort   int        `json:"target_port,omitempty"`    // populated when Kind == "fleet"
	Scheme       string     `json:"scheme"`                   // "socks5" | "http"
	Addr         string     `json:"addr,omitempty"`           // target host:port (non-secret)
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`     // optional auto-revert timestamp (UTC)
}

// Supported proxy protocols.
const (
	ProtoSOCKS5 = "socks5"
	ProtoHTTP   = "http"
	ProtoMixed  = "mixed"
)

// Per-proxy authentication & IP whitelist modes (Plan 013).
const (
	AuthModeUserPass         = "userpass"           // default: any source IP, requires username:password
	AuthModeWhitelistOnly    = "whitelist_only"     // only whitelisted IPs/CIDRs allowed, no user:pass required
	AuthModeWhitelistAndPass = "whitelist_and_pass" // only whitelisted IPs/CIDRs allowed AND user:pass required
	AuthModeWhitelistOrPass  = "whitelist_or_pass"  // whitelisted IPs bypass auth; other IPs allowed with user:pass
)

// Automated disable reasons when a proxy hits expiry or bandwidth quota (Plan 013).
const (
	DisableReasonExpired       = "expired"
	DisableReasonQuotaExceeded = "quota_exceeded"
)

// Egress IP families.
const (
	FamilyIPv6 = "ipv6"
	FamilyIPv4 = "ipv4"
)

// NetDriver modes.
const (
	DriverAuto     = "auto"
	DriverRouted   = "routed"
	DriverOnlink   = "onlink"
	DriverMock     = "mock"
	DriverIPv4Only = "ipv4-only"
)

// ManagedAddr states (write-ahead intent table).
const (
	AddrStatePending  = "pending"
	AddrStateActive   = "active"
	AddrStateDraining = "draining"
)

// Outbox event types.
const (
	EventProxyUpsert      = "proxy.upsert"
	EventProxyPortMoved   = "proxy.port_moved"
	EventProxyDelete      = "proxy.delete"
	EventProxyDeleteBatch = "proxy.delete_batch"
	EventNodeMeta         = "node.meta"
)

// Async Hub Job statuses and kinds (Plan 011).
const (
	JobStatusQueued    = "queued"
	JobStatusRunning   = "running"
	JobStatusCompleted = "completed"
	JobStatusPartial   = "partial"
	JobStatusFailed    = "failed"
	JobStatusCancelled = "cancelled"

	JobKindRelayCreate     = "relay_create"
	JobKindRelayRotate     = "relay_rotate"
	JobKindRelayDelete     = "relay_delete"
	JobKindIPv6BulkCreate  = "ipv6_bulk_create"
	JobKindIPv6Rotate      = "ipv6_rotate"
	JobKindIPv6Delete      = "ipv6_delete"
	JobKindVPNDelete       = "vpn_delete"
	JobKindEgressModeBatch   = "egress_mode_batch"
	JobKindFleetAllocate     = "fleet_allocate"
	JobKindExitRollingUpdate = "exit_rolling_update"
)

// API Key scopes.
const (
	ScopeAdmin       = "admin"
	ScopeOperator    = "operator"
	ScopeReadonly    = "readonly"
	ScopeSecretsRead = "secrets:read"
)

// Proxy represents a single proxy listener & egress configuration.
type Proxy struct {
	ID                  string            `json:"proxy_id,omitempty"`
	LegacyRelayPort     int               `json:"legacy_relay_port,omitempty"`
	Port          int        `json:"port"`
	Backend       string     `json:"backend,omitempty"` // native (default) | vpn
	Protocol      string     `json:"protocol"`
	Username      string     `json:"username"`
	Password      string     `json:"password,omitempty"`
	EgressIP      string     `json:"egress_ip"`
	EgressFamily  string     `json:"egress_family"`
	IPv4Fallback  bool       `json:"ipv4_fallback"`
	SharedBase        bool       `json:"shared_base"`
	Enabled           bool       `json:"enabled"`
	AutoRotateMin     int        `json:"auto_rotate_min"`
	IdleDisconnectMin int        `json:"idle_disconnect_min"` // -1 = inherit node default, 0 = disabled (always connected), >0 = sleep after N idle mins
	Generation        int64      `json:"generation"`
	Note              string     `json:"note,omitempty"`
	VPNLeaseID        string     `json:"vpn_lease_id,omitempty"`
	VPNProvider       string     `json:"vpn_provider,omitempty"`
	VPNLocation       string     `json:"vpn_location,omitempty"`
	VPNServerIP       string     `json:"vpn_server_ip,omitempty"`
	VPNRotateScope    string            `json:"vpn_rotate_scope,omitempty"` // same_location | same_country | any_geo | pool
	VPNRotatePool     []string          `json:"vpn_rotate_pool,omitempty"`
	ForwardTarget     *ProxyForwardInfo `json:"forward_target,omitempty"`
	RelayExitNodeID   string            `json:"relay_exit_node_id,omitempty"`
	RelayExitSlotID   string     `json:"relay_exit_slot_id,omitempty"`
	RelayStrategy     string     `json:"relay_strategy,omitempty"`      // pinned | failover | round_robin | least_conns | lowest_latency | random
	RelayPoolScope    string     `json:"relay_pool_scope,omitempty"`    // explicit | all_attached | tag
	RelayExitPool     []string   `json:"relay_exit_pool,omitempty"`     // ordered backup/pool exit node IDs
	RelayTagFilter    []string   `json:"relay_tag_filter,omitempty"`    // exit tags when relay_pool_scope == tag
	RelayFailbackMode   string     `json:"relay_failback_mode,omitempty"` // auto | sticky
	RelayRotateMode     string     `json:"relay_rotate_mode,omitempty"`   // ipv6_then_exit | switch_exit | same_exit_only
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	BandwidthLimitBytes int64      `json:"bandwidth_limit_bytes,omitempty"` // 0 = unlimited
	BandwidthUsedBytes  int64      `json:"bandwidth_used_bytes,omitempty"`  // persisted total (in + out) across restarts
	SpeedLimitKbps      int        `json:"speed_limit_kbps,omitempty"`      // 0 = unlimited (1 Mbps = 1000 Kbps)
	IPWhitelist         []string   `json:"ip_whitelist,omitempty"`          // allowed client IPs/CIDRs
	AuthMode            string     `json:"auth_mode,omitempty"`             // userpass | whitelist_only | whitelist_and_pass | whitelist_or_pass
	DisableReason       string     `json:"disable_reason,omitempty"`        // "" | expired | quota_exceeded
	LastRotatedAt       *time.Time `json:"last_rotated_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// ManagedAddr tracks write-ahead intent for Linux netlink IPv6 addresses.
type ManagedAddr struct {
	IP        string     `json:"ip"`
	Port      int        `json:"port"`
	State     string     `json:"state"`
	DeleteAt  *time.Time `json:"delete_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// CredentialHistory stores the last used credentials per port (Credential Vault).
type CredentialHistory struct {
	Port      int       `json:"port"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RotationLog records an egress IP rotation event.
type RotationLog struct {
	ID        int64     `json:"id"`
	Port      int       `json:"port"`
	OldIP     string    `json:"old_ip"`
	NewIP     string    `json:"new_ip"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

// OutboxEvent is persisted atomically in the Node DB for Hub mirror replication.
type OutboxEvent struct {
	Rev       int64           `json:"rev"`
	DBEpoch   string          `json:"db_epoch"`
	EventType string          `json:"event_type"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// ProxyStats holds runtime traffic counters and VPN health state (kept in-memory on Hub).
type ProxyStats struct {
	ProxyID            string     `json:"proxy_id,omitempty"`
	Port        int        `json:"port"`
	ActiveConns int64      `json:"active_conns"`
	TotalConns  int64      `json:"total_conns"`
	BytesIn            int64      `json:"bytes_in"`
	BytesOut           int64      `json:"bytes_out"`
	BandwidthUsedBytes int64      `json:"bandwidth_used_bytes,omitempty"`
	VPNState           string     `json:"vpn_state,omitempty"`
	RelayState       string     `json:"relay_state,omitempty"`
	RelayTransport   string     `json:"relay_transport,omitempty"`
	ActiveExitNodeID string     `json:"active_exit_node_id,omitempty"`
	OnlineExitCount  int        `json:"online_exit_count,omitempty"`
	TotalExitCount   int        `json:"total_exit_count,omitempty"`
	ExitIP           string     `json:"exit_ip,omitempty"`
	ExitCountry string     `json:"exit_country,omitempty"`
	LatencyMs   int64      `json:"latency_ms,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	RetryAt     *time.Time `json:"retry_at,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// NodeStatus summarizes a Node's state for CLI and Hub sync.
type NodeStatus struct {
	NodeID          string   `json:"node_id"`
	NodeKind        string   `json:"node_kind,omitempty"` // ipv6 (default) | vpn
	HostID          string   `json:"host_id,omitempty"`   // shared machine_id for grouping same VPS
	Name            string   `json:"name"`
	Driver          string   `json:"driver"`
	SingBoxVersion  string   `json:"singbox_version,omitempty"`
	Iface           string   `json:"iface"`
	IPv4LAN         string   `json:"ipv4_lan"`
	IPv4Public      string   `json:"ipv4_public"`
	IPv6Base        string   `json:"ipv6_base"`
	IPv6Subnet      string   `json:"ipv6_subnet"`
	PrefixLen       int      `json:"prefix_len"`
	PortStart       int      `json:"port_start"`
	MaxProxies      int      `json:"max_proxies"`
	MaxVPNPorts     int      `json:"max_vpn_ports,omitempty"`
	MemAvailMB      int64    `json:"mem_avail_mb,omitempty"`
	ActiveProxies   int      `json:"active_proxies"`
	TotalProxies    int      `json:"total_proxies"`
	DBEpoch         string   `json:"db_epoch"`
	Rev             int64    `json:"rev"`
	MachineID       string   `json:"machine_id"`
	BootID          string   `json:"boot_id"`
	Version         string   `json:"version"`
	UptimeSec       int64    `json:"uptime_sec"`
	HubConnected    bool     `json:"hub_connected"`
	Enrolled        bool     `json:"enrolled"`
	BlockPort25     bool     `json:"block_port_25"`
	ClientAllowlist []string `json:"client_allowlist,omitempty"`
	IdleTimeoutSec  int      `json:"idle_timeout_sec"`
	MaxConnsGlobal  int      `json:"max_conns_global"`
	MaxConnsPerPort int      `json:"max_conns_per_port"`
	ZeroCopy           bool     `json:"zero_copy"`
	ActiveConns        int64    `json:"active_conns"`
	// Relay Node metadata
	RelayListenAddr    string   `json:"relay_listen_addr,omitempty"`
	RelayPublicAddr    string   `json:"relay_public_addr,omitempty"`
	ConnectedExitCount int      `json:"connected_exit_count,omitempty"`
	// NAT Exit Node metadata
	OSType          string `json:"os_type,omitempty"`
	Arch            string `json:"arch,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	IPv4Ready       bool   `json:"ipv4_ready,omitempty"`
	IPv6BaseReady   bool   `json:"ipv6_base_ready,omitempty"`
	IPv6MultiReady  bool   `json:"ipv6_multi_ready,omitempty"`
	IPv6MultiReason string `json:"ipv6_multi_reason,omitempty"`
	RelayConnected  bool   `json:"relay_connected,omitempty"`
	RelayTransport  string `json:"relay_transport,omitempty"`
	RelayLatencyMs  int64  `json:"relay_latency_ms,omitempty"`
	AttachedRelayID string `json:"attached_relay_id,omitempty"`
	ExitMaxConns    int    `json:"exit_max_conns,omitempty"`
}

// NodeDefaults holds node-wide default rotation & idle-disconnect policies.
// Ports with -1 (auto_rotate_min / idle_disconnect_min) or "" (vpn_rotate_scope) inherit these defaults.
type NodeDefaults struct {
	DefaultAutoRotateMin     int    `json:"default_auto_rotate_min"`
	DefaultVPNRotateScope    string `json:"default_vpn_rotate_scope,omitempty"`
	DefaultIdleDisconnectMin int    `json:"default_idle_disconnect_min"`
	ApplyToExisting          bool   `json:"apply_to_existing,omitempty"`
}

// QuotaConfig defines the allowed port range and cap on a Node.
type QuotaConfig struct {
	PortStart  int `json:"port_start"`
	MaxProxies int `json:"max_proxies"`
}

// CreateProxyRequest creates a single proxy on a Node.
type CreateProxyRequest struct {
	Port          int    `json:"port,omitempty"` // 0 = auto allocate next free in quota
	Protocol      string `json:"protocol,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	ReuseCreds    bool   `json:"reuse_creds,omitempty"`
	EgressFamily  string `json:"egress_family,omitempty"` // ipv6 (default) | ipv4
	EgressIP      string `json:"egress_ip,omitempty"`     // optional override
	IPv6Mode      string `json:"ipv6_mode,omitempty"`     // random (default) | sequential
	IPv4Fallback  *bool  `json:"ipv4_fallback,omitempty"`
	SharedBase    bool   `json:"shared_base,omitempty"`
	AutoRotateMin       int        `json:"auto_rotate_min,omitempty"`
	Note                string     `json:"note,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	BandwidthLimitBytes int64      `json:"bandwidth_limit_bytes,omitempty"`
	SpeedLimitKbps      int        `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         []string   `json:"ip_whitelist,omitempty"`
	AuthMode            string     `json:"auth_mode,omitempty"`
}

// BulkCreateRequest creates N proxies atomically on a Node.
type BulkCreateRequest struct {
	Count               int        `json:"count"`
	StartPort           int        `json:"start_port,omitempty"`
	Protocol            string     `json:"protocol,omitempty"`
	UsernamePrefix      string     `json:"username_prefix,omitempty"`
	SamePassword        string     `json:"same_password,omitempty"`
	RandomPassword      bool       `json:"random_password,omitempty"`
	ReuseCreds          bool       `json:"reuse_creds,omitempty"`
	IPv6Mode            string     `json:"ipv6_mode,omitempty"`   // random | sequential
	EgressMode          string     `json:"egress_mode,omitempty"` // "64" | "6" | "4" | "46"
	IPv4Fallback        *bool      `json:"ipv4_fallback,omitempty"`
	AutoRotateMin       int        `json:"auto_rotate_min,omitempty"`
	IncludeIPv4         bool       `json:"include_ipv4,omitempty"` // if true, first port is IPv4 egress
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	BandwidthLimitBytes int64      `json:"bandwidth_limit_bytes,omitempty"`
	SpeedLimitKbps      int        `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         []string   `json:"ip_whitelist,omitempty"`
	AuthMode            string     `json:"auth_mode,omitempty"`
	Async               bool       `json:"async,omitempty"`
}

// MoveProxyPortRequest identifies the source proxy even if its port is reused.
type MoveProxyPortRequest struct {
	NewPort int    `json:"new_port"`
	ProxyID string `json:"proxy_id"`
}

type ProxyPortMoved struct {
	OldPort int   `json:"old_port"`
	Proxy   Proxy `json:"proxy"`
}

// EditProxyRequest updates mutable proxy settings.
type EditProxyRequest struct {
	Protocol            *string    `json:"protocol,omitempty"`
	Username            *string    `json:"username,omitempty"`
	Password            *string    `json:"password,omitempty"`
	EgressMode          *string    `json:"egress_mode,omitempty"` // "64" | "6" | "4" | "46"
	IPv4Fallback        *bool      `json:"ipv4_fallback,omitempty"`
	Enabled             *bool      `json:"enabled,omitempty"`
	AutoRotateMin       *int       `json:"auto_rotate_min,omitempty"`
	IdleDisconnectMin   *int       `json:"idle_disconnect_min,omitempty"`
	Note                *string    `json:"note,omitempty"`
	VPNLocation         *string    `json:"vpn_location,omitempty"`
	VPNRotateScope      *string    `json:"vpn_rotate_scope,omitempty"`
	VPNRotatePool       []string   `json:"vpn_rotate_pool,omitempty"`
	RelayExitNodeID     *string    `json:"relay_exit_node_id,omitempty"`
	RelayStrategy       *string    `json:"relay_strategy,omitempty"`
	RelayPoolScope      *string    `json:"relay_pool_scope,omitempty"`
	RelayExitPool       *[]string  `json:"relay_exit_pool,omitempty"`
	RelayTagFilter      *[]string  `json:"relay_tag_filter,omitempty"`
	RelayFailbackMode   *string    `json:"relay_failback_mode,omitempty"`
	RelayRotateMode     *string    `json:"relay_rotate_mode,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	ClearExpiresAt      bool       `json:"clear_expires_at,omitempty"`
	BandwidthLimitBytes *int64     `json:"bandwidth_limit_bytes,omitempty"`
	ResetBandwidthUsed  bool       `json:"reset_bandwidth_used,omitempty"`
	SpeedLimitKbps      *int       `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         *[]string  `json:"ip_whitelist,omitempty"`
	AuthMode            *string    `json:"auth_mode,omitempty"`
}

// BulkProxyQuotaRequest updates expiry, bandwidth quota, speed limit, and/or IP whitelist across multiple ports at once.
type BulkProxyQuotaRequest struct {
	Ports               []int      `json:"ports"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	ClearExpiresAt      bool       `json:"clear_expires_at,omitempty"`
	BandwidthLimitBytes *int64     `json:"bandwidth_limit_bytes,omitempty"`
	ResetBandwidthUsed  bool       `json:"reset_bandwidth_used,omitempty"`
	SpeedLimitKbps      *int       `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         *[]string  `json:"ip_whitelist,omitempty"`
	AuthMode            *string    `json:"auth_mode,omitempty"`
}

// BulkEgressModeRequest switches egress mode (-64, -6, -4, -46) for one or more ports.
type BulkEgressModeRequest struct {
	ProxyIDs   map[int]string `json:"proxy_ids,omitempty"`
	Ports      []int  `json:"ports"`
	EgressMode string `json:"egress_mode"` // "64" | "6" | "4" | "46"
	Async      bool   `json:"async,omitempty"`
}

// RotateRequest rotates egress IPv6 for specified ports (or all if All=true).
type RotateRequest struct {
	ProxyIDs map[int]string `json:"proxy_ids,omitempty"`
	Ports  []int  `json:"ports,omitempty"`
	All    bool   `json:"all,omitempty"`
	Force  bool   `json:"force,omitempty"` // deadline=0 immediate drop
	Reason string `json:"reason,omitempty"`
	Async  bool   `json:"async,omitempty"`
}

// RotateResult describes the result of rotating one port.
type RotateResult struct {
	Port       int    `json:"port"`
	OldIP      string `json:"old_ip"`
	NewIP      string `json:"new_ip"`
	Generation int64  `json:"generation"`
	Error      string `json:"error,omitempty"`
}

// RotateResponse is returned by Node rotate endpoints.
type RotateResponse struct {
	Rev     int64          `json:"rev"`
	DBEpoch string         `json:"db_epoch"`
	Results []RotateResult `json:"results"`
}

// MutationResponse is returned by write endpoints for read-your-writes sync.
type MutationResponse struct {
	Rev     int64    `json:"rev"`
	DBEpoch string   `json:"db_epoch"`
	Proxy   *Proxy   `json:"proxy,omitempty"`
	Proxies []*Proxy `json:"proxies,omitempty"`
	Deleted []int    `json:"deleted,omitempty"`
}

// Import3ProxyEntry is a parsed 3proxy proxy block sent from root CLI to daemon.
type Import3ProxyEntry struct {
	Port         int    `json:"port"`
	Protocol     string `json:"protocol"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	EgressIP     string `json:"egress_ip"`
	EgressFamily string `json:"egress_family"`
	IPv4Fallback bool   `json:"ipv4_fallback"`
	SharedBase   bool   `json:"shared_base"`
}

// Import3ProxyRequest sends parsed legacy 3proxy proxies to the daemon.
type Import3ProxyRequest struct {
	Entries      []Import3ProxyEntry `json:"entries"`
	AdoptOrphans bool                `json:"adopt_orphans,omitempty"`
	ForceLocal   bool                `json:"force_local,omitempty"`
	ExpandQuota  bool                `json:"expand_quota,omitempty"`
}

// Import3ProxyResponse reports import results and any detected orphan IPs.
type Import3ProxyResponse struct {
	Imported   int      `json:"imported"`
	Skipped    int      `json:"skipped"`
	OrphanIPs  []string `json:"orphan_ips,omitempty"`
	AdoptedIPs []string `json:"adopted_ips,omitempty"`
	Rev        int64    `json:"rev"`
	DBEpoch    string   `json:"db_epoch"`
}

// ProxyCheckResult reports egress & reachability diagnostics for a port.
type ProxyCheckResult struct {
	Port             int    `json:"port"`
	ExpectedEgressIP string `json:"expected_egress_ip"`
	ObservedEgressIP string `json:"observed_egress_ip,omitempty"`
	EgressOK         bool   `json:"egress_ok"`
	EgressLatencyMs  int64  `json:"egress_latency_ms"`
	EgressError      string `json:"egress_error,omitempty"`
	ReachableFromHub *bool  `json:"reachable_from_hub,omitempty"`
	ReachError       string `json:"reach_error,omitempty"`
	ReachLatencyMs   int64  `json:"reach_latency_ms,omitempty"`
}

// SnapshotPage is streamed from Node to Hub during full mirror resync.
type SnapshotPage struct {
	DBEpoch    string     `json:"db_epoch"`
	Rev        int64      `json:"rev"`
	Page       int        `json:"page"`
	TotalPages int        `json:"total_pages"`
	Node       NodeStatus `json:"node,omitempty"`
	Proxies    []Proxy    `json:"proxies"`
}

// SyncOutboxResponse returns outbox events after since_rev.
type SyncOutboxResponse struct {
	DBEpoch         string        `json:"db_epoch"`
	CurrentRev      int64         `json:"current_rev"`
	NeedSnapshot    bool          `json:"need_snapshot"`
	Events          []OutboxEvent `json:"events"`
	Node            *NodeStatus   `json:"node,omitempty"`
}

// StatsPushMessage pushes changed proxy counters from Node to Hub.
type StatsPushMessage struct {
	NodeID      string       `json:"node_id"`
	ActiveConns int64        `json:"active_conns"`
	IPv4Public  string       `json:"ipv4_public"`
	Stats       []ProxyStats `json:"stats"`
}

// TunnelChallenge is sent by Hub to Agent during WSS handshake.
type TunnelChallenge struct {
	Nonce       string `json:"nonce"`
	ProtocolMin int    `json:"protocol_min"`
	ProtocolMax int    `json:"protocol_max"`
}

// TunnelAuthRequest is signed by the Agent using its Ed25519 private key.
type TunnelAuthRequest struct {
	NodeID         string `json:"node_id"`
	NodeKind       string `json:"node_kind,omitempty"`
	PublicKeyB64   string `json:"public_key_b64"`
	SignatureB64   string `json:"signature_b64"`
	MachineID      string `json:"machine_id"`
	BootID         string `json:"boot_id"`
	IPv4Public     string `json:"ipv4_public"`
	ProtocolMin    int    `json:"protocol_min"`
	ProtocolMax    int    `json:"protocol_max"`
	SessionEpoch   int64  `json:"session_epoch"`
	DBEpoch        string `json:"db_epoch"`
	Rev            int64  `json:"rev"`
	Driver         string `json:"driver"`
	SingBoxVersion string `json:"singbox_version,omitempty"`
	IPv6Subnet     string `json:"ipv6_subnet"`
	IPv6Base       string `json:"ipv6_base"`
	PortStart       int    `json:"port_start"`
	MaxProxies      int    `json:"max_proxies"`
	Version         string `json:"version"`
	RelayPublicAddr string `json:"relay_public_addr,omitempty"`
	OSType          string `json:"os_type,omitempty"`
	Arch            string `json:"arch,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	IPv4Ready       bool   `json:"ipv4_ready,omitempty"`
	IPv6BaseReady   bool   `json:"ipv6_base_ready,omitempty"`
	IPv6MultiReady  bool   `json:"ipv6_multi_ready,omitempty"`
	IPv6MultiReason string `json:"ipv6_multi_reason,omitempty"`
}

// TunnelAuthResponse is returned by Hub after verifying signature and anti-clone checks.
type TunnelAuthResponse struct {
	OK              bool   `json:"ok"`
	Error           string `json:"error,omitempty"`
	StatusCode      int    `json:"status_code,omitempty"`
	ProtocolVersion int    `json:"protocol_version"`
	SessionEpoch    int64  `json:"session_epoch"`
	ObservedIP      string `json:"observed_ip,omitempty"`
	HubAppliedEpoch string `json:"hub_applied_epoch,omitempty"`
	HubAppliedRev   int64  `json:"hub_applied_rev"`
}

// EnrollRequest is sent by a new Node to exchange a single-use enroll token for a NodeID.
type EnrollRequest struct {
	Token          string `json:"token"`
	NodeKind       string `json:"node_kind,omitempty"` // ipv6 | vpn
	PublicKeyB64   string `json:"public_key_b64"`
	MachineID      string `json:"machine_id"`
	BootID         string `json:"boot_id"`
	IPv4Public     string `json:"ipv4_public"`
	IPv4LAN        string `json:"ipv4_lan"`
	Driver         string `json:"driver"`
	SingBoxVersion string `json:"singbox_version,omitempty"`
	Iface          string `json:"iface"`
	IPv6Base       string `json:"ipv6_base"`
	IPv6Subnet     string `json:"ipv6_subnet"`
	PrefixLen      int    `json:"prefix_len"`
	PortStart       int    `json:"port_start"`
	MaxProxies      int    `json:"max_proxies"`
	Version         string `json:"version"`
	RelayPublicAddr string `json:"relay_public_addr,omitempty"`
	OSType          string `json:"os_type,omitempty"`
	Arch            string `json:"arch,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	IPv4Ready       bool   `json:"ipv4_ready,omitempty"`
	IPv6BaseReady   bool   `json:"ipv6_base_ready,omitempty"`
	IPv6MultiReady  bool   `json:"ipv6_multi_ready,omitempty"`
	IPv6MultiReason string `json:"ipv6_multi_reason,omitempty"`
}

// EnrollResponse confirms node enrollment.
type EnrollResponse struct {
	NodeID     string `json:"node_id"`
	Name       string `json:"name"`
	PortStart  int    `json:"port_start"`
	MaxProxies int    `json:"max_proxies"`
}

// RestoreNodeRequest is sent by a rebuilt VPS to rebind a node_id with a new Ed25519 key.
type RestoreNodeRequest struct {
	NodeID       string `json:"node_id"`
	RestoreToken string `json:"restore_token"`
	PublicKeyB64 string `json:"public_key_b64"`
	MachineID    string `json:"machine_id"`
	BootID       string `json:"boot_id"`
	IPv4Public   string `json:"ipv4_public"`
	IPv6Subnet   string `json:"ipv6_subnet"`
	IPv6Base     string `json:"ipv6_base"`
	PrefixLen    int    `json:"prefix_len"`
}

// RestoreNodeResponse returns the node's quota and mirrored proxies so the rebuilt VPS can recreate them.
type RestoreNodeResponse struct {
	NodeID            string  `json:"node_id"`
	Name              string  `json:"name"`
	PortStart         int     `json:"port_start"`
	MaxProxies        int     `json:"max_proxies"`
	PreviousSubnet    string  `json:"previous_subnet"`
	RegenerateIPv6    bool    `json:"regenerate_ipv6"`
	Proxies           []Proxy `json:"proxies"`
}

// HubNode represents a managed VPS Node stored in the Central Hub DB.
type HubNode struct {
	ID              string     `json:"id"`
	NodeKind        string     `json:"node_kind"` // ipv6 | vpn
	HostID          string     `json:"host_id,omitempty"`
	Name            string     `json:"name"`
	Tags            []string   `json:"tags"`
	PublicKeyB64    string     `json:"public_key_b64,omitempty"`
	MachineID       string     `json:"machine_id"`
	BootID          string     `json:"boot_id"`
	Driver          string     `json:"driver"`
	SingBoxVersion  string     `json:"singbox_version,omitempty"`
	Iface           string     `json:"iface"`
	IPv4LAN         string     `json:"ipv4_lan"`
	IPv4Public      string     `json:"ipv4_public"`
	PendingIPv4     string     `json:"pending_ipv4,omitempty"`
	PendingIPv4Hits int        `json:"pending_ipv4_hits,omitempty"`
	IPv6Base        string     `json:"ipv6_base"`
	IPv6Subnet      string     `json:"ipv6_subnet"`
	PrefixLen       int        `json:"prefix_len"`
	PortStart       int        `json:"port_start"`
	MaxProxies      int        `json:"max_proxies"`
	ProxyCount      int        `json:"proxy_count"`
	DomainID        string     `json:"domain_id,omitempty"`
	Subdomain       string     `json:"subdomain,omitempty"`
	FQDN            string     `json:"fqdn,omitempty"`
	CFRecordID      string     `json:"cf_record_id,omitempty"`
	DBEpoch         string     `json:"db_epoch"`
	LastAppliedRev  int64      `json:"last_applied_rev"`
	SessionEpoch    int64      `json:"session_epoch"`
	Online          bool       `json:"online"`
	Revoked         bool       `json:"revoked"`
	Version         string     `json:"version"`
	ActiveConns        int64      `json:"active_conns"`
	RelayListenAddr    string     `json:"relay_listen_addr,omitempty"`
	RelayPublicAddr    string     `json:"relay_public_addr,omitempty"`
	ConnectedExitCount int        `json:"connected_exit_count,omitempty"`
	OSType             string     `json:"os_type,omitempty"`
	Arch               string     `json:"arch,omitempty"`
	IPv4Ready          bool       `json:"ipv4_ready,omitempty"`
	IPv6BaseReady      bool       `json:"ipv6_base_ready,omitempty"`
	IPv6MultiReady     bool       `json:"ipv6_multi_ready,omitempty"`
	IPv6MultiReason    string     `json:"ipv6_multi_reason,omitempty"`
	RelayConnected     bool       `json:"relay_connected,omitempty"`
	RelayTransport     string     `json:"relay_transport,omitempty"`
	RelayLatencyMs     int64      `json:"relay_latency_ms,omitempty"`
	AttachedRelayID    string     `json:"attached_relay_id,omitempty"`
	AttachedRelayName  string     `json:"attached_relay_name,omitempty"`
	ExitMaxConns       int        `json:"exit_max_conns,omitempty"`
	LastSeenAt         *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// HubMirrorProxy represents a proxy row mirrored in the Hub DB (joined with node info).
type HubMirrorProxy struct {
	ProxyID             string            `json:"proxy_id,omitempty"`
	LegacyRelayPort     int               `json:"legacy_relay_port,omitempty"`
	NodePortStart       int               `json:"node_port_start"`
	NodeMaxProxies      int               `json:"node_max_proxies"`
	NodeID        string     `json:"node_id"`
	NodeKind      string     `json:"node_kind,omitempty"`
	NodeName      string     `json:"node_name,omitempty"`
	NodeOnline    bool       `json:"node_online"`
	NodeIPv4      string     `json:"node_ipv4,omitempty"`
	NodeFQDN      string     `json:"node_fqdn,omitempty"`
	Port          int        `json:"port"`
	Backend       string     `json:"backend,omitempty"`
	Protocol      string     `json:"protocol"`
	Username      string     `json:"username"`
	Password      string     `json:"password,omitempty"`
	EgressIP      string     `json:"egress_ip"`
	EgressFamily  string     `json:"egress_family"`
	IPv4Fallback  bool       `json:"ipv4_fallback"`
	SharedBase        bool       `json:"shared_base"`
	Enabled           bool       `json:"enabled"`
	AutoRotateMin     int        `json:"auto_rotate_min"`
	IdleDisconnectMin int        `json:"idle_disconnect_min"`
	Generation        int64      `json:"generation"`
	Note              string     `json:"note,omitempty"`
	VPNLeaseID        string     `json:"vpn_lease_id,omitempty"`
	VPNProvider       string     `json:"vpn_provider,omitempty"`
	VPNLocation       string     `json:"vpn_location,omitempty"`
	VPNServerIP       string     `json:"vpn_server_ip,omitempty"`
	VPNRotateScope    string            `json:"vpn_rotate_scope,omitempty"`
	VPNRotatePool     []string          `json:"vpn_rotate_pool,omitempty"`
	VPNState          string            `json:"vpn_state,omitempty"`
	ForwardTarget     *ProxyForwardInfo `json:"forward_target,omitempty"`
	RelayExitNodeID    string           `json:"relay_exit_node_id,omitempty"`
	RelayExitNodeName  string     `json:"relay_exit_node_name,omitempty"`
	RelayExitSlotID    string     `json:"relay_exit_slot_id,omitempty"`
	RelayStrategy      string     `json:"relay_strategy,omitempty"`
	RelayPoolScope     string     `json:"relay_pool_scope,omitempty"`
	RelayExitPool      []string   `json:"relay_exit_pool,omitempty"`
	RelayTagFilter     []string   `json:"relay_tag_filter,omitempty"`
	RelayFailbackMode  string     `json:"relay_failback_mode,omitempty"`
	RelayRotateMode    string     `json:"relay_rotate_mode,omitempty"`
	ActiveExitNodeID   string     `json:"active_exit_node_id,omitempty"`
	ActiveExitNodeName string     `json:"active_exit_node_name,omitempty"`
	OnlineExitCount    int        `json:"online_exit_count,omitempty"`
	TotalExitCount     int        `json:"total_exit_count,omitempty"`
	RelayState         string     `json:"relay_state,omitempty"`
	RelayTransport     string     `json:"relay_transport,omitempty"`
	ExitIP            string     `json:"exit_ip,omitempty"`
	ExitCountry   string     `json:"exit_country,omitempty"`
	LatencyMs     int64      `json:"latency_ms,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	RetryAt       *time.Time `json:"retry_at,omitempty"`
	ActiveConns         int64      `json:"active_conns"`
	BytesIn             int64      `json:"bytes_in"`
	BytesOut            int64      `json:"bytes_out"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	BandwidthLimitBytes int64      `json:"bandwidth_limit_bytes,omitempty"`
	BandwidthUsedBytes  int64      `json:"bandwidth_used_bytes,omitempty"`
	SpeedLimitKbps      int        `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         []string   `json:"ip_whitelist,omitempty"`
	AuthMode            string     `json:"auth_mode,omitempty"`
	DisableReason       string     `json:"disable_reason,omitempty"`
	HasRotateLink       bool       `json:"has_rotate_link"`
	LastRotatedAt *time.Time `json:"last_rotated_at,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// HubDomain represents a Cloudflare DNS zone managed by the Hub.
type HubDomain struct {
	ID         string    `json:"id"`
	ZoneName   string    `json:"zone_name"`
	ZoneID     string    `json:"zone_id"`
	HasToken   bool      `json:"has_token"`
	AutoDDNS   bool      `json:"auto_ddns"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// HubAPIKey represents a scoped API key on the Hub.
type HubAPIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	NodeIDs    []string   `json:"node_ids,omitempty"`
	Tags       []string   `json:"tags,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// FleetAllocateRequest requests allocating N proxies across eligible online nodes.
type FleetAllocateRequest struct {
	Count          int      `json:"count"`
	NodeIDs        []string `json:"node_ids,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	Protocol       string   `json:"protocol,omitempty"`
	UsernamePrefix string   `json:"username_prefix,omitempty"`
	SamePassword   string   `json:"same_password,omitempty"`
	RandomPassword bool     `json:"random_password,omitempty"`
	IPv6Mode       string   `json:"ipv6_mode,omitempty"`
	IPv4Fallback   *bool    `json:"ipv4_fallback,omitempty"`
	AutoRotateMin  int      `json:"auto_rotate_min,omitempty"`
	HostMode       string   `json:"host_mode,omitempty"` // ipv4 | fqdn
	Async          bool     `json:"async,omitempty"`
}

// HubAlert records security/operational events (clone attempts, DDNS changes, etc.).
type HubAlert struct {
	ID        int64     `json:"id"`
	Severity  string    `json:"severity"` // info | warning | critical
	Category  string    `json:"category"` // clone | ddns | sync | restore | prefix | vpn
	NodeID    string    `json:"node_id,omitempty"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

// VPNAccount represents a VPN provider account or imported config stored encrypted at the Hub.
type VPNAccount struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Provider       string            `json:"provider"` // file | nordvpn
	Label          string            `json:"label"`
	MaxConcurrent  int               `json:"max_concurrent"`
	AllocatedSeats int               `json:"allocated_seats"`
	Meta           map[string]string `json:"meta,omitempty"`
	HasSecret      bool              `json:"has_secret"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// VPNAccountLease binds a static seat budget and disjoint server partition of a VPNAccount to one VPN Node (C2/C3/H1).
type VPNAccountLease struct {
	ID                string            `json:"id"`
	AccountID         string            `json:"account_id"`
	AccountName       string            `json:"account_name,omitempty"`
	Provider          string            `json:"provider"`
	NodeID            string            `json:"node_id"`
	NodeName          string            `json:"node_name,omitempty"`
	SeatBudget        int               `json:"seat_budget"`
	PartitionIndex    int               `json:"partition_index"`
	PartitionTotal    int               `json:"partition_total"`
	Rev               int64             `json:"rev"`
	Owner             string            `json:"owner"` // hub | node
	Meta              map[string]string `json:"meta,omitempty"`
	DerivedSecretJSON string            `json:"derived_secret_json,omitempty"` // sent only over yamux lease sync; omitted from UI APIs
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

// VPNLocation describes a selectable geographic server pool from a VPN provider.
type VPNLocation struct {
	Key         string   `json:"key"`
	Provider    string   `json:"provider"`
	Country     string   `json:"country"`
	CountryName string   `json:"country_name"`
	City        string   `json:"city"`
	Label       string   `json:"label"`
	ServerCount int      `json:"server_count"`
	Servers     []string `json:"servers,omitempty"`
	Virtual     bool     `json:"virtual,omitempty"`
}

// CreateVPNProxyRequest provisions one or more VPN-backed proxy ports on a VPN Node.
type CreateVPNProxyRequest struct {
	Port           int      `json:"port,omitempty"`
	Count          int      `json:"count,omitempty"`
	Protocol       string   `json:"protocol,omitempty"`
	Username       string   `json:"username,omitempty"`
	Password       string   `json:"password,omitempty"`
	LeaseID            string   `json:"lease_id,omitempty"`
	AutoWARP           bool     `json:"auto_warp,omitempty"`
	WARPEndpoint       string   `json:"warp_endpoint,omitempty"`
	LocalMicroWARP     bool     `json:"local_microwarp,omitempty"`
	MicroWARPSocksAddr string   `json:"microwarp_socks_addr,omitempty"`
	MicroWARPProtocol  string   `json:"microwarp_protocol,omitempty"`
	MicroWARPUsername  string   `json:"microwarp_username,omitempty"`
	MicroWARPPassword  string   `json:"microwarp_password,omitempty"`
	LocationKey        string   `json:"location_key,omitempty"`
	ServerIP          string   `json:"server_ip,omitempty"`
	AutoRotateMin     *int     `json:"auto_rotate_min,omitempty"`
	IdleDisconnectMin *int     `json:"idle_disconnect_min,omitempty"`
	VPNRotateScope      string     `json:"vpn_rotate_scope,omitempty"`
	VPNRotatePool       []string   `json:"vpn_rotate_pool,omitempty"`
	Note                string     `json:"note,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	BandwidthLimitBytes int64      `json:"bandwidth_limit_bytes,omitempty"`
	SpeedLimitKbps      int        `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         []string   `json:"ip_whitelist,omitempty"`
	AuthMode            string     `json:"auth_mode,omitempty"`
}

// AsyncRotateResponse is returned with HTTP 202 when rotating VPN ports asynchronously (H3).
type AsyncRotateResponse struct {
	Accepted bool   `json:"accepted"`
	Status   string `json:"status"`
	JobID    string `json:"job_id"`
	Ports    []int  `json:"ports"`
	Message  string `json:"message,omitempty"`
}

// SwitchVPNSourceRequest switches a running VPN proxy port to another VPN lease, provider, or location
// while keeping the exact same host:port, protocol, and username:password.
type SwitchVPNSourceRequest struct {
	LeaseID            string   `json:"lease_id,omitempty"`
	AutoWARP           bool     `json:"auto_warp,omitempty"`
	WARPEndpoint       string   `json:"warp_endpoint,omitempty"`
	LocalMicroWARP     bool     `json:"local_microwarp,omitempty"`
	MicroWARPSocksAddr string   `json:"microwarp_socks_addr,omitempty"`
	MicroWARPProtocol  string   `json:"microwarp_protocol,omitempty"`
	MicroWARPUsername  string   `json:"microwarp_username,omitempty"`
	MicroWARPPassword  string   `json:"microwarp_password,omitempty"`
	LocationKey        string   `json:"location_key,omitempty"`
	ServerIP           string   `json:"server_ip,omitempty"`
	VPNRotateScope     *string  `json:"vpn_rotate_scope,omitempty"`
	VPNRotatePool      []string `json:"vpn_rotate_pool,omitempty"`
	ClearForward       *bool    `json:"clear_forward,omitempty"` // default true
}

// SetProxyForwardRequest asks Hub to temporarily forward a VPN proxy port to a Fleet proxy or Custom upstream.
type SetProxyForwardRequest struct {
	Mode         string `json:"mode"` // "fleet" | "custom"
	TargetNodeID string `json:"target_node_id,omitempty"`
	TargetPort   int    `json:"target_port,omitempty"`
	Scheme       string `json:"scheme,omitempty"` // "socks5" | "http"
	Addr         string `json:"addr,omitempty"`   // "host:port"
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	Label        string `json:"label,omitempty"`
	TTLMinutes   int    `json:"ttl_minutes,omitempty"` // 0 = no expiry
}

// AgentSetForwardRequest is pushed over yamux from Hub to a VPN Node with resolved upstream credentials.
type AgentSetForwardRequest struct {
	Kind          string     `json:"kind"` // "fleet" | "custom"
	Label         string     `json:"label,omitempty"`
	TargetNodeID  string     `json:"target_node_id,omitempty"`
	TargetPort    int        `json:"target_port,omitempty"`
	Scheme        string     `json:"scheme"` // "socks5" | "http"
	Addr          string     `json:"addr"`
	Username      string     `json:"username,omitempty"`
	Password      string     `json:"password,omitempty"`
	AllowLoopback bool       `json:"allow_loopback,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

// PortForwardOverride stores the full per-port forward configuration in node.db
// (with upstream credentials encrypted via node-master.key in creds_enc).
type PortForwardOverride struct {
	Port          int        `json:"port"`
	Kind          string     `json:"kind"` // "fleet" | "custom"
	Label         string     `json:"label,omitempty"`
	TargetNodeID  string     `json:"target_node_id,omitempty"`
	TargetPort    int        `json:"target_port,omitempty"`
	Scheme        string     `json:"scheme"` // "socks5" | "http"
	Addr          string     `json:"addr"`
	Username      string     `json:"username,omitempty"`
	Password      string     `json:"password,omitempty"`
	AllowLoopback bool       `json:"allow_loopback,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// PublicInfo returns the non-secret summary mirrored to proxies/outbox/Hub.
func (o PortForwardOverride) PublicInfo() *ProxyForwardInfo {
	return &ProxyForwardInfo{
		Kind:         o.Kind,
		Label:        o.Label,
		TargetNodeID: o.TargetNodeID,
		TargetPort:   o.TargetPort,
		Scheme:       o.Scheme,
		Addr:         o.Addr,
		ExpiresAt:    o.ExpiresAt,
	}
}

// RelayAttachment links a NAT Exit Node to a public Relay Node for direct QUIC/TCP data tunneling.
type RelayAttachment struct {
	ID              string    `json:"id"`
	RelayNodeID     string    `json:"relay_node_id"`
	RelayNodeName   string    `json:"relay_node_name,omitempty"`
	RelayPublicAddr string    `json:"relay_public_addr,omitempty"`
	ExitNodeID      string    `json:"exit_node_id"`
	ExitNodeName    string    `json:"exit_node_name,omitempty"`
	ExitOnline      bool      `json:"exit_online"`
	Connected       bool      `json:"connected"`
	Transport       string    `json:"transport,omitempty"`
	LatencyMs       int64     `json:"latency_ms,omitempty"`
	ActiveConns     int64     `json:"active_conns,omitempty"`
	MaxConns        int       `json:"max_conns,omitempty"`
	Tags            []string  `json:"tags,omitempty"`
	IPv6MultiReady  bool      `json:"ipv6_multi_ready,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// RelayPeerSyncItem is pushed from Hub to Relay Node to authorize an Exit Node's Ed25519 key & routing metadata.
type RelayPeerSyncItem struct {
	ExitNodeID     string   `json:"exit_node_id"`
	PublicKeyB64   string   `json:"public_key_b64"`
	Name           string   `json:"name"`
	Tags           []string `json:"tags,omitempty"`
	IPv6MultiReady bool     `json:"ipv6_multi_ready,omitempty"`
	IPv4Public     string   `json:"ipv4_public,omitempty"`
	MaxConns       int      `json:"max_conns,omitempty"`
}

// ExitLimitsConfig pushes runtime connection limits to a NAT Exit Node.
type ExitLimitsConfig struct {
	MaxConns int `json:"max_conns"`
}

// ExitRelaySyncItem is pushed from Hub to Exit Node to configure its outbound Relay tunnel target.
type ExitRelaySyncItem struct {
	RelayNodeID    string `json:"relay_node_id"`
	RelayAddr      string `json:"relay_addr"`
	RelayPubKeyB64 string `json:"relay_pubkey_b64"`
	RelayName      string `json:"relay_name,omitempty"`
}

// ExitSlot represents a single egress IPv6/IPv4 allocation hosted on a NAT Exit Node.
type ExitSlot struct {
	SlotID        string     `json:"slot_id"`
	RelayNodeID   string     `json:"relay_node_id"`
	RelayPort     int        `json:"relay_port"`
	EgressIP      string     `json:"egress_ip"`
	EgressFamily  string     `json:"egress_family"`
	IPv4Fallback  bool       `json:"ipv4_fallback"`
	SharedBase    bool       `json:"shared_base"`
	AutoRotateMin int        `json:"auto_rotate_min"`
	Generation    int64      `json:"generation"`
	LastRotatedAt *time.Time `json:"last_rotated_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// CreateExitSlotsRequest instructs a NAT Exit Node to allocate N local egress slots (IPv6 or IPv4).
type CreateExitSlotsRequest struct {
	RelayNodeID   string `json:"relay_node_id"`
	Count         int    `json:"count"`
	EgressMode    string `json:"egress_mode,omitempty"` // "64" | "6" | "4" | "46"
	IPv6Mode      string `json:"ipv6_mode,omitempty"`   // random | sequential
	SharedBase    bool   `json:"shared_base,omitempty"`
	AutoRotateMin int    `json:"auto_rotate_min,omitempty"`
}

// CreateExitSlotsResponse returns newly allocated exit slots from an Exit Node.
type CreateExitSlotsResponse struct {
	Slots []ExitSlot `json:"slots"`
}

// CreateRelayProxyRequest provisions 1 or N proxy ports on a Relay Node routed through one or more Exit Nodes.
type CreateRelayProxyRequest struct {
	RelayNodeID       string   `json:"relay_node_id,omitempty"`
	ExitNodeID        string   `json:"exit_node_id,omitempty"`
	Port              int      `json:"port,omitempty"`
	Count             int      `json:"count,omitempty"`
	Protocol          string   `json:"protocol,omitempty"`
	UsernamePrefix    string   `json:"username_prefix,omitempty"`
	Username          string   `json:"username,omitempty"`
	Password          string   `json:"password,omitempty"`
	SamePassword      string   `json:"same_password,omitempty"`
	RandomPassword    bool     `json:"random_password,omitempty"`
	EgressMode        string   `json:"egress_mode,omitempty"` // "64" | "6" | "4" | "46"
	IPv6Mode          string   `json:"ipv6_mode,omitempty"`   // random | sequential
	SharedBase        bool     `json:"shared_base,omitempty"`
	AutoRotateMin     int      `json:"auto_rotate_min,omitempty"`
	RelayStrategy     string   `json:"relay_strategy,omitempty"`      // pinned | failover | round_robin | least_conns | lowest_latency | random
	RelayPoolScope    string   `json:"relay_pool_scope,omitempty"`    // explicit | all_attached | tag
	RelayExitPool     []string `json:"relay_exit_pool,omitempty"`     // ordered backup/pool exit node IDs
	RelayTagFilter    []string `json:"relay_tag_filter,omitempty"`    // exit tags when relay_pool_scope == tag
	RelayFailbackMode string   `json:"relay_failback_mode,omitempty"` // auto | sticky
	RelayRotateMode     string     `json:"relay_rotate_mode,omitempty"` // ipv6_then_exit | switch_exit | same_exit_only
	Note                string     `json:"note,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	BandwidthLimitBytes int64      `json:"bandwidth_limit_bytes,omitempty"`
	SpeedLimitKbps      int        `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         []string   `json:"ip_whitelist,omitempty"`
	AuthMode            string     `json:"auth_mode,omitempty"`
	Async               bool       `json:"async,omitempty"`
}

// RelayProxyBindSpec is sent from Hub to Relay Node to bind public ports (>=1024) to Exit slots & routing strategies.
type RelayProxyBindSpec struct {
	Port                int        `json:"port,omitempty"`
	Protocol            string     `json:"protocol"`
	Username            string     `json:"username"`
	Password            string     `json:"password"`
	RelayExitNodeID     string     `json:"relay_exit_node_id"`
	RelayExitSlotID     string     `json:"relay_exit_slot_id"`
	RelayStrategy       string     `json:"relay_strategy,omitempty"`
	RelayPoolScope      string     `json:"relay_pool_scope,omitempty"`
	RelayExitPool       []string   `json:"relay_exit_pool,omitempty"`
	RelayTagFilter      []string   `json:"relay_tag_filter,omitempty"`
	RelayFailbackMode   string     `json:"relay_failback_mode,omitempty"`
	RelayRotateMode     string     `json:"relay_rotate_mode,omitempty"`
	EgressIP            string     `json:"egress_ip"`
	EgressFamily        string     `json:"egress_family"`
	IPv4Fallback        bool       `json:"ipv4_fallback"`
	SharedBase          bool       `json:"shared_base"`
	AutoRotateMin       int        `json:"auto_rotate_min"`
	Generation          int64      `json:"generation"`
	Note                string     `json:"note,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	BandwidthLimitBytes int64      `json:"bandwidth_limit_bytes,omitempty"`
	SpeedLimitKbps      int        `json:"speed_limit_kbps,omitempty"`
	IPWhitelist         []string   `json:"ip_whitelist,omitempty"`
	AuthMode            string     `json:"auth_mode,omitempty"`
}

// RelaySwitchExitResult reports the outcome of switching a Relay port to the next online Exit Node in its pool.
type RelaySwitchExitResult struct {
	Port          int    `json:"port"`
	OldExitNodeID string `json:"old_exit_node_id,omitempty"`
	NewExitNodeID string `json:"new_exit_node_id,omitempty"`
	NewExitName   string `json:"new_exit_name,omitempty"`
	NewIP         string `json:"new_ip,omitempty"`
	Generation    int64  `json:"generation"`
	Error         string `json:"error,omitempty"`
}

// ExitSlotRotateRequest asks a NAT Exit Node to rotate one or more egress slots.
type ExitSlotRotateRequest struct {
	SlotIDs []string `json:"slot_ids,omitempty"`
	All     bool     `json:"all,omitempty"`
	Force   bool     `json:"force,omitempty"`
	Reason  string   `json:"reason,omitempty"`
}

// ExitSlotRotateResult reports the outcome of rotating a single Exit slot.
type ExitSlotRotateResult struct {
	SlotID     string `json:"slot_id"`
	RelayPort  int    `json:"relay_port"`
	OldIP      string `json:"old_ip"`
	NewIP      string `json:"new_ip"`
	Generation int64  `json:"generation"`
	Error      string `json:"error,omitempty"`
}

// RelayExitSlotSync updates Hub mirror & Relay metadata after an Exit slot rotates or rebinds prefix.
type RelayExitSlotSync struct {
	SlotID       string `json:"slot_id"`
	RelayNodeID  string `json:"relay_node_id"`
	RelayPort    int    `json:"relay_port"`
	EgressIP     string `json:"egress_ip"`
	EgressFamily string `json:"egress_family"`
	IPv4Fallback bool   `json:"ipv4_fallback"`
	Generation   int64  `json:"generation"`
}

// ExitInstaller represents a reusable (multi-machine) MeshCentral-style Windows 1-click .exe installer profile.
type ExitInstaller struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	NamePrefix     string     `json:"name_prefix,omitempty"`
	RelayNodeID    string     `json:"relay_node_id,omitempty"`
	RelayNodeName  string     `json:"relay_node_name,omitempty"`
	RelayTransport string     `json:"relay_transport"` // auto | quic | tcp
	InstallMode    string     `json:"install_mode"`    // auto | service | portable
	Tags           []string   `json:"tags"`
	MaxUses        int        `json:"max_uses"` // 0 = unlimited
	UsedCount      int        `json:"used_count"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	Revoked        bool       `json:"revoked"`
	PublicDownload bool       `json:"public_download"`
	DownloadURL    string     `json:"download_url,omitempty"`
	ShareToken     string     `json:"-"` // decrypted in memory only to assemble DownloadURL
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// CreateExitInstallerRequest creates a reusable Windows 1-click NAT Exit installer profile.
type CreateExitInstallerRequest struct {
	Name           string   `json:"name"`
	NamePrefix     string   `json:"name_prefix,omitempty"`
	RelayNodeID    string   `json:"relay_node_id,omitempty"`
	RelayTransport string   `json:"relay_transport,omitempty"` // auto | quic | tcp
	InstallMode    string   `json:"install_mode,omitempty"`    // auto | service | portable
	Tags           []string `json:"tags,omitempty"`
	MaxUses        int      `json:"max_uses,omitempty"`       // 0 = unlimited
	ExpiresHours   int      `json:"expires_hours,omitempty"`   // 0 = never expires
	PublicDownload *bool    `json:"public_download,omitempty"` // default true
}

// HubJob tracks a queued/running/completed chunked async bulk operation on the Central Hub.
type HubJob struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	NodeID       string     `json:"node_id,omitempty"`
	TargetNodeID string     `json:"target_node_id,omitempty"` // e.g. Exit Node ID for Relay jobs
	Status       string     `json:"status"`                   // queued | running | completed | partial | failed | cancelled
	Total        int        `json:"total"`
	Done         int        `json:"done"`
	Succeeded    int        `json:"succeeded"`
	Failed       int        `json:"failed"`
	Message      string     `json:"message,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

// AsyncJobResponse is returned with HTTP 202 Accepted when a bulk operation is enqueued on Hub.
type AsyncJobResponse struct {
	Accepted bool    `json:"accepted"`
	JobID    string  `json:"job_id"`
	Status   string  `json:"status"`
	Total    int     `json:"total"`
	Message  string  `json:"message,omitempty"`
	Job      *HubJob `json:"job,omitempty"`
}

// ExitUpdateInfo is returned by Central Hub over the authenticated yamux tunnel (GET /_tunnel/exit/update-info).
type ExitUpdateInfo struct {
	TargetVersion     string `json:"target_version"`
	SHA256            string `json:"sha256,omitempty"`
	Size              int64  `json:"size,omitempty"`
	AutoUpdateEnabled bool   `json:"auto_update_enabled"`
	AutoUpdateIdleOnly bool  `json:"auto_update_idle_only"`
}

// ExitUpdateTriggerRequest instructs a Windows NAT Exit Node to download, verify, and apply a new binary.
type ExitUpdateTriggerRequest struct {
	TargetVersion  string `json:"target_version,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	Force          bool   `json:"force,omitempty"`
	CheckOnly      bool   `json:"check_only,omitempty"`
}

// ExitUpdateTriggerResponse reports whether an Exit Node accepted a self-update or is already up to date.
type ExitUpdateTriggerResponse struct {
	Accepted       bool   `json:"accepted"`
	AlreadyLatest  bool   `json:"already_latest,omitempty"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	Mode           string `json:"mode,omitempty"` // service | portable | mock
	Message        string `json:"message,omitempty"`
}

// ExitUpdateReport is pushed by an Exit Node over yamux after a rollback or update failure.
type ExitUpdateReport struct {
	Status        string `json:"status"` // rolled_back | failed | succeeded
	FromVersion   string `json:"from_version"`
	TargetVersion string `json:"target_version"`
	Error         string `json:"error,omitempty"`
}

// FleetUpdateStatus summarizes current Hub target version, auto-update settings, and outdated node counts.
type FleetUpdateStatus struct {
	HubVersion             string `json:"hub_version"`
	WindowsExitTarget      string `json:"windows_exit_target"`
	AutoUpdateWindowsExit  bool   `json:"auto_update_windows_exit"`
	AutoUpdateIdleOnly     bool   `json:"auto_update_idle_only"`
	OutdatedWindowsExits   int    `json:"outdated_windows_exits"`
	OutdatedLinuxNodes     int    `json:"outdated_linux_nodes"`
}

// LiveLogEntry is a single redacted structured log line captured in a node or Hub ring buffer (Plan 013).
type LiveLogEntry struct {
	Seq   uint64    `json:"seq"`
	Time  time.Time `json:"time"`
	Level string    `json:"level"`
	Msg   string    `json:"msg"`
	Line  string    `json:"line"`
}

// LiveLogsResponse returns incremental log lines after since_seq for Live Log Viewer.
type LiveLogsResponse struct {
	Entries    []LiveLogEntry `json:"entries"`
	NextSeq    uint64         `json:"next_seq"`
	Dropped    uint64         `json:"dropped"`
	BufferSize int            `json:"buffer_size"`
}

// BackupSettings configures scheduled Hub SQLite hot backups (local rotation, Telegram, S3/R2).
type BackupSettings struct {
	Enabled         bool   `json:"backup_enabled"`
	IntervalHours   int    `json:"backup_interval_hours"`
	RetentionCount  int    `json:"backup_retention_count"`
	SendTelegram    bool   `json:"backup_send_telegram"`
	EncryptExternal bool   `json:"backup_encrypt_external"`
	S3Enabled       bool   `json:"backup_s3_enabled"`
	S3Endpoint      string `json:"backup_s3_endpoint"`
	S3Bucket        string `json:"backup_s3_bucket"`
	S3Region        string `json:"backup_s3_region"`
	S3Prefix        string `json:"backup_s3_prefix"`
	S3HasAccessKey  bool   `json:"backup_s3_has_access_key"`
	S3HasSecretKey  bool   `json:"backup_s3_has_secret_key"`
}

// BackupFileInfo describes a local backup archive stored in <DataDir>/backups/.
type BackupFileInfo struct {
	Filename  string    `json:"filename"`
	SizeBytes int64     `json:"size_bytes"`
	Encrypted bool      `json:"encrypted"`
	CreatedAt time.Time `json:"created_at"`
}

// BackupStatusResponse reports current backup history and last scheduled/manual run result.
type BackupStatusResponse struct {
	Settings    BackupSettings   `json:"settings"`
	LastRunAt   *time.Time       `json:"last_run_at,omitempty"`
	LastStatus  string           `json:"last_status,omitempty"` // ok | partial | failed
	LastFile    string           `json:"last_file,omitempty"`
	LastSize    int64            `json:"last_size,omitempty"`
	LastError   string           `json:"last_error,omitempty"`
	Files       []BackupFileInfo `json:"files"`
}
