export interface HubNode {
  id: string;
  node_kind?: 'ipv6' | 'vpn' | 'relay' | 'exit';
  host_id?: string;
  name: string;
  tags: string[];
  machine_id: string;
  boot_id: string;
  driver: string;
  singbox_version?: string;
  iface: string;
  ipv4_lan: string;
  ipv4_public: string;
  ipv6_base: string;
  ipv6_subnet: string;
  prefix_len: number;
  port_start: number;
  max_proxies: number;
  proxy_count: number;
  domain_id?: string;
  subdomain?: string;
  fqdn?: string;
  db_epoch: string;
  last_applied_rev: number;
  online: boolean;
  revoked: boolean;
  version: string;
  active_conns: number;
  relay_listen_addr?: string;
  relay_public_addr?: string;
  connected_exit_count?: number;
  os_type?: string;
  arch?: string;
  ipv4_ready?: boolean;
  ipv6_base_ready?: boolean;
  ipv6_multi_ready?: boolean;
  ipv6_multi_reason?: string;
  relay_connected?: boolean;
  relay_transport?: string;
  relay_latency_ms?: number;
  attached_relay_id?: string;
  attached_relay_name?: string;
  exit_max_conns?: number;
  last_seen_at?: string;
  created_at: string;
}

export interface ProxyForwardInfo {
  kind: 'fleet' | 'custom' | string;
  label?: string;
  target_node_id?: string;
  target_port?: number;
  scheme: 'socks5' | 'http' | string;
  addr?: string;
  expires_at?: string;
}

export interface HubMirrorProxy {
  proxy_id?: string;
  node_port_start: number;
  node_max_proxies: number;
  node_id: string;
  node_kind?: 'ipv6' | 'vpn' | 'relay' | 'exit';
  node_name?: string;
  node_online: boolean;
  node_ipv4?: string;
  node_fqdn?: string;
  port: number;
  backend?: 'native' | 'vpn' | 'relay';
  protocol: string;
  username: string;
  password?: string;
  egress_ip: string;
  egress_family: string;
  ipv4_fallback: boolean;
  shared_base: boolean;
  enabled: boolean;
  auto_rotate_min: number;
  idle_disconnect_min?: number;
  generation: number;
  note?: string;
  vpn_lease_id?: string;
  vpn_provider?: string;
  vpn_location?: string;
  vpn_server_ip?: string;
  vpn_rotate_scope?: 'same_location' | 'same_country' | 'any_geo' | 'pool' | string;
  vpn_rotate_pool?: string[];
  vpn_state?: string;
  forward_target?: ProxyForwardInfo;
  relay_exit_node_id?: string;
  relay_exit_node_name?: string;
  relay_exit_slot_id?: string;
  relay_strategy?: 'pinned' | 'failover' | 'round_robin' | 'least_conns' | 'lowest_latency' | 'random' | string;
  relay_pool_scope?: 'explicit' | 'all_attached' | 'tag' | string;
  relay_exit_pool?: string[];
  relay_tag_filter?: string[];
  relay_failback_mode?: 'auto' | 'sticky' | string;
  relay_rotate_mode?: 'ipv6_then_exit' | 'switch_exit' | 'same_exit_only' | string;
  active_exit_node_id?: string;
  active_exit_node_name?: string;
  online_exit_count?: number;
  total_exit_count?: number;
  relay_state?: string;
  relay_transport?: string;
  exit_ip?: string;
  exit_country?: string;
  latency_ms?: number;
  last_error?: string;
  retry_at?: string;
  active_conns: number;
  bytes_in: number;
  bytes_out: number;
  expires_at?: string;
  bandwidth_limit_bytes?: number;
  bandwidth_used_bytes?: number;
  speed_limit_kbps?: number;
  ip_whitelist?: string[];
  auth_mode?: 'userpass' | 'whitelist_only' | 'whitelist_and_pass' | 'whitelist_or_pass' | string;
  disable_reason?: 'expired' | 'quota_exceeded' | string;
  has_rotate_link: boolean;
  last_rotated_at?: string;
  updated_at: string;
}

export interface HubDomain {
  id: string;
  zone_name: string;
  zone_id: string;
  has_token: boolean;
  auto_ddns: boolean;
  created_at: string;
}

export interface HubAPIKey {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  node_ids?: string[];
  tags?: string[];
  last_used_at?: string;
  created_at: string;
}

export interface HubAlert {
  id: number;
  severity: string;
  category: string;
  node_id?: string;
  message: string;
  created_at: string;
}

export interface NodeDefaults {
  default_auto_rotate_min: number;
  default_vpn_rotate_scope?: 'same_location' | 'same_country' | 'any_geo' | string;
  default_idle_disconnect_min: number;
  apply_to_existing?: boolean;
}

export interface OverviewData {
  total_nodes: number;
  online_nodes: number;
  total_proxies: number;
  total_quota: number;
  active_conns: number;
  public_api_url: string;
  alerts: HubAlert[];
  version: string;
}

export interface ProxyCheckResult {
  port: number;
  expected_egress_ip: string;
  observed_egress_ip?: string;
  egress_ok: boolean;
  egress_latency_ms: number;
  egress_error?: string;
  reachable_from_hub?: boolean;
  reach_error?: string;
  reach_latency_ms?: number;
}

export interface RotationLog {
  id: number;
  port: number;
  old_ip: string;
  new_ip: string;
  reason: string;
  created_at: string;
}

export interface VPNAccount {
  id: string;
  name: string;
  provider: 'file' | 'nordvpn' | 'hma' | string;
  label: string;
  max_concurrent: number;
  allocated_seats: number;
  meta?: Record<string, string>;
  has_secret: boolean;
  created_at: string;
  updated_at: string;
}

export interface VPNAccountLease {
  id: string;
  account_id: string;
  account_name?: string;
  provider: string;
  node_id: string;
  node_name?: string;
  seat_budget: number;
  partition_index: number;
  partition_total: number;
  rev: number;
  owner: string;
  meta?: Record<string, string>;
  created_at: string;
  updated_at: string;
}

export interface VPNLocation {
  key: string;
  provider: string;
  country: string;
  country_name: string;
  city: string;
  label: string;
  server_count: number;
  servers?: string[];
  virtual?: boolean;
}

export interface AsyncRotateResponse {
  accepted: boolean;
  status: string;
  job_id: string;
  ports: number[];
  message?: string;
}

export interface RelayAttachment {
  id: string;
  relay_node_id: string;
  relay_node_name?: string;
  relay_public_addr?: string;
  exit_node_id: string;
  exit_node_name?: string;
  exit_online: boolean;
  connected: boolean;
  transport?: string;
  latency_ms?: number;
  active_conns?: number;
  max_conns?: number;
  tags?: string[];
  ipv6_multi_ready?: boolean;
  created_at: string;
}

export interface ExitCapabilities {
  os: string;
  arch: string;
  driver_mode: string;
  iface: string;
  ipv4_ready: boolean;
  ipv6_base_ready: boolean;
  ipv6_multi_ready: boolean;
  ipv6_multi_reason?: string;
  ipv6_base?: string;
  ipv6_subnet?: string;
}

export interface ExitInstaller {
  id: string;
  name: string;
  name_prefix?: string;
  relay_node_id?: string;
  relay_node_name?: string;
  tags: string[];
  relay_transport: 'auto' | 'quic' | 'tcp' | string;
  install_mode: 'auto' | 'service' | 'portable' | string;
  max_uses: number;
  used_count: number;
  expires_at?: string;
  revoked: boolean;
  public_download?: boolean;
  download_url?: string;
  created_at: string;
}

export type HubJobStatus = 'queued' | 'running' | 'completed' | 'partial' | 'failed' | 'cancelled';

export interface HubJob {
  id: string;
  kind: string;
  node_id?: string;
  target_node_id?: string;
  status: HubJobStatus;
  total: number;
  done: number;
  succeeded: number;
  failed: number;
  message?: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
  finished_at?: string;
}

export interface AsyncJobResponse {
  accepted: boolean;
  job_id: string;
  status: string;
  total: number;
  message?: string;
  job?: HubJob;
}

export interface FleetUpdateStatus {
  hub_version: string;
  windows_exit_target: string;
  auto_update_windows_exit: boolean;
  auto_update_idle_only: boolean;
  outdated_windows_exits: number;
  outdated_linux_nodes: number;
}

export interface LiveLogEntry {
  seq: number;
  time: string;
  level: string;
  msg: string;
  line: string;
}

export interface LiveLogsResponse {
  entries: LiveLogEntry[];
  next_seq: number;
  dropped: number;
  buffer_size: number;
}

export interface BackupSettings {
  backup_enabled: boolean;
  backup_interval_hours: number;
  backup_retention_count: number;
  backup_send_telegram: boolean;
  backup_encrypt_external: boolean;
  backup_s3_enabled: boolean;
  backup_s3_endpoint: string;
  backup_s3_bucket: string;
  backup_s3_region: string;
  backup_s3_prefix: string;
  backup_s3_has_access_key: boolean;
  backup_s3_has_secret_key: boolean;
}

export interface BackupFileInfo {
  filename: string;
  size_bytes: number;
  encrypted: boolean;
  created_at: string;
}

export interface BackupStatusResponse {
  settings: BackupSettings;
  last_run_at?: string;
  last_status?: 'ok' | 'partial' | 'failed' | string;
  last_file?: string;
  last_size?: number;
  last_error?: string;
  files: BackupFileInfo[];
}
