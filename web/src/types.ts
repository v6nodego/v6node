export interface HubNode {
  id: string;
  name: string;
  tags: string[];
  machine_id: string;
  boot_id: string;
  driver: string;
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
  last_seen_at?: string;
  created_at: string;
}

export interface HubMirrorProxy {
  node_id: string;
  node_name?: string;
  node_online: boolean;
  node_ipv4?: string;
  node_fqdn?: string;
  port: number;
  protocol: string;
  username: string;
  password?: string;
  egress_ip: string;
  egress_family: string;
  ipv4_fallback: boolean;
  shared_base: boolean;
  enabled: boolean;
  auto_rotate_min: number;
  generation: number;
  note?: string;
  active_conns: number;
  bytes_in: number;
  bytes_out: number;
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
