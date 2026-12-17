import React, { useEffect, useState } from 'react';
import {
  Server,
  Network,
  Activity,
  AlertTriangle,
  Plus,
  RefreshCw,
  Copy,
  Check,
  ChevronRight,
  BookOpen,
  MonitorDown,
  ArrowUpCircle,
} from 'lucide-react';
import { apiFetch } from '../api';
import { AsyncJobResponse, FleetUpdateStatus, HubNode, OverviewData } from '../types';
import { isOutdatedVer, normalizeVer } from '../semver';
import { ExitInstallersModal } from './ExitInstallersModal';
import { JobProgressBanner } from './JobProgressBanner';
import { Toast } from './Toast';

interface Props {
  onSelectNode: (nodeId: string) => void;
}

export const DashboardView: React.FC<Props> = ({ onSelectNode }) => {
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [nodes, setNodes] = useState<HubNode[]>([]);
  const [updateStatus, setUpdateStatus] = useState<FleetUpdateStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [rollingBusy, setRollingBusy] = useState(false);
  const [jobRefreshKey, setJobRefreshKey] = useState(0);
  const [toastMsg, setToastMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [showEnroll, setShowEnroll] = useState(false);
  const [showExitInstallers, setShowExitInstallers] = useState(false);
  const [showGuide, setShowGuide] = useState(false);

  // Enroll form state
  const [newName, setNewName] = useState('');
  const [newKind, setNewKind] = useState<'ipv6' | 'vpn' | 'relay' | 'exit'>('ipv6');
  const [newRelayNodeId, setNewRelayNodeId] = useState('');
  const [newTags, setNewTags] = useState('');
  const [newPortStart, setNewPortStart] = useState(60000);
  const [newMaxProxies, setNewMaxProxies] = useState(1000);
  const [enrollResult, setEnrollResult] = useState<{
    token: string;
    one_liner: string;
    windows_one_liner?: string;
    expires_at: string;
  } | null>(null);
  const [enrollErr, setEnrollErr] = useState('');
  const [copied, setCopied] = useState(false);

  const notify = (type: 'ok' | 'err', text: string) => {
    setToastMsg({ type, text });
    window.setTimeout(() => setToastMsg((cur) => (cur?.text === text ? null : cur)), 4000);
  };

  const loadData = async () => {
    setLoading(true);
    try {
      const [ov, nd, up] = await Promise.all([
        apiFetch<OverviewData>('/api/v1/overview'),
        apiFetch<HubNode[]>('/api/v1/nodes'),
        apiFetch<FleetUpdateStatus>('/api/v1/updates/status').catch(() => null),
      ]);
      setOverview(ov);
      setNodes(nd);
      if (up) setUpdateStatus(up);
    } finally {
      setLoading(false);
    }
  };

  const handleRollingUpdateExits = async () => {
    if (!updateStatus || updateStatus.outdated_windows_exits <= 0) return;
    if (
      !confirm(
        `Cập nhật cuốn chiếu ${updateStatus.outdated_windows_exits} máy Windows NAT Exit online lên v${updateStatus.windows_exit_target}?\n\nHệ thống sẽ cập nhật từng đợt 3 máy (ưu tiên máy đang rảnh trước), tải binary trực tiếp từ cache Hub và tự động rollback nếu gặp lỗi.`
      )
    ) {
      return;
    }
    setRollingBusy(true);
    try {
      const res = await apiFetch<Partial<AsyncJobResponse>>('/api/v1/fleet/update-exits', {
        method: 'POST',
        body: { batch_size: 3 },
      });
      setJobRefreshKey((k) => k + 1);
      notify('ok', res?.message || `Đã xếp hàng cập nhật cuốn chiếu lên v${updateStatus.windows_exit_target}!`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Không khởi chạy được cập nhật cuốn chiếu');
    } finally {
      setRollingBusy(false);
    }
  };

  useEffect(() => {
    void loadData();
    const t = setInterval(() => void loadData(), 15000);
    return () => clearInterval(t);
  }, []);

  const suggestSafeVPNPortStart = (quota: number): number => {
    const overlaps = (start: number) => {
      const end = start + quota - 1;
      if (start < 1024 || end > 65535) return true;
      return nodes.some((n) => {
        const ns = n.port_start;
        const ne = n.port_start + n.max_proxies - 1;
        return start <= ne && end >= ns;
      });
    };
    const candidates = [61000, 62000, 63000, 64000, 50000, 51000, 40000];
    for (const n of nodes) {
      candidates.push(n.port_start + n.max_proxies);
    }
    for (const c of candidates) {
      if (!overlaps(c)) return c;
    }
    return 61000;
  };

  const relayNodes = nodes.filter((n) => n.node_kind === 'relay');

  const overlappingNodes = newKind === 'exit'
    ? []
    : nodes.filter((n) => {
        if (n.node_kind === 'exit' || n.port_start < 1024) return false;
        const end = newPortStart + newMaxProxies - 1;
        const ns = n.port_start;
        const ne = n.port_start + n.max_proxies - 1;
        return newPortStart <= ne && end >= ns;
      });

  const handleCreateEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    setEnrollErr('');
    try {
      const res = await apiFetch<{ token: string; one_liner: string; windows_one_liner?: string; expires_at: string }>('/api/v1/nodes/enroll-token', {
        method: 'POST',
        body: {
          name: newName.trim(),
          node_kind: newKind,
          relay_node_id: newKind === 'exit' ? newRelayNodeId : undefined,
          tags: newTags.split(',').map((s) => s.trim()).filter(Boolean),
          port_start: newKind === 'exit' ? 0 : Number(newPortStart),
          max_proxies: newKind === 'exit' ? 500 : Number(newMaxProxies),
        },
      });
      setEnrollResult(res);
    } catch (err) {
      setEnrollErr(err instanceof Error ? err.message : 'Tạo token thất bại');
    }
  };

  const copyText = (txt: string) => {
    void navigator.clipboard.writeText(txt);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Tổng quan Fleet</h2>
          <p className="text-sm text-slate-400">Trạng thái kết nối WSS+yamux, hạn mức port và cảnh báo thời gian thực</p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setShowGuide((v) => !v)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3.5 py-2 text-sm text-slate-200 transition cursor-pointer"
          >
            <BookOpen className="h-4 w-4 text-sky-400" />
            Hướng dẫn cài Node
          </button>
          <button
            onClick={() => void loadData()}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3.5 py-2 text-sm text-slate-200 transition cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            Làm mới
          </button>
          <button
            onClick={() => setShowExitInstallers(true)}
            className="inline-flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 px-3.5 py-2 text-sm font-medium text-amber-200 transition cursor-pointer"
          >
            <MonitorDown className="h-4 w-4 text-amber-300" />
            Bộ cài Windows (.exe)
          </button>
          <button
            onClick={() => {
              setEnrollResult(null);
              setEnrollErr('');
              setShowEnroll(true);
            }}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-sm font-semibold text-white transition cursor-pointer"
          >
            <Plus className="h-4 w-4" />
            Thêm VPS Node
          </button>
        </div>
      </div>

      <Toast message={toastMsg} onClose={() => setToastMsg(null)} />

      <JobProgressBanner
        kindFilter="exit_rolling_update"
        refreshSignal={jobRefreshKey}
        onProgress={() => void loadData()}
        onNotify={notify}
      />

      {updateStatus && updateStatus.outdated_windows_exits > 0 && (
        <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-xs text-amber-100">
            <ArrowUpCircle className="h-4 w-4 text-amber-300 shrink-0" />
            <span>
              Có <strong className="text-white">{updateStatus.outdated_windows_exits} máy Windows NAT Exit</strong> đang ở phiên bản cũ (mới nhất:{' '}
              <code className="font-mono text-amber-200">v{updateStatus.windows_exit_target}</code>). Hỗ trợ cập nhật từ xa 0-UAC có tự động rollback.
            </span>
          </div>
          <button
            type="button"
            disabled={rollingBusy}
            onClick={() => void handleRollingUpdateExits()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 px-3 py-1.5 text-xs font-semibold text-slate-950 cursor-pointer"
          >
            <ArrowUpCircle className="h-3.5 w-3.5" />
            {rollingBusy ? 'Đang gửi lệnh...' : `Cập nhật cuốn chiếu (${updateStatus.outdated_windows_exits} máy)`}
          </button>
        </div>
      )}

      {/* Quick Install & Upgrade Guide */}
      {showGuide && (
        <div className="rounded-xl border border-sky-500/30 bg-slate-900/90 p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <BookOpen className="h-4 w-4 text-sky-400" />
              <span>Hướng dẫn Cài đặt & Nâng cấp VPS Node (IPv6 & VPN Geo-IPv4)</span>
            </div>
            <button
              onClick={() => setShowGuide(false)}
              className="rounded border border-slate-700 px-2 py-1 text-slate-400 hover:text-white cursor-pointer"
            >
              Ẩn
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 space-y-2">
              <div className="font-semibold text-violet-300">1. Cài thêm VPN Geo-IPv4 lên VPS đang chạy sẵn v6node (hoặc VPS chỉ có IPv4)</div>
              <p className="text-slate-400 leading-relaxed">
                Nhấn <strong className="text-white">Thêm VPS Node → chọn VPN Geo-IPv4 (v6node-vpn)</strong> để tạo lệnh 1-liner (<code>VPN_ONLY=1</code>). Chạy trực tiếp trên VPS đang có sẵn <code>v6node.service</code>:
              </p>
              <ul className="list-disc pl-4 space-y-1 text-slate-300">
                <li>Tự tải & xác thực SHA-256 <code>sing-box 1.14.2</code>, tạo service độc lập <code>v6node-vpn.service</code> (0 capability, dải port <code>61000+</code>).</li>
                <li>Cập nhật binary nguyên tử (<code>mv -f</code>), <strong>không làm rớt hay thay đổi</strong> các proxy IPv6 đang chạy.</li>
                <li>Sau khi node online, vào mục <strong className="text-white">Tài khoản VPN → Cấp Lease</strong> cho VPN Node đó để bắt đầu tạo proxy HMA / NordVPN / ExpressVPN / ZoogVPN / Surfshark / File.</li>
              </ul>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 space-y-2.5">
              <div className="font-semibold text-emerald-300">2. Lệnh nâng cấp & kiểm tra nhanh trên VPS Linux</div>
              <div className="space-y-1.5">
                <div className="text-slate-400">Nâng cấp binary mới nhất cho cả IPv6 & VPN (tự verify SHA-256, giữ nguyên proxy/quota):</div>
                <div className="flex items-center gap-2">
                  <code className="flex-1 rounded bg-slate-900 border border-slate-800 px-2.5 py-1.5 text-emerald-300 font-mono">
                    sudo v6node update
                  </code>
                  <button
                    onClick={() => copyText('sudo v6node update')}
                    className="rounded border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800 cursor-pointer"
                    title="Copy lệnh update"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
              <div className="space-y-1">
                <div className="text-slate-400">Xem trạng thái & log từng service:</div>
                <pre className="rounded bg-slate-900 border border-slate-800 p-2 text-[11px] text-sky-300 overflow-x-auto">{`# IPv6 Node (v6node.service):
v6node status
journalctl -u v6node -f

# VPN Node (v6node-vpn.service):
V6NODE_SOCKET=/run/v6node-vpn/agent.sock v6node status
journalctl -u v6node-vpn -f`}</pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            <span>VPS Nodes</span>
            <Server className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-white">{overview?.online_nodes ?? 0}</span>
            <span className="text-sm text-slate-400">/ {overview?.total_nodes ?? 0} online</span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            <span>Proxy đã cấp / Quota</span>
            <Network className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-white">{overview?.total_proxies ?? 0}</span>
            <span className="text-sm text-slate-400">/ {overview?.total_quota ?? 0}</span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            <span>Kết nối đang mở</span>
            <Activity className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2">
            <span className="text-3xl font-bold text-white">{overview?.active_conns ?? 0}</span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            <span>Cảnh báo gần đây</span>
            <AlertTriangle className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2">
            <span className="text-3xl font-bold text-white">{overview?.alerts?.length ?? 0}</span>
          </div>
        </div>
      </div>

      {/* Nodes Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3.5 flex items-center justify-between">
          <h3 className="font-semibold text-white">Danh sách VPS Node</h3>
          <span className="text-xs text-slate-400">{nodes.length} node</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/60 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Node</th>
                <th className="px-4 py-3">Trạng thái</th>
                <th className="px-4 py-3">IPv4 / Subdomain</th>
                <th className="px-4 py-3">IPv6 Subnet & Driver</th>
                <th className="px-4 py-3">Quota</th>
                <th className="px-4 py-3">Conns</th>
                <th className="px-4 py-3">Sync Rev</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {nodes.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-400">
                    Chưa có VPS Node nào được ghi danh. Nhấn <strong>Thêm VPS Node</strong> để tạo lệnh cài 1-liner.
                  </td>
                </tr>
              ) : (
                (() => {
                  // Group sibling IPv6 & VPN nodes running on the SAME VPS.
                  // Include ipv4_public alongside host_id because many VPS templates share the same /etc/machine-id across distinct VPS instances.
                  const hostGroupKey = (n: HubNode) => {
                    const hid = n.host_id || n.machine_id || '';
                    const ip = (n.ipv4_public || '').trim();
                    if (ip && hid) return `${hid}@${ip}`;
                    return ip || hid;
                  };
                  const byHost = new Map<string, HubNode[]>();
                  for (const n of nodes) {
                    const gk = hostGroupKey(n);
                    if (gk) {
                      const arr = byHost.get(gk) || [];
                      arr.push(n);
                      byHost.set(gk, arr);
                    }
                  }
                  const groupLabel = (gk: string) => {
                    const members = byHost.get(gk) || [];
                    const primary = members.find((m) => m.node_kind !== 'vpn') || members[0];
                    return primary ? primary.name : gk;
                  };
                  const ordered = [...nodes].sort((a, b) => {
                    const ga = hostGroupKey(a) || a.id;
                    const gb = hostGroupKey(b) || b.id;
                    if (ga !== gb) {
                      const cmp = groupLabel(ga).localeCompare(groupLabel(gb));
                      if (cmp !== 0) return cmp;
                      return ga.localeCompare(gb);
                    }
                    const ka = a.node_kind === 'vpn' ? 1 : 0;
                    const kb = b.node_kind === 'vpn' ? 1 : 0;
                    if (ka !== kb) return ka - kb;
                    return a.name.localeCompare(b.name);
                  });
                  return ordered.map((n) => {
                    const pct = n.max_proxies > 0 ? Math.min(100, Math.round((n.proxy_count / n.max_proxies) * 100)) : 0;
                    const gk = hostGroupKey(n);
                    const siblings = gk ? (byHost.get(gk) || []).filter((s) => s.id !== n.id) : [];
                    return (
                      <tr
                        key={n.id}
                        onClick={() => onSelectNode(n.id)}
                        className="hover:bg-slate-800/40 cursor-pointer transition"
                      >
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-medium text-white">{n.name}</span>
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                                n.node_kind === 'vpn'
                                  ? 'bg-violet-500/15 text-violet-300 border border-violet-500/30'
                                  : n.node_kind === 'relay'
                                  ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30'
                                  : n.node_kind === 'exit'
                                  ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                                  : 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                              }`}
                            >
                              {n.node_kind === 'vpn'
                                ? 'VPN'
                                : n.node_kind === 'relay'
                                ? 'RELAY'
                                : n.node_kind === 'exit'
                                ? `EXIT · ${(n.os_type || 'nat').toUpperCase()}`
                                : 'IPv6'}
                            </span>
                            {siblings.length > 0 && (
                              <span
                                title={`Chạy chung VPS (${n.ipv4_public || gk}) với: ${siblings.map((s) => s.name).join(', ')}`}
                                className="rounded bg-slate-800/90 border border-slate-700 px-1.5 py-0.5 text-[10px] text-emerald-300"
                              >
                                Cùng VPS: {siblings.map((s) => s.name).join(', ')}
                              </span>
                            )}
                            {updateStatus && isOutdatedVer(n.version, updateStatus.hub_version) && (
                              <span
                                title={`Phiên bản cũ (${n.version || 'unknown'}) — Hub hiện tại v${updateStatus.hub_version}`}
                                className="rounded bg-amber-500/15 border border-amber-500/35 px-1.5 py-0.5 text-[10px] font-mono text-amber-300"
                              >
                                v{normalizeVer(n.version) || '?'} → v{updateStatus.hub_version}
                              </span>
                            )}
                          </div>
                        <div className="text-xs text-slate-500 font-mono">{n.id}</div>
                        {n.tags?.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {n.tags.map((t) => (
                              <span key={t} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                                {t}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {n.revoked ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 px-2.5 py-0.5 text-xs font-medium text-rose-300 border border-rose-500/30">
                            Đã thu hồi
                          </span>
                        ) : n.online ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-300 border border-emerald-500/30">
                            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                            Online
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-slate-700/50 px-2.5 py-0.5 text-xs font-medium text-slate-400">
                            <span className="h-1.5 w-1.5 rounded-full bg-slate-500" />
                            Offline
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">
                        <div className="text-slate-200">{n.ipv4_public || '—'}</div>
                        {n.fqdn && <div className="text-emerald-400">{n.fqdn}</div>}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">
                        {n.node_kind === 'vpn' ? (
                          <>
                            <div className="text-violet-300">Geo-IPv4 (userspace)</div>
                            <span className="inline-block mt-0.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-violet-300">
                              sing-box {n.singbox_version || '1.14.x'}
                            </span>
                          </>
                        ) : n.node_kind === 'relay' ? (
                          <>
                            <div className="text-teal-300">{n.relay_public_addr || ':8443'}</div>
                            <span className="inline-block mt-0.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-teal-300">
                              QUIC/TCP · {n.connected_exit_count ?? 0} Exit nối
                            </span>
                          </>
                        ) : n.node_kind === 'exit' ? (
                          <>
                            <div className={n.ipv6_multi_ready ? 'text-emerald-300' : 'text-amber-300'}>
                              {n.ipv6_multi_ready ? `Đa IPv6 ✓ (${n.ipv6_subnet || '/64'})` : 'IPv4 Only'}
                            </div>
                            <div className="mt-0.5 flex flex-wrap gap-1">
                              <span
                                className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${
                                  n.relay_connected
                                    ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30'
                                    : 'bg-slate-800 text-slate-400'
                                }`}
                              >
                                {n.relay_connected
                                  ? `${n.relay_transport || 'tunnel'}${n.relay_latency_ms ? ' · ' + n.relay_latency_ms + 'ms' : ''}`
                                  : n.attached_relay_name
                                  ? `Chờ ${n.attached_relay_name}`
                                  : 'Chưa gắn Relay'}
                              </span>
                            </div>
                          </>
                        ) : n.driver === 'ipv4-only' || !n.ipv6_subnet ? (
                          <>
                            <div className="text-amber-300">Chờ IPv6 (đang chạy IPv4)</div>
                            <span className="inline-block mt-0.5 rounded bg-amber-500/15 border border-amber-500/30 px-1.5 py-0.5 text-[10px] text-amber-300 uppercase">
                              {n.driver || 'ipv4-only'}
                            </span>
                          </>
                        ) : (
                          <>
                            <div className="text-slate-200">{n.ipv6_subnet || '—'}</div>
                            <span className="inline-block mt-0.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300 uppercase">
                              {n.driver || 'unknown'}
                            </span>
                          </>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <div className="text-xs text-slate-200 font-medium">
                          {n.node_kind === 'exit' ? `${n.proxy_count} proxy` : `${n.proxy_count} / ${n.max_proxies}`}
                        </div>
                        {n.node_kind !== 'exit' ? (
                          <>
                            <div className="mt-1 h-1.5 w-24 rounded-full bg-slate-800 overflow-hidden">
                              <div className="h-full bg-emerald-500" style={{ width: `${pct}%` }} />
                            </div>
                            <div className="text-[10px] text-slate-500 mt-0.5">
                              Port {n.port_start}–{n.port_start + n.max_proxies - 1}
                            </div>
                          </>
                        ) : (
                          <div className="text-[10px] text-slate-500 mt-0.5">
                            {n.attached_relay_name ? `Qua ${n.attached_relay_name}` : 'Sau Router NAT'}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-slate-300">{n.active_conns}</td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-400">#{n.last_applied_rev}</td>
                      <td className="px-4 py-3 text-right">
                        <ChevronRight className="h-4 w-4 text-slate-500 inline" />
                      </td>
                    </tr>
                  );
                });
                })()
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent Alerts */}
      {overview && overview.alerts.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="font-semibold text-white mb-3">Nhật ký Cảnh báo & Bảo mật</h3>
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {overview.alerts.map((a) => (
              <div
                key={a.id}
                className={`rounded-lg border px-3.5 py-2 text-xs flex items-center justify-between gap-4 ${
                  a.severity === 'critical'
                    ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                    : a.severity === 'warning'
                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                    : 'border-slate-800 bg-slate-950/60 text-slate-300'
                }`}
              >
                <div>
                  <span className="font-semibold uppercase mr-2">[{a.category}]</span>
                  <span>{a.message}</span>
                </div>
                <span className="text-slate-500 whitespace-nowrap">
                  {new Date(a.created_at).toLocaleString('vi-VN')}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Enroll Modal */}
      {showEnroll && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-lg font-bold text-white mb-1">Thêm VPS Node mới</h3>
            <p className="text-xs text-slate-400 mb-4">
              Sinh Enroll Token dùng 1 lần (hết hạn sau 1 giờ). VPS kết nối outbound WSS + Ed25519 về Hub.
            </p>

            {!enrollResult ? (
              <form onSubmit={handleCreateEnroll} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Loại dịch vụ Node</label>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setNewKind('ipv6');
                        setNewPortStart(60000);
                        setNewMaxProxies(1000);
                      }}
                      className={`rounded-lg border px-3 py-2 text-xs font-semibold cursor-pointer ${
                        newKind === 'ipv6'
                          ? 'border-sky-500 bg-sky-500/15 text-sky-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      IPv6 Node (v6node)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setNewKind('vpn');
                        setNewMaxProxies(30);
                        setNewPortStart(suggestSafeVPNPortStart(30));
                      }}
                      className={`rounded-lg border px-3 py-2 text-xs font-semibold cursor-pointer ${
                        newKind === 'vpn'
                          ? 'border-violet-500 bg-violet-500/15 text-violet-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      VPN Geo-IPv4 (v6node-vpn)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setNewKind('relay');
                        setNewMaxProxies(1000);
                        setNewPortStart(suggestSafeVPNPortStart(1000));
                      }}
                      className={`rounded-lg border px-3 py-2 text-xs font-semibold cursor-pointer ${
                        newKind === 'relay'
                          ? 'border-teal-500 bg-teal-500/15 text-teal-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      Relay Node (VPS Trung chuyển)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setNewKind('exit');
                        setNewRelayNodeId(relayNodes[0]?.id || '');
                      }}
                      className={`rounded-lg border px-3 py-2 text-xs font-semibold cursor-pointer ${
                        newKind === 'exit'
                          ? 'border-amber-500 bg-amber-500/15 text-amber-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      NAT Exit (Windows / Linux)
                    </button>
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Tên Node *</label>
                  <input
                    type="text"
                    placeholder={
                      newKind === 'vpn'
                        ? 'vd: vps-us-vpn-01'
                        : newKind === 'relay'
                        ? 'vd: relay-sg-01'
                        : newKind === 'exit'
                        ? 'vd: windows-home-01'
                        : 'vd: vps-sg-01'
                    }
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    required
                  />
                </div>
                {newKind === 'exit' && (
                  <div className="space-y-3">
                    <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 flex items-center justify-between gap-2">
                      <div className="text-[11px] text-amber-200 leading-relaxed">
                        <strong>Cài nhanh cho nhiều máy Windows không cần PowerShell?</strong> Dùng bộ cài 1-click <code>.exe</code> (tái sử dụng nhiều máy, tự đặt tên & chạy ẩn System Tray).
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setShowEnroll(false);
                          setShowExitInstallers(true);
                        }}
                        className="shrink-0 inline-flex items-center gap-1 rounded-md bg-amber-600 hover:bg-amber-500 px-2.5 py-1.5 text-[11px] font-semibold text-white cursor-pointer"
                      >
                        <MonitorDown className="h-3.5 w-3.5" />
                        Bộ cài .exe
                      </button>
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">
                        Gắn sẵn với Relay Node (Node hỗ trợ trung chuyển)
                      </label>
                      <select
                        value={newRelayNodeId}
                        onChange={(e) => setNewRelayNodeId(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      >
                        <option value="">-- Chọn sau trong chi tiết Node --</option>
                        {relayNodes.map((r) => (
                          <option key={r.id} value={r.id}>
                            {r.name} ({r.relay_public_addr || r.ipv4_public || r.id}) {r.online ? '· Online' : '· Offline'}
                          </option>
                        ))}
                      </select>
                      <p className="text-[11px] text-slate-400 mt-1">
                        Máy Windows/Linux không cần mở port router — tự kết nối outbound <strong>QUIC UDP :8443</strong> (tự fallback TCP TLS) tới Relay Node.
                      </p>
                    </div>
                  </div>
                )}
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Tags (cách nhau dấu phẩy)</label>
                  <input
                    type="text"
                    placeholder="sg, residential, prod"
                    value={newTags}
                    onChange={(e) => setNewTags(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
                {newKind !== 'exit' && (
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">Port bắt đầu (&ge; 1024)</label>
                      <input
                        type="number"
                        min={1024}
                        max={65535}
                        value={newPortStart}
                        onChange={(e) => setNewPortStart(Number(e.target.value))}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">Max Proxies (Quota)</label>
                      <input
                        type="number"
                        min={1}
                        max={50000}
                        value={newMaxProxies}
                        onChange={(e) => setNewMaxProxies(Number(e.target.value))}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      />
                    </div>
                  </div>
                )}
                {overlappingNodes.length > 0 && (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200 space-y-1">
                    <div>
                      <strong>Lưu ý dải port ({newPortStart}–{newPortStart + newMaxProxies - 1}):</strong> trùng dải với{' '}
                      {overlappingNodes.map((n) => `${n.name} (${n.port_start}–${n.port_start + n.max_proxies - 1})`).join(', ')}.
                    </div>
                    <div>
                      Nếu cài trên <strong>VPS khác</strong> thì bình thường; nếu cài chung <strong>cùng 1 VPS</strong> hãy đổi sang port khác (vd{' '}
                      <button
                        type="button"
                        onClick={() => setNewPortStart(suggestSafeVPNPortStart(newMaxProxies))}
                        className="underline font-semibold text-amber-100 hover:text-white cursor-pointer"
                      >
                        {suggestSafeVPNPortStart(newMaxProxies)}
                      </button>
                      ).
                    </div>
                  </div>
                )}
                {enrollErr && <div className="text-sm text-rose-400">{enrollErr}</div>}
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowEnroll(false)}
                    className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800 cursor-pointer"
                  >
                    Đóng
                  </button>
                  <button
                    type="submit"
                    className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-sm font-semibold text-white cursor-pointer"
                  >
                    Tạo Enroll Token
                  </button>
                </div>
              </form>
            ) : (
              <div className="space-y-4">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Enroll Token (dùng 1 lần):</label>
                  <div className="flex items-center gap-2">
                    <code className="flex-1 rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs text-emerald-300 break-all">
                      {enrollResult.token}
                    </code>
                    <button
                      onClick={() => copyText(enrollResult.token)}
                      className="rounded-lg border border-slate-700 p-2 text-slate-300 hover:bg-slate-800 cursor-pointer"
                      title="Copy Token"
                    >
                      {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
                {enrollResult.windows_one_liner && (
                  <div>
                    <label className="block text-xs text-amber-300 font-semibold mb-1">
                      Windows (PowerShell quyền Administrator — cài Windows Service + System Tray, hỗ trợ đa IPv6):
                    </label>
                    <pre className="rounded-lg bg-slate-950 border border-amber-500/30 p-3 text-xs text-amber-200 overflow-x-auto whitespace-pre-wrap">
                      {enrollResult.windows_one_liner}
                    </pre>
                    <button
                      onClick={() => copyText(enrollResult.windows_one_liner!)}
                      className="mt-2 inline-flex items-center gap-1.5 text-xs text-amber-300 hover:text-amber-200 cursor-pointer"
                    >
                      <Copy className="h-3.5 w-3.5" /> Copy lệnh PowerShell (Windows)
                    </button>
                  </div>
                )}
                <div>
                  <label className="block text-xs text-slate-400 mb-1">
                    {newKind === 'exit' ? 'Lệnh cài đặt trên Linux sau Router NAT (Bash):' : 'Lệnh cài đặt trên VPS Linux:'}
                  </label>
                  <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs text-sky-300 overflow-x-auto whitespace-pre-wrap">
                    {enrollResult.one_liner}
                  </pre>
                  <button
                    onClick={() => copyText(enrollResult.one_liner)}
                    className="mt-2 inline-flex items-center gap-1.5 text-xs text-emerald-400 hover:text-emerald-300 cursor-pointer"
                  >
                    <Copy className="h-3.5 w-3.5" /> Copy lệnh Linux
                  </button>
                </div>
                {newKind === 'relay' && (
                  <div className="rounded-lg border border-teal-500/30 bg-teal-500/10 p-3 text-xs text-teal-200 space-y-1">
                    <div className="font-semibold">Relay Node chạy với 0 capabilities (chỉ mở port &ge; 1024):</div>
                    <p className="text-teal-200/80">
                      Mở sẵn cổng tunnel Dual-Stack <code>8443/udp</code> (QUIC) + <code>8443/tcp</code> (TLS 1.3 Pooled yamux fallback) và dải proxy <code>{newPortStart}+</code>.
                    </p>
                  </div>
                )}
                {newKind === 'vpn' && (
                  <div className="rounded-lg border border-violet-500/30 bg-violet-500/10 p-3 text-xs text-violet-200 space-y-1.5">
                    <div className="font-semibold">Chạy được ngay trên VPS đang có sẵn v6node (IPv6) hoặc VPS chỉ có IPv4:</div>
                    <p className="text-violet-200/80">
                      Script tự tải <code>sing-box 1.14.2</code>, tạo service tách biệt <code>v6node-vpn.service</code> (dải port <code>{newPortStart}+</code>) mà không ảnh hưởng các proxy IPv6 hiện có. Hỗ trợ HMA, NordVPN, ExpressVPN, ZoogVPN, Surfshark, <strong>Cloudflare WARP</strong>, <strong>MicroWARP Sidecar</strong> & file <code>.conf/.ovpn</code>. Nâng cấp sau này chỉ cần chạy <code>sudo v6node update</code>.
                    </p>
                  </div>
                )}
                <div className="flex justify-end">
                  <button
                    onClick={() => setShowEnroll(false)}
                    className="rounded-lg bg-slate-800 hover:bg-slate-700 px-4 py-2 text-sm text-white cursor-pointer"
                  >
                    Hoàn tất
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 1-Click Reusable Windows Exit Installers Modal */}
      {showExitInstallers && (
        <ExitInstallersModal
          relayNodes={relayNodes}
          onClose={() => {
            setShowExitInstallers(false);
            void loadData();
          }}
        />
      )}
    </div>
  );
};
