import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  RefreshCw,
  RotateCw,
  Plus,
  Trash2,
  Link2,
  CheckCircle2,
  Globe,
  KeyRound,
  Eye,
  EyeOff,
  Copy,
  Check,
  Pencil,
  X,
} from 'lucide-react';
import { apiFetch, formatBytes } from '../api';
import {
  COPY_FORMAT_OPTIONS,
  ProxyCopyFormat,
  ProxyHostMode,
  copyTextSafe,
  formatProxyLine,
  loadCopyFormat,
  loadCopyHostMode,
  saveCopyFormat,
  saveCopyHostMode,
} from '../proxyFormat';
import {
  AsyncRotateResponse,
  HubDomain,
  HubMirrorProxy,
  HubNode,
  ProxyCheckResult,
  RotationLog,
  VPNAccountLease,
  VPNLocation,
} from '../types';
import { Toast } from './Toast';

interface Props {
  nodeId: string;
  onBack: () => void;
}

export const NodeDetailView: React.FC<Props> = ({ nodeId, onBack }) => {
  const [node, setNode] = useState<HubNode | null>(null);
  const [proxies, setProxies] = useState<HubMirrorProxy[]>([]);
  const [domains, setDomains] = useState<HubDomain[]>([]);
  const [selectedPorts, setSelectedPorts] = useState<number[]>([]);
  const [search, setSearch] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [copyFormat, setCopyFormat] = useState<ProxyCopyFormat>(() => loadCopyFormat());
  const [copyHostMode, setCopyHostMode] = useState<ProxyHostMode>(() => loadCopyHostMode());
  const [copiedPort, setCopiedPort] = useState<number | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(100);
  const [msg, setMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const [busy, setBusy] = useState(false);

  // Bulk create modal (IPv6)
  const [showBulk, setShowBulk] = useState(false);
  const [bulkCount, setBulkCount] = useState(5);
  const [bulkProto, setBulkProto] = useState('mixed');
  const [bulkUser, setBulkUser] = useState('proxy');
  const [bulkPass, setBulkPass] = useState('');
  const [bulkRandPass, setBulkRandPass] = useState(false);
  const [bulkMode, setBulkMode] = useState('random');
  const [bulkEgressMode, setBulkEgressMode] = useState<'64' | '6' | '4' | '46'>('64');
  const [bulkAutoRot, setBulkAutoRot] = useState(0);

  // VPN Node state & Create VPN Proxy modal
  const [vpnLeases, setVpnLeases] = useState<VPNAccountLease[]>([]);
  const [showCreateVPN, setShowCreateVPN] = useState(false);
  const [vpnLeaseId, setVpnLeaseId] = useState('');
  const [vpnLocations, setVpnLocations] = useState<VPNLocation[]>([]);
  const [vpnLocFilter, setVpnLocFilter] = useState('');
  const [vpnLocKey, setVpnLocKey] = useState('');
  const [vpnCount, setVpnCount] = useState(1);
  const [vpnProto, setVpnProto] = useState('mixed');
  const [vpnUser, setVpnUser] = useState('vpn');
  const [vpnPass, setVpnPass] = useState('');
  const [vpnAutoRot, setVpnAutoRot] = useState(0);
  const [vpnLocLoading, setVpnLocLoading] = useState(false);

  // DNS assignment
  const [dnsDomainId, setDnsDomainId] = useState('');
  const [dnsSub, setDnsSub] = useState('');

  // Quota edit
  const [portStart, setPortStart] = useState(60000);
  const [maxProxies, setMaxProxies] = useState(1000);

  // Rename / tags edit
  const [editingMeta, setEditingMeta] = useState(false);
  const [editName, setEditName] = useState('');
  const [editTags, setEditTags] = useState('');

  // Quick rotate link / restore / check / logs popups
  const [rotateLinkInfo, setRotateLinkInfo] = useState<{ port: number; url: string; post_url: string } | null>(null);
  const [restoreInfo, setRestoreInfo] = useState<{ restore_token: string; command: string } | null>(null);
  const [checkResult, setCheckResult] = useState<ProxyCheckResult | null>(null);
  const [logs, setLogs] = useState<RotationLog[] | null>(null);

  const loadAll = async () => {
    try {
      const [n, pr, doms] = await Promise.all([
        apiFetch<HubNode>(`/api/v1/nodes/${nodeId}`),
        apiFetch<HubMirrorProxy[]>(`/api/v1/nodes/${nodeId}/proxies`),
        apiFetch<HubDomain[]>('/api/v1/domains').catch(() => [] as HubDomain[]),
      ]);
      setNode(n);
      setProxies(pr);
      setDomains(doms);
      setDnsDomainId(n.domain_id || '');
      setDnsSub(n.subdomain || '');
      setPortStart(n.port_start);
      setMaxProxies(n.max_proxies);
      setEditName(n.name);
      setEditTags((n.tags || []).join(', '));
      if (n.node_kind === 'vpn') {
        const ls = await apiFetch<VPNAccountLease[]>(`/api/v1/nodes/${nodeId}/vpn/leases`).catch(() => [] as VPNAccountLease[]);
        setVpnLeases(ls);
      }
    } catch (err) {
      setMsg({ type: 'err', text: err instanceof Error ? err.message : 'Lỗi tải dữ liệu' });
    }
  };

  useEffect(() => {
    void loadAll();
  }, [nodeId]);

  useEffect(() => {
    if (node?.node_kind !== 'vpn') return;
    const t = setInterval(() => void loadAll(), 5000);
    return () => clearInterval(t);
  }, [node?.node_kind, nodeId]);

  const loadLocationsForLease = async (leaseId: string, leasesList: VPNAccountLease[] = vpnLeases) => {
    const lease = leasesList.find((l) => l.id === leaseId);
    if (!lease) {
      setVpnLocations([]);
      setVpnLocKey('');
      return;
    }
    setVpnLocLoading(true);
    try {
      const locs = await apiFetch<VPNLocation[]>(`/api/v1/vpn/accounts/${lease.account_id}/locations`);
      setVpnLocations(locs);
      setVpnLocKey(locs[0]?.key || '');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Không tải được danh sách vị trí VPN');
      setVpnLocations([]);
    } finally {
      setVpnLocLoading(false);
    }
  };

  const openCreateVPNModal = () => {
    const firstLease = vpnLeases[0]?.id || '';
    setVpnLeaseId(firstLease);
    setVpnLocFilter('');
    setVpnCount(1);
    setShowCreateVPN(true);
    if (firstLease) {
      void loadLocationsForLease(firstLease, vpnLeases);
    }
  };

  const handleCreateVPN = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vpnLeaseId || !vpnLocKey) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/vpn/proxies`, {
        method: 'POST',
        body: {
          lease_id: vpnLeaseId,
          location_key: vpnLocKey,
          count: Number(vpnCount),
          protocol: vpnProto,
          username: vpnUser.trim(),
          password: vpnPass,
          auto_rotate_min: Number(vpnAutoRot),
        },
      });
      setShowCreateVPN(false);
      notify('ok', `Đã khởi tạo ${vpnCount} VPN proxy (đang kết nối sing-box & xác minh Exit IP)...`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Tạo VPN proxy thất bại');
    } finally {
      setBusy(false);
    }
  };

  const notify = (type: 'ok' | 'err', text: string) => {
    setMsg({ type, text });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setMsg(null), 3500);
  };

  const handleBulkCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/proxies/bulk`, {
        method: 'POST',
        body: {
          count: Number(bulkCount),
          protocol: bulkProto,
          username_prefix: bulkUser,
          same_password: bulkPass,
          random_password: bulkRandPass,
          ipv6_mode: bulkMode,
          egress_mode: bulkEgressMode,
          auto_rotate_min: Number(bulkAutoRot),
        },
      });
      setShowBulk(false);
      notify('ok', `Đã tạo thành công ${bulkCount} proxy!`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Lỗi tạo proxy');
    } finally {
      setBusy(false);
    }
  };

  const handleRotate = async (ports: number[], all = false, force = false) => {
    setBusy(true);
    try {
      const res = await apiFetch<{ results?: { port: number; error?: string }[] } & Partial<AsyncRotateResponse>>(
        `/api/v1/nodes/${nodeId}/proxies/rotate`,
        {
          method: 'POST',
          body: { ports, all, force, reason: 'hub-ui' },
        }
      );
      if (res.accepted) {
        notify('ok', res.message || `Đã gửi lệnh xoay nền VPN cho ${res.ports?.length ?? 0} port (đang cập nhật Exit IP...)`);
        setSelectedPorts([]);
        window.setTimeout(() => void loadAll(), 2000);
      } else {
        const list = res.results || [];
        const okCount = list.filter((r) => !r.error).length;
        notify('ok', `Đã xoay IPv6 thành công cho ${okCount}/${list.length} port (<5ms, 0 ảnh hưởng port khác)`);
        setSelectedPorts([]);
        await loadAll();
      }
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Xoay IP thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleDeletePorts = async (ports: number[]) => {
    if (!confirm(`Xóa ${ports.length} proxy port (${ports.join(', ')})?`)) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/proxies/delete`, {
        method: 'POST',
        body: { ports, force: true },
      });
      notify('ok', `Đã xóa ${ports.length} proxy`);
      setSelectedPorts([]);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Xóa thất bại');
    } finally {
      setBusy(false);
    }
  };

  const getProxyEgressMode = (p: HubMirrorProxy): '64' | '6' | '4' | '46' => {
    if (p.egress_family === 'ipv4') {
      return p.ipv4_fallback ? '46' : '4';
    }
    return p.ipv4_fallback ? '64' : '6';
  };

  const handleChangeProxyEgressMode = async (port: number, mode: string) => {
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/proxies/${port}`, {
        method: 'PATCH',
        body: { egress_mode: mode },
      });
      notify('ok', `Đã đổi port ${port} sang chế độ -${mode}`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Đổi chế độ thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleBulkEgressMode = async (ports: number[], mode: string) => {
    if (!mode || ports.length === 0) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/proxies/egress-mode`, {
        method: 'POST',
        body: { ports, egress_mode: mode },
      });
      notify('ok', `Đã đổi ${ports.length} port sang chế độ -${mode}`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Đổi chế độ hàng loạt thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleCheck = async (port: number) => {
    setBusy(true);
    try {
      const res = await apiFetch<ProxyCheckResult>(`/api/v1/nodes/${nodeId}/proxies/${port}/check`, {
        method: 'POST',
      });
      setCheckResult(res);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Kiểm tra thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleIssueRotateLink = async (port: number) => {
    try {
      const res = await apiFetch<{ url: string; post_url: string }>(`/api/v1/nodes/${nodeId}/proxies/${port}/rotate-link`, {
        method: 'POST',
      });
      setRotateLinkInfo({ port, url: res.url, post_url: res.post_url });
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Không tạo được Quick Rotate Link');
    }
  };

  const handleSaveDNS = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/dns`, {
        method: 'PUT',
        body: { domain_id: dnsDomainId, subdomain: dnsSub },
      });
      notify('ok', 'Đã cập nhật Subdomain & Cloudflare A Record (TTL 60s, Gray Cloud)');
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Cập nhật DNS thất bại');
    }
  };

  const handleSaveQuota = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}`, {
        method: 'PATCH',
        body: { max_proxies: Number(maxProxies) },
      });
      notify('ok', 'Đã cập nhật trần Max Proxies cho Node');
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Cập nhật Quota thất bại');
    }
  };

  const handleSaveMeta = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = editName.trim();
    if (!trimmed) {
      notify('err', 'Tên Node không được để trống');
      return;
    }
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}`, {
        method: 'PATCH',
        body: {
          name: trimmed,
          tags: editTags.split(',').map((s) => s.trim()).filter(Boolean),
        },
      });
      setEditingMeta(false);
      notify('ok', `Đã đổi tên Node thành "${trimmed}"`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Đổi tên Node thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateRestore = async () => {
    try {
      const res = await apiFetch<{ restore_token: string; command: string }>(`/api/v1/nodes/${nodeId}/restore-token`, {
        method: 'POST',
      });
      setRestoreInfo(res);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Không tạo được Restore Token');
    }
  };

  const handleLoadLogs = async () => {
    try {
      const res = await apiFetch<RotationLog[]>(`/api/v1/nodes/${nodeId}/logs?limit=50`);
      setLogs(res);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Node phải online để xem rotation logs');
    }
  };

  const handleSync = async () => {
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/sync`, { method: 'POST' });
      notify('ok', 'Đã đồng bộ Outbox/Snapshot từ Node');
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Đồng bộ thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteNode = async () => {
    if (!confirm('Xóa hoàn toàn Node này khỏi Central Hub? (Dữ liệu local trên VPS không bị xóa)')) return;
    await apiFetch(`/api/v1/nodes/${nodeId}`, { method: 'DELETE' });
    onBack();
  };

  const filtered = proxies.filter((p) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      String(p.port).includes(q) ||
      p.username.toLowerCase().includes(q) ||
      p.egress_ip.toLowerCase().includes(q) ||
      p.protocol.toLowerCase().includes(q)
    );
  });

  const toggleSelect = (port: number) => {
    setSelectedPorts((prev) => (prev.includes(port) ? prev.filter((x) => x !== port) : [...prev, port]));
  };

  const totalPages = pageSize > 0 ? Math.max(1, Math.ceil(filtered.length / pageSize)) : 1;
  const safePage = Math.min(page, totalPages);
  const visibleProxies =
    pageSize > 0 ? filtered.slice((safePage - 1) * pageSize, safePage * pageSize) : filtered;
  const allVisibleSelected =
    visibleProxies.length > 0 && visibleProxies.every((p) => selectedPorts.includes(p.port));

  const toggleSelectVisible = (checked: boolean) => {
    const visibleSet = new Set(visibleProxies.map((p) => p.port));
    if (checked) {
      setSelectedPorts((prev) => Array.from(new Set([...prev, ...visibleProxies.map((p) => p.port)])));
    } else {
      setSelectedPorts((prev) => prev.filter((p) => !visibleSet.has(p)));
    }
  };

  const handleChangeCopyFormat = (fmt: ProxyCopyFormat) => {
    setCopyFormat(fmt);
    saveCopyFormat(fmt);
  };

  const handleChangeCopyHostMode = (mode: ProxyHostMode) => {
    setCopyHostMode(mode);
    saveCopyHostMode(mode);
  };

  const handleCopyOne = async (p: HubMirrorProxy) => {
    const fallbackHost = node ? (copyHostMode === 'fqdn' ? node.fqdn || node.ipv4_public : node.ipv4_public || node.fqdn) : '';
    const line = formatProxyLine(p, copyFormat, copyHostMode, fallbackHost || '');
    const ok = await copyTextSafe(line);
    if (ok) {
      setCopiedPort(p.port);
      setTimeout(() => setCopiedPort((cur) => (cur === p.port ? null : cur)), 1500);
      notify('ok', `Đã copy port ${p.port}: ${line}`);
    } else {
      notify('err', 'Không thể ghi vào clipboard');
    }
  };

  const handleCopyMany = async (list: HubMirrorProxy[]) => {
    if (list.length === 0) return;
    const fallbackHost = node ? (copyHostMode === 'fqdn' ? node.fqdn || node.ipv4_public : node.ipv4_public || node.fqdn) : '';
    const text = list.map((p) => formatProxyLine(p, copyFormat, copyHostMode, fallbackHost || '')).join('\n');
    const ok = await copyTextSafe(text);
    if (ok) {
      notify('ok', `Đã copy ${list.length} proxy (${copyFormat})`);
    } else {
      notify('err', 'Không thể ghi vào clipboard');
    }
  };

  if (!node) {
    return <div className="text-slate-400">Đang tải thông tin Node...</div>;
  }

  const isVPN = node.node_kind === 'vpn';

  const vpnStateBadge = (state?: string) => {
    switch (state) {
      case 'online':
        return <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300 uppercase">online</span>;
      case 'connecting':
      case 'verifying':
      case 'queued':
        return <span className="rounded bg-sky-500/15 border border-sky-500/30 px-1.5 py-0.5 text-[10px] font-semibold text-sky-300 uppercase animate-pulse">{state}</span>;
      case 'retrying':
        return <span className="rounded bg-amber-500/15 border border-amber-500/30 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300 uppercase">retrying</span>;
      case 'failed':
        return <span className="rounded bg-rose-500/15 border border-rose-500/30 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300 uppercase">failed</span>;
      default:
        return <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400 uppercase">{state || 'starting'}</span>;
    }
  };

  const filteredVpnLocs = vpnLocations.filter((loc) => {
    if (!vpnLocFilter.trim()) return true;
    const q = vpnLocFilter.toLowerCase();
    return (
      loc.label.toLowerCase().includes(q) ||
      loc.country.toLowerCase().includes(q) ||
      loc.city.toLowerCase().includes(q) ||
      loc.key.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-800 p-2 text-slate-300 cursor-pointer"
          >
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div>
            {editingMeta ? (
              <form onSubmit={handleSaveMeta} className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  onKeyDown={(e) => e.key === 'Escape' && setEditingMeta(false)}
                  placeholder="Tên Node"
                  autoFocus
                  required
                  className="rounded-lg border border-emerald-500/60 bg-slate-950 px-2.5 py-1 text-sm font-semibold text-white w-48"
                />
                <input
                  type="text"
                  value={editTags}
                  onChange={(e) => setEditTags(e.target.value)}
                  onKeyDown={(e) => e.key === 'Escape' && setEditingMeta(false)}
                  placeholder="Tags (vd: sg, prod)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200 w-44"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-2.5 py-1 text-xs font-semibold text-white cursor-pointer"
                >
                  <Check className="h-3.5 w-3.5" /> Lưu
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setEditName(node.name);
                    setEditTags((node.tags || []).join(', '));
                    setEditingMeta(false);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-1 text-xs text-slate-300 cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" /> Hủy
                </button>
              </form>
            ) : (
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-2xl font-bold text-white">{node.name}</h2>
                <button
                  onClick={() => {
                    setEditName(node.name);
                    setEditTags((node.tags || []).join(', '));
                    setEditingMeta(true);
                  }}
                  title="Đổi tên Node & Tags"
                  className="rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-800 p-1.5 text-slate-400 hover:text-white cursor-pointer"
                >
                  <Pencil className="h-3.5 w-3.5" />
                </button>
                <span
                  className={`rounded px-2 py-0.5 text-[11px] font-semibold uppercase ${
                    isVPN
                      ? 'bg-violet-500/15 text-violet-300 border border-violet-500/30'
                      : 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                  }`}
                >
                  {isVPN ? 'VPN Geo-IPv4' : 'IPv6'}
                </span>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                    node.online
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {node.online ? 'Online' : 'Offline (chỉ đọc Mirror)'}
                </span>
                {node.tags?.map((t) => (
                  <span key={t} className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                    {t}
                  </span>
                ))}
              </div>
            )}
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              ID: {node.id} · Driver: {node.driver}
              {isVPN ? ` (${node.singbox_version || '1.14.x'})` : ''} · IPv4: {node.ipv4_public || '—'}
              {!isVPN ? ` · Subnet: ${node.ipv6_subnet || '—'}` : ` · Leases: ${vpnLeases.length}`} · Rev: #{node.last_applied_rev}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => void handleSync()}
            disabled={!node.online || busy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 px-3 py-2 text-xs text-slate-200 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Sync
          </button>
          <button
            onClick={() => void handleLoadLogs()}
            disabled={!node.online}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 px-3 py-2 text-xs text-slate-200 cursor-pointer"
          >
            Lịch sử xoay
          </button>
          <button
            onClick={() => void handleGenerateRestore()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 px-3 py-2 text-xs text-amber-300 cursor-pointer"
          >
            <KeyRound className="h-3.5 w-3.5" /> Restore Token
          </button>
          <button
            onClick={() => void handleDeleteNode()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-3 py-2 text-xs text-rose-300 cursor-pointer"
          >
            <Trash2 className="h-3.5 w-3.5" /> Xóa Node
          </button>
        </div>
      </div>

      <Toast message={msg} onClose={() => setMsg(null)} />

      {/* Node Config Cards: DNS + Quota */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form onSubmit={handleSaveDNS} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Globe className="h-4 w-4 text-emerald-400" />
            Cloudflare Auto-DDNS (Gray Cloud, TTL 60s)
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <input
              type="text"
              placeholder="Subdomain (vd: sg01)"
              value={dnsSub}
              onChange={(e) => setDnsSub(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <select
              value={dnsDomainId}
              onChange={(e) => setDnsDomainId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            >
              <option value="">-- Bỏ gán tên miền --</option>
              {domains.map((d) => (
                <option key={d.id} value={d.id}>
                  .{d.zone_name}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs font-medium text-white cursor-pointer"
            >
              Lưu Subdomain
            </button>
          </div>
          {node.fqdn && (
            <div className="text-xs text-emerald-400 font-mono">
              FQDN hiện tại: {node.fqdn} → {node.ipv4_public || '(chờ IPv4)'}
            </div>
          )}
        </form>

        <form onSubmit={handleSaveQuota} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex items-center justify-between text-sm font-semibold text-white">
            <span>Hạn mức Port (Quota: {node.proxy_count}/{node.max_proxies})</span>
            <span className="text-[11px] font-mono font-normal text-slate-400">
              {node.port_start}–{Math.min(65535, node.port_start + Math.max(1, maxProxies) - 1)}
            </span>
          </div>
          <div className="grid grid-cols-3 gap-2.5">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Port bắt đầu (cố định)</label>
              <input
                type="number"
                value={portStart}
                disabled
                title="Port bắt đầu cố định theo lúc cài VPS để tránh lệch UFW và ip_local_reserved_ports"
                className="w-full rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-1.5 text-xs text-slate-400 cursor-not-allowed"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Max Proxies</label>
              <input
                type="number"
                min={Math.max(1, node.proxy_count)}
                max={65535 - node.port_start + 1}
                value={maxProxies}
                onChange={(e) => setMaxProxies(Number(e.target.value))}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
            </div>
            <div className="flex items-end">
              <button
                type="submit"
                disabled={!node.online}
                className="w-full rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 px-3 py-2 text-xs font-medium text-white cursor-pointer"
              >
                Cập nhật
              </button>
            </div>
          </div>
          {maxProxies > node.max_proxies && (
            <div className="text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-2.5 py-1.5">
              Lưu ý: Tăng trần vượt dải lúc cài ({node.port_start}–{node.port_start + maxProxies - 1}) cần mở thêm UFW / chạy lại install-node.sh với MAX_PROXIES mới trên VPS.
            </div>
          )}
        </form>
      </div>

      {/* Proxies Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            placeholder="Tìm port, user, IPv6..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white w-56"
          />
          <button
            onClick={() => setShowPass(!showPass)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs text-slate-300 cursor-pointer"
          >
            {showPass ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
            {showPass ? 'Ẩn mật khẩu' : 'Hiện mật khẩu'}
          </button>
          <select
            value={copyFormat}
            onChange={(e) => handleChangeCopyFormat(e.target.value as ProxyCopyFormat)}
            title="Định dạng khi bấm Copy proxy"
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-slate-200 font-mono"
          >
            {COPY_FORMAT_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                Copy: {opt.label}
              </option>
            ))}
          </select>
          {node.fqdn && (
            <select
              value={copyHostMode}
              onChange={(e) => handleChangeCopyHostMode(e.target.value as ProxyHostMode)}
              title="Host dùng khi Copy"
              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-emerald-300"
            >
              <option value="ipv4">Host: IPv4</option>
              <option value="fqdn">Host: FQDN</option>
            </select>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedPorts.length > 0 ? (
            <>
              <button
                onClick={() => {
                  const selSet = new Set(selectedPorts);
                  void handleCopyMany(proxies.filter((p) => selSet.has(p.port)));
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600/90 hover:bg-emerald-500 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5" /> Copy {selectedPorts.length} proxy
              </button>
              <button
                onClick={() => void handleRotate(selectedPorts, false, false)}
                disabled={!node.online || busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <RotateCw className="h-3.5 w-3.5" /> Xoay {selectedPorts.length} port
              </button>
              {!isVPN && (
                <select
                  value=""
                  disabled={!node.online || busy}
                  onChange={(e) => {
                    if (e.target.value) void handleBulkEgressMode(selectedPorts, e.target.value);
                  }}
                  className="rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-2 text-xs font-semibold text-indigo-200 disabled:opacity-40 cursor-pointer"
                >
                  <option value="">Đổi mode ({selectedPorts.length})...</option>
                  <option value="64">-64 (IPv6 → IPv4)</option>
                  <option value="6">-6 (IPv6 thuần)</option>
                  <option value="4">-4 (IPv4 thuần)</option>
                  <option value="46">-46 (IPv4 → IPv6)</option>
                </select>
              )}
              <button
                onClick={() => void handleDeletePorts(selectedPorts)}
                disabled={!node.online || busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-40 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" /> Xóa {selectedPorts.length}
              </button>
            </>
          ) : (
            filtered.length > 0 && (
              <button
                onClick={() => void handleCopyMany(filtered)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 px-3 py-2 text-xs font-medium text-emerald-300 cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5" /> Copy tất cả ({filtered.length})
              </button>
            )
          )}
          <button
            onClick={() => void handleRotate([], true, false)}
            disabled={!node.online || busy || proxies.length === 0}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 disabled:opacity-40 px-3 py-2 text-xs font-medium text-sky-300 cursor-pointer"
          >
            <RotateCw className="h-3.5 w-3.5" /> Xoay tất cả
          </button>
          <button
            onClick={() => (isVPN ? openCreateVPNModal() : setShowBulk(true))}
            disabled={!node.online}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" /> {isVPN ? 'Tạo VPN Proxy' : 'Tạo Proxy'}
          </button>
        </div>
      </div>

      {allVisibleSelected && filtered.length > visibleProxies.length && selectedPorts.length < filtered.length && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3.5 py-2 text-xs text-sky-200 flex items-center justify-between">
          <span>Đã chọn {selectedPorts.length} proxy trên trang hiện tại.</span>
          <button
            onClick={() => setSelectedPorts(filtered.map((p) => p.port))}
            className="font-semibold underline hover:text-white cursor-pointer"
          >
            Chọn tất cả {filtered.length} proxy đang lọc
          </button>
        </div>
      )}

      {/* Proxies Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 uppercase text-slate-400">
              <tr>
                <th className="px-3 py-3 w-8">
                  <input
                    type="checkbox"
                    checked={allVisibleSelected}
                    onChange={(e) => toggleSelectVisible(e.target.checked)}
                  />
                </th>
                <th className="px-3 py-3">Port</th>
                <th className="px-3 py-3">Giao thức</th>
                <th className="px-3 py-3">Tài khoản</th>
                <th className="px-3 py-3">Egress IP (Gen)</th>
                <th className="px-3 py-3">Conns / Traffic</th>
                <th className="px-3 py-3 text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {visibleProxies.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                    Chưa có proxy nào trên Node này. Nhấn <strong>Tạo Proxy</strong> để cấp phát.
                  </td>
                </tr>
              ) : (
                visibleProxies.map((p) => (
                  <tr key={p.port} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2.5">
                      <input
                        type="checkbox"
                        checked={selectedPorts.includes(p.port)}
                        onChange={() => toggleSelect(p.port)}
                      />
                    </td>
                    <td className="px-3 py-2.5 font-mono font-semibold text-white">{p.port}</td>
                    <td className="px-3 py-2.5">
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-sky-300 uppercase">
                        {p.protocol}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-300">
                      {p.username}:{showPass ? p.password || '' : '••••••••'}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-emerald-300">
                      {isVPN || p.backend === 'vpn' ? (
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-1.5">
                            {vpnStateBadge(p.vpn_state)}
                            <span>{p.exit_ip || p.egress_ip || '(đang xác minh...)'}</span>
                            {p.exit_country && <span className="rounded bg-slate-800 px-1 text-[10px] text-amber-300">{p.exit_country}</span>}
                            {p.latency_ms ? <span className="text-[10px] text-slate-400">{p.latency_ms}ms</span> : null}
                          </div>
                          <div className="text-[10px] text-slate-400">
                            {p.vpn_provider?.toUpperCase()} · {p.vpn_location || '—'} · gen #{p.generation}
                          </div>
                          {p.last_error && (
                            <div className="text-[10px] text-rose-400 font-sans truncate max-w-xs" title={p.last_error}>
                              {p.last_error}
                            </div>
                          )}
                        </div>
                      ) : (
                        <>
                          <div>{p.egress_ip}</div>
                          <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-500">
                            <select
                              value={getProxyEgressMode(p)}
                              disabled={!node.online || busy}
                              onChange={(e) => void handleChangeProxyEgressMode(p.port, e.target.value)}
                              title="Đổi chế độ egress (-64, -6, -4, -46)"
                              className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-300 disabled:opacity-50 cursor-pointer"
                            >
                              <option value="64">-64</option>
                              <option value="6">-6</option>
                              <option value="4">-4</option>
                              <option value="46">-46</option>
                            </select>
                            <span>
                              {p.egress_family} · gen #{p.generation}
                            </span>
                          </div>
                        </>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-slate-300">
                      {p.active_conns} conn · ↓{formatBytes(p.bytes_out)} ↑{formatBytes(p.bytes_in)}
                    </td>
                    <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                      <span className="relative inline-block">
                        <button
                          onClick={() => void handleCopyOne(p)}
                          title={`Copy proxy (${copyFormat})`}
                          className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 p-1.5 text-emerald-300 cursor-pointer"
                        >
                          {copiedPort === p.port ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                        </button>
                        {copiedPort === p.port && (
                          <span className="pointer-events-none absolute -top-8 left-1/2 -translate-x-1/2 rounded bg-emerald-600 px-2 py-0.5 text-[10px] font-semibold text-white shadow-lg whitespace-nowrap">
                            Đã copy!
                          </span>
                        )}
                      </span>
                      <button
                        onClick={() => void handleRotate([p.port], false, false)}
                        disabled={!node.online || busy}
                        title="Xoay IPv6 (<5ms)"
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-sky-300 cursor-pointer"
                      >
                        <RotateCw className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => void handleIssueRotateLink(p.port)}
                        title="Tạo Quick Rotate Link"
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 p-1.5 text-amber-300 cursor-pointer"
                      >
                        <Link2 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => void handleCheck(p.port)}
                        disabled={!node.online || busy}
                        title="Kiểm tra 2 chiều (Egress + Reachability)"
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-emerald-300 cursor-pointer"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => void handleDeletePorts([p.port])}
                        disabled={!node.online || busy}
                        title="Xóa port"
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {filtered.length > 0 && (
          <div className="border-t border-slate-800 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 bg-slate-950/40">
            <div>
              Hiển thị {pageSize > 0 ? (safePage - 1) * pageSize + 1 : 1}–
              {pageSize > 0 ? Math.min(safePage * pageSize, filtered.length) : filtered.length} / {filtered.length} proxy
            </div>
            <div className="flex items-center gap-2">
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setPage(1);
                }}
                className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
              >
                <option value={50}>50 / trang</option>
                <option value={100}>100 / trang</option>
                <option value={250}>250 / trang</option>
                <option value={0}>Tất cả</option>
              </select>
              {pageSize > 0 && totalPages > 1 && (
                <>
                  <button
                    onClick={() => setPage(Math.max(1, safePage - 1))}
                    disabled={safePage <= 1}
                    className="rounded border border-slate-700 px-2.5 py-1 hover:bg-slate-800 disabled:opacity-40 text-slate-200 cursor-pointer"
                  >
                    Trước
                  </button>
                  <span className="font-mono">
                    {safePage} / {totalPages}
                  </span>
                  <button
                    onClick={() => setPage(Math.min(totalPages, safePage + 1))}
                    disabled={safePage >= totalPages}
                    className="rounded border border-slate-700 px-2.5 py-1 hover:bg-slate-800 disabled:opacity-40 text-slate-200 cursor-pointer"
                  >
                    Sau
                  </button>
                </>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Bulk Create Modal */}
      {showBulk && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-lg font-bold text-white mb-4">Tạo Proxy hàng loạt trên {node.name}</h3>
            <form onSubmit={handleBulkCreate} className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Số lượng</label>
                  <input
                    type="number"
                    min={1}
                    max={node.max_proxies - node.proxy_count}
                    value={bulkCount}
                    onChange={(e) => setBulkCount(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Giao thức</label>
                  <select
                    value={bulkProto}
                    onChange={(e) => setBulkProto(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    <option value="mixed">Mixed (SOCKS5 + SOCKS4 + HTTP)</option>
                    <option value="socks5">SOCKS5</option>
                    <option value="http">HTTP/HTTPS</option>
                    <option value="socks4">SOCKS4/4a</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Tiền tố Username</label>
                  <input
                    type="text"
                    value={bulkUser}
                    onChange={(e) => setBulkUser(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Chế độ tạo IPv6</label>
                  <select
                    value={bulkMode}
                    onChange={(e) => setBulkMode(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    <option value="random">Random (khuyên dùng)</option>
                    <option value="sequential">Sequential</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Chế độ Egress (-64 / -6 / -4 / -46)</label>
                <select
                  value={bulkEgressMode}
                  onChange={(e) => setBulkEgressMode(e.target.value as '64' | '6' | '4' | '46')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                >
                  <option value="64">-64 — Ưu tiên IPv6, fallback IPv4 (mặc định)</option>
                  <option value="6">-6 — IPv6 thuần (từ chối đích chỉ có IPv4)</option>
                  <option value="4">-4 — IPv4 thuần (dùng IPv4 VPS)</option>
                  <option value="46">-46 — Ưu tiên IPv4, fallback IPv6</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Mật khẩu chung (để trống nếu tự sinh)</label>
                <input
                  type="text"
                  disabled={bulkRandPass}
                  value={bulkPass}
                  onChange={(e) => setBulkPass(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-40"
                />
                <label className="mt-2 inline-flex items-center gap-2 text-xs text-slate-300">
                  <input type="checkbox" checked={bulkRandPass} onChange={(e) => setBulkRandPass(e.target.checked)} />
                  Random mật khẩu riêng cho mỗi port
                </label>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Tự xoay IPv6 định kỳ (phút, 0 = tắt)</label>
                <input
                  type="number"
                  min={0}
                  value={bulkAutoRot}
                  onChange={(e) => setBulkAutoRot(Number(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div className="flex justify-end gap-2 pt-3">
                <button
                  type="button"
                  onClick={() => setShowBulk(false)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-sm font-semibold text-white cursor-pointer"
                >
                  {busy ? 'Đang tạo...' : 'Tạo ngay'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create VPN Proxy Modal */}
      {showCreateVPN && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
            <h3 className="text-lg font-bold text-white">Tạo VPN Geo-IPv4 Proxy trên {node.name}</h3>
            {vpnLeases.length === 0 ? (
              <div className="space-y-4">
                <p className="text-sm text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg p-3">
                  VPN Node này chưa được cấp Lease nào. Hãy vào mục <strong>Tài khoản VPN</strong> ở menu trái để thêm tài khoản HMA / NordVPN / ExpressVPN / ZoogVPN / Surfshark / file <code>.conf/.ovpn</code> và bấm <strong>Cấp Lease</strong> cho node này.
                </p>
                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => setShowCreateVPN(false)}
                    className="rounded-lg bg-slate-800 px-4 py-2 text-xs text-white cursor-pointer"
                  >
                    Đóng
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleCreateVPN} className="space-y-3">
                <div>
                  <label className="block text-xs text-slate-300 mb-1">VPN Lease đã cấp cho Node *</label>
                  <select
                    required
                    value={vpnLeaseId}
                    onChange={(e) => {
                      setVpnLeaseId(e.target.value);
                      void loadLocationsForLease(e.target.value);
                    }}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    {vpnLeases.map((l) => (
                      <option key={l.id} value={l.id}>
                        {l.account_name} ({l.provider.toUpperCase()}) · budget {l.seat_budget} seats · partition #{l.partition_index + 1}/{l.partition_total}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs text-slate-300 mb-1">
                    Vị trí / Quốc gia Exit IP {vpnLocLoading ? '(đang tải...)' : `(${filteredVpnLocs.length} vị trí)`} *
                  </label>
                  {vpnLocations.length > 5 && (
                    <input
                      type="text"
                      placeholder="Lọc quốc gia / thành phố (vd: US, Singapore, Japan...)"
                      value={vpnLocFilter}
                      onChange={(e) => setVpnLocFilter(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white mb-1.5"
                    />
                  )}
                  <select
                    required
                    value={vpnLocKey}
                    onChange={(e) => setVpnLocKey(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    {filteredVpnLocs.map((loc) => (
                      <option key={loc.key} value={loc.key}>
                        [{loc.country}] {loc.label} ({loc.provider === 'hma' && loc.server_count === 0 ? 'dynamic pool' : `${loc.server_count} server`}){loc.virtual ? ' [Virtual]' : ''}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Số lượng cổng</label>
                    <input
                      type="number"
                      min={1}
                      max={Math.max(1, node.max_proxies - node.proxy_count)}
                      value={vpnCount}
                      onChange={(e) => setVpnCount(Number(e.target.value))}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Giao thức</label>
                    <select
                      value={vpnProto}
                      onChange={(e) => setVpnProto(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    >
                      <option value="mixed">Mixed (SOCKS5 + HTTP + SOCKS4)</option>
                      <option value="socks5">SOCKS5</option>
                      <option value="http">HTTP/HTTPS</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Tiền tố Username</label>
                    <input
                      type="text"
                      value={vpnUser}
                      onChange={(e) => setVpnUser(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Mật khẩu (trống = tự sinh)</label>
                    <input
                      type="text"
                      value={vpnPass}
                      onChange={(e) => setVpnPass(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs text-slate-400 mb-1">Tự xoay server VPN định kỳ (phút, 0 = tắt)</label>
                  <input
                    type="number"
                    min={0}
                    value={vpnAutoRot}
                    onChange={(e) => setVpnAutoRot(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>

                <div className="text-[11px] text-slate-400 bg-slate-950/60 border border-slate-800 rounded-lg p-2.5">
                  Lưu ý v1: Proxy VPN hỗ trợ <strong>TCP-only</strong> (HTTP/HTTPS & SOCKS5 CONNECT) và tự chống rò DNS (ATYP=0x03) + Kill-Switch tuyệt đối.
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowCreateVPN(false)}
                    className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 cursor-pointer"
                  >
                    Hủy
                  </button>
                  <button
                    type="submit"
                    disabled={busy || !vpnLocKey}
                    className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                  >
                    {busy ? 'Đang khởi tạo...' : 'Tạo VPN Proxy'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Quick Rotate Link Modal */}
      {rotateLinkInfo && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-4">
            <h3 className="text-lg font-bold text-white">Quick Rotate Link — Port {rotateLinkInfo.port}</h3>
            <p className="text-xs text-slate-400">
              Token 128-bit (Hub chỉ lưu SHA-256), cooldown {isVPN ? '45s (xoay nền 202 Accepted)' : '15s'}, chống bot preview, phản hồi không lộ mật khẩu.
            </p>
            <div>
              <div className="text-xs text-slate-400 mb-1">GET Link (kèm ?go=1):</div>
              <div className="flex gap-2">
                <code className="flex-1 rounded bg-slate-950 border border-slate-800 p-2 text-xs text-emerald-300 break-all">
                  {rotateLinkInfo.url}
                </code>
                <button
                  onClick={() => void navigator.clipboard.writeText(rotateLinkInfo.url)}
                  className="rounded border border-slate-700 px-2.5 text-slate-300 hover:bg-slate-800 cursor-pointer"
                >
                  <Copy className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400 mb-1">POST Webhook:</div>
              <code className="block rounded bg-slate-950 border border-slate-800 p-2 text-xs text-sky-300 break-all">
                curl -X POST {rotateLinkInfo.post_url}
              </code>
            </div>
            <div className="flex justify-end">
              <button
                onClick={() => setRotateLinkInfo(null)}
                className="rounded-lg bg-slate-800 px-4 py-2 text-sm text-white cursor-pointer"
              >
                Đóng
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Restore Token Modal */}
      {restoreInfo && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-4">
            <h3 className="text-lg font-bold text-white">Khôi phục Node sang VPS mới (--restore-from-hub)</h3>
            <p className="text-xs text-slate-400">
              {isVPN
                ? 'Restore Token dùng 1 lần (hết hạn 1 giờ). Khi chạy trên VPS mới (VPN_ONLY=1), v6node-vpn sẽ giữ nguyên toàn bộ port + user:pass VPN, tự nhận lại lease từ Hub và bật lại các tunnel.'
                : 'Restore Token dùng 1 lần (hết hạn 1 giờ). Nếu VPS mới có prefix /64 khác, v6node giữ nguyên toàn bộ port + user:pass và tự sinh lại IPv6 trong prefix mới.'}
            </p>
            <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs text-amber-300 whitespace-pre-wrap">
              {restoreInfo.command}
            </pre>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => void navigator.clipboard.writeText(restoreInfo.command)}
                className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-200 cursor-pointer"
              >
                Copy lệnh
              </button>
              <button
                onClick={() => setRestoreInfo(null)}
                className="rounded-lg bg-slate-800 px-4 py-2 text-xs text-white cursor-pointer"
              >
                Đóng
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Dual Check Result Modal */}
      {checkResult && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-3 text-sm">
            <h3 className="text-lg font-bold text-white">Kết quả Kiểm tra 2 chiều — Port {checkResult.port}</h3>
            <div className="space-y-1.5 text-xs font-mono">
              <div>Expected IP: <span className="text-slate-200">{checkResult.expected_egress_ip}</span></div>
              <div>Observed IP: <span className="text-emerald-300">{checkResult.observed_egress_ip || '—'}</span></div>
              <div>Egress OK: <span className={checkResult.egress_ok ? 'text-emerald-400' : 'text-rose-400'}>{String(checkResult.egress_ok)} ({checkResult.egress_latency_ms}ms)</span></div>
              {checkResult.egress_error && <div className="text-rose-400">Egress Err: {checkResult.egress_error}</div>}
              <div>Hub Reachable: <span className={checkResult.reachable_from_hub ? 'text-emerald-400' : 'text-rose-400'}>{String(checkResult.reachable_from_hub ?? 'n/a')} ({checkResult.reach_latency_ms ?? 0}ms)</span></div>
              {checkResult.reach_error && <div className="text-rose-400">Reach Err: {checkResult.reach_error}</div>}
            </div>
            <div className="flex justify-end pt-2">
              <button onClick={() => setCheckResult(null)} className="rounded-lg bg-slate-800 px-4 py-2 text-xs text-white cursor-pointer">
                Đóng
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Rotation Logs Modal */}
      {logs && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-3">
            <h3 className="text-lg font-bold text-white">Lịch sử xoay IPv6 gần nhất ({node.name})</h3>
            <div className="max-h-80 overflow-y-auto border border-slate-800 rounded-lg">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-950 text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Thời gian</th>
                    <th className="px-3 py-2">Port</th>
                    <th className="px-3 py-2">IP cũ → IP mới</th>
                    <th className="px-3 py-2">Lý do</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 font-mono">
                  {logs.map((l) => (
                    <tr key={l.id}>
                      <td className="px-3 py-2 text-slate-400">{new Date(l.created_at).toLocaleString('vi-VN')}</td>
                      <td className="px-3 py-2 text-white">{l.port}</td>
                      <td className="px-3 py-2 text-emerald-300">{l.old_ip} → {l.new_ip}</td>
                      <td className="px-3 py-2 text-slate-300">{l.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex justify-end">
              <button onClick={() => setLogs(null)} className="rounded-lg bg-slate-800 px-4 py-2 text-xs text-white cursor-pointer">
                Đóng
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
