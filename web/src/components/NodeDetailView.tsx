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
  SlidersHorizontal,
  Moon,
  Zap,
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
  NodeDefaults,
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
  const [vpnAutoRot, setVpnAutoRot] = useState(-1);
  const [vpnIdleDisc, setVpnIdleDisc] = useState(-1);
  const [vpnRotateScope, setVpnRotateScope] = useState<'' | 'same_location' | 'same_country' | 'any_geo'>('');
  const [vpnLocLoading, setVpnLocLoading] = useState(false);

  // Node-level default rotation & idle-sleep policies (VPN defaults to 15 min idle sleep + Wake-on-Demand)
  const [nodeDefaults, setNodeDefaults] = useState<NodeDefaults>({
    default_auto_rotate_min: 0,
    default_vpn_rotate_scope: 'same_location',
    default_idle_disconnect_min: 15,
  });
  const [defAutoRot, setDefAutoRot] = useState(0);
  const [defIdleDisc, setDefIdleDisc] = useState(15);
  const [defRotScope, setDefRotScope] = useState<'same_location' | 'same_country' | 'any_geo'>('same_location');
  const [defApplyExisting, setDefApplyExisting] = useState(false);
  const defaultsLoadedRef = useRef(false);

  // Per-port Rotation Strategy, Idle Sleep & Geo Switch modal
  const [editPort, setEditPort] = useState<HubMirrorProxy | null>(null);
  const [editAutoRot, setEditAutoRot] = useState(-1);
  const [editIdleDisc, setEditIdleDisc] = useState(-1);
  const [editVpnLoc, setEditVpnLoc] = useState('');
  const [editRotateScope, setEditRotateScope] = useState<'' | 'same_location' | 'same_country' | 'any_geo' | 'pool'>('');
  const [editRotatePool, setEditRotatePool] = useState<string[]>([]);
  const [editLocs, setEditLocs] = useState<VPNLocation[]>([]);
  const [editLocFilter, setEditLocFilter] = useState('');
  const [editPoolFilter, setEditPoolFilter] = useState('');
  const [editLocLoading, setEditLocLoading] = useState(false);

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
      if (n.online) {
        const defs = await apiFetch<NodeDefaults>(`/api/v1/nodes/${nodeId}/defaults`).catch(() => null);
        if (defs) {
          setNodeDefaults(defs);
          if (!defaultsLoadedRef.current) {
            defaultsLoadedRef.current = true;
            setDefAutoRot(defs.default_auto_rotate_min || 0);
            setDefIdleDisc(defs.default_idle_disconnect_min || 0);
            const sc = defs.default_vpn_rotate_scope;
            setDefRotScope(sc === 'same_country' || sc === 'any_geo' ? sc : 'same_location');
          }
        }
      }
    } catch (err) {
      setMsg({ type: 'err', text: err instanceof Error ? err.message : 'Lỗi tải dữ liệu' });
    }
  };

  useEffect(() => {
    defaultsLoadedRef.current = false;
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
          idle_disconnect_min: Number(vpnIdleDisc),
          vpn_rotate_scope: vpnRotateScope,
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

  const openPortSettings = async (p: HubMirrorProxy) => {
    setEditPort(p);
    setEditAutoRot(p.auto_rotate_min ?? 0);
    setEditIdleDisc(p.idle_disconnect_min ?? 0);
    setEditVpnLoc(p.vpn_location || '');
    const sc = p.vpn_rotate_scope;
    setEditRotateScope(
      sc === 'same_location' || sc === 'same_country' || sc === 'any_geo' || sc === 'pool' ? sc : ''
    );
    setEditRotatePool(p.vpn_rotate_pool ? [...p.vpn_rotate_pool] : []);
    setEditLocFilter('');
    setEditPoolFilter('');
    setEditLocs([]);

    const isMultiGeoProvider = (prov?: string) => prov !== 'file' && prov !== 'warp' && prov !== 'microwarp';
    if ((isVPN || p.backend === 'vpn') && isMultiGeoProvider(p.vpn_provider) && p.vpn_lease_id) {
      const lease = vpnLeases.find((l) => l.id === p.vpn_lease_id);
      if (lease) {
        setEditLocLoading(true);
        try {
          const locs = await apiFetch<VPNLocation[]>(`/api/v1/vpn/accounts/${lease.account_id}/locations`);
          setEditLocs(locs);
        } catch {
          setEditLocs([]);
        } finally {
          setEditLocLoading(false);
        }
      }
    }
  };

  const handleSaveNodeDefaults = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const saved = await apiFetch<NodeDefaults>(`/api/v1/nodes/${nodeId}/defaults`, {
        method: 'PUT',
        body: {
          default_auto_rotate_min: Math.max(0, Number(defAutoRot) || 0),
          default_idle_disconnect_min: isVPN ? Math.max(0, Number(defIdleDisc) || 0) : 0,
          default_vpn_rotate_scope: isVPN ? defRotScope : undefined,
          apply_to_existing: defApplyExisting,
        },
      });
      setNodeDefaults(saved);
      setDefApplyExisting(false);
      notify(
        'ok',
        defApplyExisting
          ? 'Đã lưu cài đặt mặc định Node và áp dụng cho toàn bộ port hiện có!'
          : 'Đã lưu cài đặt mặc định cho Node!'
      );
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Lưu cài đặt mặc định thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleSleep = async (p: HubMirrorProxy) => {
    const isSleeping = p.vpn_state === 'sleeping';
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/proxies/${p.port}/${isSleeping ? 'wake' : 'sleep'}`, {
        method: 'POST',
      });
      notify(
        'ok',
        isSleeping
          ? `Đang đánh thức tunnel VPN port ${p.port}...`
          : `Đã tạm ngắt tunnel VPN port ${p.port} (chế độ ngủ, tự bật lại khi có traffic)`
      );
      window.setTimeout(() => void loadAll(), 1200);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Thao tác thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleSavePortSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editPort) return;
    const isPortVPN = isVPN || editPort.backend === 'vpn';
    if (isPortVPN && editRotateScope === 'pool' && editRotatePool.length === 0) {
      notify('err', 'Vui lòng chọn ít nhất 1 vị trí Geo trong danh sách xoay (pool)');
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        auto_rotate_min: Number(editAutoRot) < 0 ? -1 : Number(editAutoRot) || 0,
      };
      if (isPortVPN) {
        body.idle_disconnect_min = Number(editIdleDisc) < 0 ? -1 : Number(editIdleDisc) || 0;
        body.vpn_rotate_scope = editRotateScope;
        body.vpn_rotate_pool = editRotateScope === 'pool' ? editRotatePool : [];
        if (editVpnLoc && editVpnLoc !== editPort.vpn_location) {
          body.vpn_location = editVpnLoc;
        }
      }
      await apiFetch(`/api/v1/nodes/${nodeId}/proxies/${editPort.port}`, {
        method: 'PATCH',
        body,
      });
      const switchedGeo = isPortVPN && editVpnLoc && editVpnLoc !== editPort.vpn_location;
      setEditPort(null);
      notify(
        'ok',
        switchedGeo
          ? `Đã lưu cài đặt & đang đổi Geo port ${editPort.port} sang ${editVpnLoc} (chạy nền)...`
          : `Đã cập nhật chiến lược xoay & ngắt nhàn rỗi cho port ${editPort.port}`
      );
      await loadAll();
      if (switchedGeo) {
        window.setTimeout(() => void loadAll(), 2500);
      }
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Lưu cài đặt xoay thất bại');
    } finally {
      setBusy(false);
    }
  };

  const scopeName = (sc?: string): string => {
    switch (sc) {
      case 'same_country':
        return 'Cùng QG';
      case 'any_geo':
        return 'Toàn cầu';
      case 'pool':
        return 'Pool';
      default:
        return 'Cùng vị trí';
    }
  };

  const rotateScopeLabel = (p: HubMirrorProxy): string => {
    if (!p.vpn_rotate_scope) {
      return `${scopeName(nodeDefaults.default_vpn_rotate_scope)}*`;
    }
    if (p.vpn_rotate_scope === 'pool') {
      return `Pool (${p.vpn_rotate_pool?.length || 0} Geo)`;
    }
    return scopeName(p.vpn_rotate_scope);
  };

  const effectiveRotLabel = (val: number): string => {
    if (val < 0) {
      const eff = nodeDefaults.default_auto_rotate_min || 0;
      return eff > 0 ? `${eff}p*` : 'Tắt*';
    }
    return val > 0 ? `${val}p` : 'Tắt';
  };

  const effectiveIdleLabel = (val?: number): string => {
    const v = val ?? 0;
    if (v < 0) {
      const eff = nodeDefaults.default_idle_disconnect_min || 0;
      return eff > 0 ? `Ngắt ${eff}p*` : '';
    }
    return v > 0 ? `Ngắt ${v}p` : '';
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
      case 'sleeping':
        return <span className="rounded bg-indigo-500/15 border border-indigo-500/30 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-300 uppercase">ngủ (chờ traffic)</span>;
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

      {/* Node Default Rotation & Idle Auto-Sleep Settings */}
      <form
        onSubmit={handleSaveNodeDefaults}
        className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase text-slate-300">
            <SlidersHorizontal className="h-4 w-4 text-violet-400" />
            <span>
              Cài đặt mặc định của Node — Tự xoay IP {isVPN ? '& Tự ngắt VPN khi không dùng (Idle Sleep)' : ''}
            </span>
          </div>
          <span className="text-[11px] text-slate-400">
            Áp dụng cho port mới và các port để chế độ <strong>Theo mặc định Node (*)</strong>
          </span>
        </div>

        <div className={`grid grid-cols-1 ${isVPN ? 'md:grid-cols-4' : 'md:grid-cols-2'} gap-3`}>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Tự xoay IP mặc định (phút, 0 = tắt)</label>
            <input
              type="number"
              min={0}
              max={10080}
              value={defAutoRot}
              onChange={(e) => setDefAutoRot(Math.max(0, Number(e.target.value) || 0))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
            />
          </div>
          {isVPN && (
            <>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Chiến lược xoay VPN mặc định</label>
                <select
                  value={defRotScope}
                  onChange={(e) => setDefRotScope(e.target.value as 'same_location' | 'same_country' | 'any_geo')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                >
                  <option value="same_location">Cùng thành phố / vị trí</option>
                  <option value="same_country">Cùng quốc gia (đổi thành phố)</option>
                  <option value="any_geo">Ngẫu nhiên toàn cầu (đổi QG)</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Tự ngắt VPN khi rảnh (phút, 0 = luôn bật)
                </label>
                <input
                  type="number"
                  min={0}
                  max={10080}
                  value={defIdleDisc}
                  onChange={(e) => setDefIdleDisc(Math.max(0, Number(e.target.value) || 0))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                />
              </div>
            </>
          )}
          <div className="flex flex-col justify-end gap-1.5">
            <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={defApplyExisting}
                onChange={(e) => setDefApplyExisting(e.target.checked)}
              />
              Áp dụng cho toàn bộ port hiện có
            </label>
            <button
              type="submit"
              disabled={!node.online || busy}
              className="w-full rounded-lg bg-violet-600/90 hover:bg-violet-500 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
            >
              Lưu mặc định Node
            </button>
          </div>
        </div>
        {isVPN && (
          <div className="text-[11px] text-slate-400">
            Khi bật <strong>Tự ngắt VPN khi rảnh</strong>, các port không có traffic quá số phút đã đặt sẽ tự tắt <code>sing-box</code> để giải phóng RAM & seat VPN, và <strong>tự đánh thức ngay (Wake-on-Demand)</strong> khi có kết nối mới gửi vào port.
          </div>
        )}
      </form>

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
                          <div className="text-[10px] text-slate-400 flex flex-wrap items-center gap-1.5">
                            <span>{p.vpn_provider?.toUpperCase()} · {p.vpn_location || '—'} · gen #{p.generation}</span>
                            <button
                              type="button"
                              onClick={() => void openPortSettings(p)}
                              title="Cài đặt tự xoay IP, chiến lược xoay, tự ngắt nhàn rỗi & đổi Geo"
                              className="rounded border border-slate-700/80 bg-slate-950/80 hover:border-violet-500/60 px-1.5 py-0.5 text-[10px] text-violet-300 font-sans cursor-pointer"
                            >
                              {effectiveRotLabel(p.auto_rotate_min)}
                              {p.vpn_provider !== 'file' && p.vpn_provider !== 'warp' && p.vpn_provider !== 'microwarp'
                                ? ` · ${rotateScopeLabel(p)}`
                                : ''}
                              {p.vpn_provider !== 'microwarp' && effectiveIdleLabel(p.idle_disconnect_min)
                                ? ` · ${effectiveIdleLabel(p.idle_disconnect_min)}`
                                : ''}
                            </button>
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
                            <button
                              type="button"
                              onClick={() => void openPortSettings(p)}
                              title="Cài đặt tự xoay IP cho port này"
                              className="rounded border border-slate-700/80 bg-slate-950/80 hover:border-sky-500/60 px-1.5 py-0.5 text-[10px] text-sky-300 font-sans cursor-pointer"
                            >
                              Tự xoay: {effectiveRotLabel(p.auto_rotate_min)}
                            </button>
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
                        onClick={() => void openPortSettings(p)}
                        disabled={!node.online || busy}
                        title={isVPN ? 'Cài đặt xoay IP, tự ngắt VPN & đổi Geo' : 'Cài đặt tự xoay IP cho port'}
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-violet-300 cursor-pointer"
                      >
                        <SlidersHorizontal className="h-3.5 w-3.5" />
                      </button>
                      {(isVPN || p.backend === 'vpn') && p.vpn_provider !== 'microwarp' && (
                        <button
                          onClick={() => void handleToggleSleep(p)}
                          disabled={!node.online || busy}
                          title={p.vpn_state === 'sleeping' ? 'Đánh thức tunnel VPN ngay' : 'Tạm ngắt tunnel VPN (ngủ chờ traffic)'}
                          className={`rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 cursor-pointer ${
                            p.vpn_state === 'sleeping' ? 'text-emerald-300' : 'text-indigo-300'
                          }`}
                        >
                          {p.vpn_state === 'sleeping' ? <Zap className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                        </button>
                      )}
                      <button
                        onClick={() => void handleRotate([p.port], false, false)}
                        disabled={!node.online || busy}
                        title={isVPN ? 'Đổi IP VPN (theo chiến lược xoay của port)' : 'Xoay IPv6 (<5ms)'}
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
                    <option value="mixed">Mixed (SOCKS5 + HTTP)</option>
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
                  VPN Node này chưa được cấp Lease nào. Hãy vào mục <strong>Tài khoản VPN</strong> ở menu trái để thêm tài khoản HMA / NordVPN / ExpressVPN / ZoogVPN / Surfshark / Cloudflare WARP / MicroWARP / file <code>.conf/.ovpn</code> và bấm <strong>Cấp Lease</strong> cho node này.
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
                      <option value="mixed">Mixed (SOCKS5 + HTTP)</option>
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

                <div className="grid grid-cols-3 gap-2.5">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Tự xoay (phút, -1=mặc định Node)</label>
                    <input
                      type="number"
                      min={-1}
                      value={vpnAutoRot}
                      onChange={(e) => setVpnAutoRot(Number(e.target.value))}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Ngắt rảnh (phút, -1=Node)</label>
                    <input
                      type="number"
                      min={-1}
                      value={vpnIdleDisc}
                      onChange={(e) => setVpnIdleDisc(Number(e.target.value))}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Chiến lược xoay IP</label>
                    <select
                      value={vpnRotateScope}
                      onChange={(e) => setVpnRotateScope(e.target.value as '' | 'same_location' | 'same_country' | 'any_geo')}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
                    >
                      <option value="">Theo mặc định Node</option>
                      <option value="same_location">Cùng thành phố / vị trí</option>
                      <option value="same_country">Cùng quốc gia (đổi TP)</option>
                      <option value="any_geo">Toàn cầu (đổi quốc gia)</option>
                    </select>
                  </div>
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

      {/* Per-Port Rotation Strategy & Geo Switch Modal */}
      {editPort && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 overflow-y-auto">
          <div className="w-full max-w-xl rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-lg font-bold text-white">
                  Chiến lược xoay IP {isVPN || editPort.backend === 'vpn' ? '& Đổi Geo' : ''} — Port {editPort.port}
                </h3>
                <p className="text-xs text-slate-400">
                  Giữ nguyên port, tài khoản <code>{editPort.username}</code> và Quick Rotate Link.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditPort(null)}
                className="rounded-lg border border-slate-700 p-1.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSavePortSettings} className="space-y-4">
              {/* Auto-rotate timer */}
              <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase text-slate-300">Tự xoay IP định kỳ</span>
                  <span className="text-[11px] text-slate-400">
                    Mặc định Node: {nodeDefaults.default_auto_rotate_min > 0 ? `${nodeDefaults.default_auto_rotate_min} phút` : 'Tắt'}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-sm text-slate-200">
                  <span>Tự xoay mỗi</span>
                  <input
                    type="number"
                    min={-1}
                    max={10080}
                    value={editAutoRot}
                    onChange={(e) => setEditAutoRot(Math.max(-1, Number(e.target.value) || 0))}
                    className="w-24 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-center font-mono text-white"
                  />
                  <span>phút</span>
                  <span className="text-xs text-slate-400">
                    ({editAutoRot < 0
                      ? `Theo Node (${nodeDefaults.default_auto_rotate_min > 0 ? nodeDefaults.default_auto_rotate_min + 'p' : 'Tắt'})`
                      : editAutoRot === 0
                      ? 'Đang tắt riêng'
                      : `Riêng port này: mỗi ${editAutoRot} phút`})
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { v: -1, label: 'Theo mặc định Node' },
                    { v: 0, label: 'Tắt' },
                    { v: 5, label: '5 phút' },
                    { v: 15, label: '15 phút' },
                    { v: 30, label: '30 phút' },
                    { v: 60, label: '60 phút' },
                  ].map((opt) => (
                    <button
                      key={opt.v}
                      type="button"
                      onClick={() => setEditAutoRot(opt.v)}
                      className={`rounded-md border px-2.5 py-1 text-xs cursor-pointer ${
                        editAutoRot === opt.v
                          ? 'border-emerald-500 bg-emerald-500/15 text-emerald-200 font-semibold'
                          : 'border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {(isVPN || editPort.backend === 'vpn') && editPort.vpn_provider === 'microwarp' && (
                <div className="rounded-xl border border-teal-500/30 bg-teal-500/10 p-3.5 text-xs text-teal-200">
                  Port này đang nối thẳng tới <strong>MicroWARP Sidecar cục bộ</strong> với <strong>0 tiến trình sing-box</strong> (~0MB RAM trên mỗi port), nên luôn sẵn sàng và không cần chế độ tự ngắt nhàn rỗi (Idle Sleep).
                </div>
              )}

              {(isVPN || editPort.backend === 'vpn') && editPort.vpn_provider !== 'microwarp' && (
                /* Idle auto-disconnect VPN tunnel (Wake-on-Demand) */
                <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold uppercase text-indigo-300">
                      Tự ngắt kết nối VPN khi không dùng (Idle Sleep)
                    </span>
                    <span className="text-[11px] text-slate-400">
                      Mặc định Node: {nodeDefaults.default_idle_disconnect_min > 0 ? `${nodeDefaults.default_idle_disconnect_min} phút` : 'Luôn giữ'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-sm text-slate-200">
                    <span>Tự tắt tunnel sau</span>
                    <input
                      type="number"
                      min={-1}
                      max={10080}
                      value={editIdleDisc}
                      onChange={(e) => setEditIdleDisc(Math.max(-1, Number(e.target.value) || 0))}
                      className="w-24 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-center font-mono text-white"
                    />
                    <span>phút rảnh</span>
                    <span className="text-xs text-slate-400">
                      ({editIdleDisc < 0
                        ? `Theo Node (${nodeDefaults.default_idle_disconnect_min > 0 ? nodeDefaults.default_idle_disconnect_min + 'p' : 'Luôn bật'})`
                        : editIdleDisc === 0
                        ? 'Luôn giữ kết nối'
                        : `Tự ngắt sau ${editIdleDisc}p không traffic`})
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {[
                      { v: -1, label: 'Theo mặc định Node' },
                      { v: 0, label: 'Luôn giữ (0)' },
                      { v: 5, label: '5 phút' },
                      { v: 15, label: '15 phút' },
                      { v: 30, label: '30 phút' },
                      { v: 60, label: '60 phút' },
                    ].map((opt) => (
                      <button
                        key={opt.v}
                        type="button"
                        onClick={() => setEditIdleDisc(opt.v)}
                        className={`rounded-md border px-2.5 py-1 text-xs cursor-pointer ${
                          editIdleDisc === opt.v
                            ? 'border-indigo-500 bg-indigo-500/15 text-indigo-200 font-semibold'
                            : 'border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Khi port ngủ, <code>sing-box</code> sẽ tắt để không treo seat VPN & RAM; khi có client gọi lại vào port, tunnel tự bật lại ngay (Wake-on-Demand).
                  </p>
                </div>
              )}

              {(isVPN || editPort.backend === 'vpn') &&
                editPort.vpn_provider !== 'file' &&
                editPort.vpn_provider !== 'warp' &&
                editPort.vpn_provider !== 'microwarp' && (
                <>
                  {/* Switch Geo immediately */}
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold uppercase text-violet-300">Đổi vị trí Geo ngay</span>
                      <span className="text-[11px] text-slate-400 font-mono">
                        Hiện tại: {editPort.vpn_location || '—'}
                      </span>
                    </div>
                    {editLocLoading ? (
                      <div className="text-xs text-slate-400 py-2">Đang tải danh sách vị trí Geo...</div>
                    ) : (
                      <>
                        {editLocs.length > 5 && (
                          <input
                            type="text"
                            placeholder="Tìm quốc gia / thành phố (vd: US, Japan, Singapore...)"
                            value={editLocFilter}
                            onChange={(e) => setEditLocFilter(e.target.value)}
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                          />
                        )}
                        <select
                          value={editVpnLoc}
                          onChange={(e) => setEditVpnLoc(e.target.value)}
                          className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
                        >
                          {editLocs
                            .filter((l) => {
                              const q = editLocFilter.trim().toLowerCase();
                              if (!q) return true;
                              return `${l.country} ${l.country_name} ${l.city} ${l.label} ${l.key}`.toLowerCase().includes(q);
                            })
                            .map((l) => (
                              <option key={l.key} value={l.key}>
                                [{l.country}] {l.label} ({l.provider === 'hma' && l.server_count === 0 ? 'dynamic pool' : `${l.server_count} server`}){l.virtual ? ' [Virtual]' : ''}
                              </option>
                            ))}
                        </select>
                        {editVpnLoc && editVpnLoc !== editPort.vpn_location && (
                          <div className="text-[11px] text-amber-300">
                            Khi bấm Lưu, port {editPort.port} sẽ tự động chuyển tunnel sang <strong>{editVpnLoc}</strong> (giữ nguyên port & user:pass).
                          </div>
                        )}
                      </>
                    )}
                  </div>

                  {/* Rotation Strategy */}
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-2.5">
                    <div className="text-xs font-semibold uppercase text-sky-300">
                      Chiến lược khi xoay IP (nút Đổi IP / Tự xoay / Quick Rotate Link)
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      {(
                        [
                          { id: '', title: `Theo mặc định Node (${scopeName(nodeDefaults.default_vpn_rotate_scope)})`, desc: 'Tự cập nhật khi bạn đổi mặc định của Node' },
                          { id: 'same_location', title: 'Cùng thành phố / vị trí', desc: 'Đổi IP khác trong cùng vị trí hiện tại' },
                          { id: 'same_country', title: 'Cùng quốc gia (đổi thành phố)', desc: 'Xoay ngẫu nhiên sang thành phố khác cùng QG' },
                          { id: 'any_geo', title: 'Ngẫu nhiên toàn cầu', desc: 'Đổi sang quốc gia/thành phố khác bất kỳ' },
                          { id: 'pool', title: 'Danh sách Geo tùy chọn', desc: 'Chỉ xoay vòng trong các vị trí bạn tick chọn' },
                        ] as const
                      ).map((st) => (
                        <button
                          key={st.id}
                          type="button"
                          onClick={() => setEditRotateScope(st.id)}
                          className={`rounded-lg border p-2.5 text-left cursor-pointer transition ${
                            editRotateScope === st.id
                              ? 'border-sky-500 bg-sky-500/15 text-white'
                              : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-600'
                          }`}
                        >
                          <div className="text-xs font-semibold">{st.title}</div>
                          <div className="text-[10px] text-slate-400 mt-0.5">{st.desc}</div>
                        </button>
                      ))}
                    </div>

                    {editRotateScope === 'pool' && (
                      <div className="space-y-2 pt-1">
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="text-slate-300">
                            Đã chọn <strong className="text-emerald-300">{editRotatePool.length}</strong> vị trí xoay vòng
                          </span>
                          <div className="space-x-2">
                            {editVpnLoc && !editRotatePool.includes(editVpnLoc) && (
                              <button
                                type="button"
                                onClick={() => setEditRotatePool([...editRotatePool, editVpnLoc])}
                                className="text-sky-400 hover:underline cursor-pointer"
                              >
                                + Thêm vị trí hiện tại
                              </button>
                            )}
                            {editRotatePool.length > 0 && (
                              <button
                                type="button"
                                onClick={() => setEditRotatePool([])}
                                className="text-rose-400 hover:underline cursor-pointer"
                              >
                                Bỏ chọn hết
                              </button>
                            )}
                          </div>
                        </div>
                        <input
                          type="text"
                          placeholder="Lọc vị trí để tick vào pool..."
                          value={editPoolFilter}
                          onChange={(e) => setEditPoolFilter(e.target.value)}
                          className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                        />
                        <div className="max-h-44 overflow-y-auto rounded-lg border border-slate-800 bg-slate-900 divide-y divide-slate-800/70">
                          {editLocs
                            .filter((l) => {
                              const q = editPoolFilter.trim().toLowerCase();
                              if (!q) return true;
                              return `${l.country} ${l.country_name} ${l.city} ${l.label} ${l.key}`.toLowerCase().includes(q);
                            })
                            .slice(0, 120)
                            .map((l) => {
                              const checked = editRotatePool.includes(l.key);
                              return (
                                <label
                                  key={l.key}
                                  className="flex items-center gap-2 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800/50 cursor-pointer"
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={(e) => {
                                      if (e.target.checked) {
                                        setEditRotatePool([...editRotatePool, l.key]);
                                      } else {
                                        setEditRotatePool(editRotatePool.filter((k) => k !== l.key));
                                      }
                                    }}
                                  />
                                  <span className="font-mono text-[10px] text-amber-300">[{l.country}]</span>
                                  <span className="truncate">{l.label}</span>
                                </label>
                              );
                            })}
                        </div>
                      </div>
                    )}
                  </div>
                </>
              )}

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setEditPort(null)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                >
                  {busy ? 'Đang lưu...' : 'Lưu cài đặt'}
                </button>
              </div>
            </form>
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
