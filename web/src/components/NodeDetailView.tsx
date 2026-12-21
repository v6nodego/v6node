import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  ArrowLeftRight,
  ArrowUp,
  ArrowDown,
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
  Network,
  Laptop,
  Radio,
  Unlink,
  Undo2,
  ArrowUpCircle,
  Terminal,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, formatBytes } from '../api';
import {
  COPY_FORMAT_OPTIONS,
  ProxyCopyFormat,
  ProxyHostMode,
  copyFormatDisplayLabel,
  copyTextSafe,
  formatProxyLine,
  loadCopyFormat,
  loadCopyHostMode,
  saveCopyFormat,
  saveCopyHostMode,
} from '../proxyFormat';
import {
  AsyncJobResponse,
  AsyncRotateResponse,
  ExitCapabilities,
  FleetUpdateStatus,
  HubDomain,
  HubMirrorProxy,
  HubNode,
  NodeDefaults,
  ProxyCheckResult,
  RelayAttachment,
  RotationLog,
  VPNAccountLease,
  VPNLocation,
} from '../types';
import { isOutdatedVer, normalizeVer } from '../semver';
import { Toast } from './Toast';
import { MoveProxyPortButton, MoveProxyPortModal } from './MoveProxyPortModal';
import { LiveLogModal } from './LiveLogModal';
import {
  CreatePolicyFields,
  CreatePolicyState,
  EMPTY_CREATE_POLICY,
  ProxyPolicyBadges,
  ProxyQuotaModal,
  buildCreatePolicyPayload,
} from './ProxyQuotaModal';
import { JobProgressBanner } from './JobProgressBanner';
import { VPNSourceForwardModal, formatForwardRemaining } from './VPNSourceForwardModal';
import { ProxyCredentialsModal } from './ProxyCredentialsModal';
import {
  MIN_PROXY_PASSWORD_LEN,
  checkProxyPassword,
  generateStrongPassword,
  validateProxyUsername,
} from '../proxyCredentials';

interface Props {
  nodeId: string;
  onBack: () => void;
}

export const NodeDetailView: React.FC<Props> = ({ nodeId, onBack }) => {
  const [node, setNode] = useState<HubNode | null>(null);
  const [proxies, setProxies] = useState<HubMirrorProxy[]>([]);
  const [movePortProxy, setMovePortProxy] = useState<HubMirrorProxy | null>(null);
  const [domains, setDomains] = useState<HubDomain[]>([]);
  const [allNodes, setAllNodes] = useState<HubNode[]>([]);
  const [relayAttachments, setRelayAttachments] = useState<RelayAttachment[]>([]);
  const [attachPartnerId, setAttachPartnerId] = useState('');
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [search, setSearch] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [copyFormat, setCopyFormat] = useState<ProxyCopyFormat>(() => loadCopyFormat());
  const [copyHostMode, setCopyHostMode] = useState<ProxyHostMode>(() => loadCopyHostMode());
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(100);
  const [msg, setMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [probingExit, setProbingExit] = useState(false);
  const [jobRefreshKey, setJobRefreshKey] = useState(0);
  const [hubTargetVer, setHubTargetVer] = useState('');
  const [updatingNode, setUpdatingNode] = useState(false);

  // Create Relay Proxy modal (for Relay Node & NAT Exit Node)
  const [showCreateRelay, setShowCreateRelay] = useState(false);
  const [relayPartnerId, setRelayPartnerId] = useState('');
  const [relayCount, setRelayCount] = useState(1);
  const [relayProto, setRelayProto] = useState('mixed');
  const [relayUser, setRelayUser] = useState('rx');
  const [relayPass, setRelayPass] = useState('');
  const [relayRandPass, setRelayRandPass] = useState(false);
  const [relayEgressMode, setRelayEgressMode] = useState<'64' | '6' | '4' | '46'>('64');
  const [relayIPv6Mode, setRelayIPv6Mode] = useState<'random' | 'sequential'>('random');
  const [relayAutoRot, setRelayAutoRot] = useState(0);
  const [relayStrategy, setRelayStrategy] = useState<'pinned' | 'failover' | 'round_robin' | 'least_conns' | 'lowest_latency' | 'random'>('pinned');
  const [relayPoolScope, setRelayPoolScope] = useState<'explicit' | 'all_attached' | 'tag'>('explicit');
  const [relayExitPool, setRelayExitPool] = useState<string[]>([]);
  const [relayTagFilter, setRelayTagFilter] = useState('');
  const [relayFailbackMode, setRelayFailbackMode] = useState<'auto' | 'sticky'>('auto');
  const [relayRotateMode, setRelayRotateMode] = useState<'ipv6_then_exit' | 'switch_exit' | 'same_exit_only'>('ipv6_then_exit');

  // NAT Exit Node max concurrent connections cap (0 = unlimited)
  const [exitMaxConns, setExitMaxConns] = useState(0);
  const exitLimitsLoadedRef = useRef(false);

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
  const [vpnWarpEndpoint, setVpnWarpEndpoint] = useState('');
  const [vpnMwSocksAddr, setVpnMwSocksAddr] = useState('127.0.0.1:1080');
  const [vpnMwProtocol, setVpnMwProtocol] = useState<'masque' | 'wg'>('masque');
  const [vpnMwUser, setVpnMwUser] = useState('');
  const [vpnMwPass, setVpnMwPass] = useState('');
  const [vpnMwCopied, setVpnMwCopied] = useState(false);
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
  // Relay port live strategy editor fields
  const [editRelayPrimaryExit, setEditRelayPrimaryExit] = useState('');
  const [editRelayStrategy, setEditRelayStrategy] = useState<'pinned' | 'failover' | 'round_robin' | 'least_conns' | 'lowest_latency' | 'random'>('pinned');
  const [editRelayPoolScope, setEditRelayPoolScope] = useState<'explicit' | 'all_attached' | 'tag'>('explicit');
  const [editRelayExitPool, setEditRelayExitPool] = useState<string[]>([]);
  const [editRelayTagFilter, setEditRelayTagFilter] = useState('');
  const [editRelayFailback, setEditRelayFailback] = useState<'auto' | 'sticky'>('auto');
  const [editRelayRotateMode, setEditRelayRotateMode] = useState<'ipv6_then_exit' | 'switch_exit' | 'same_exit_only'>('ipv6_then_exit');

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

  // Quick rotate link / restore / check / logs / credentials / quota popups
  const [switchForwardPort, setSwitchForwardPort] = useState<HubMirrorProxy | null>(null);
  const [credEditPort, setCredEditPort] = useState<HubMirrorProxy | null>(null);
  const [showLiveLogs, setShowLiveLogs] = useState(false);
  const [createPolicy, setCreatePolicy] = useState<CreatePolicyState>(EMPTY_CREATE_POLICY);
  const [quotaEditTarget, setQuotaEditTarget] = useState<{
    nodeId: string;
    nodeName: string;
    proxy?: HubMirrorProxy;
    bulkPorts?: number[];
  } | null>(null);
  const [rotateLinkInfo, setRotateLinkInfo] = useState<{ port: number; url: string; post_url: string } | null>(null);
  const [restoreInfo, setRestoreInfo] = useState<{ restore_token: string; command: string } | null>(null);
  const [checkResult, setCheckResult] = useState<ProxyCheckResult | null>(null);
  const [logs, setLogs] = useState<RotationLog[] | null>(null);

  const loadAll = async () => {
    try {
      const [n, pr, doms, ns] = await Promise.all([
        apiFetch<HubNode>(`/api/v1/nodes/${nodeId}`),
        apiFetch<HubMirrorProxy[]>(`/api/v1/nodes/${nodeId}/proxies`),
        apiFetch<HubDomain[]>('/api/v1/domains').catch(() => [] as HubDomain[]),
        apiFetch<HubNode[]>('/api/v1/nodes').catch(() => [] as HubNode[]),
      ]);
      setNode(n);
      setProxies(pr);
      setDomains(doms);
      setAllNodes(ns);
      setDnsDomainId(n.domain_id || '');
      setDnsSub(n.subdomain || '');
      setPortStart(n.port_start);
      setMaxProxies(n.max_proxies);
      setEditName(n.name);
      setEditTags((n.tags || []).join(', '));
      if (n.node_kind === 'exit' && !exitLimitsLoadedRef.current) {
        exitLimitsLoadedRef.current = true;
        setExitMaxConns(n.exit_max_conns || 0);
      }
      const up = await apiFetch<FleetUpdateStatus>('/api/v1/updates/status').catch(() => null);
      if (up?.hub_version) {
        setHubTargetVer(up.hub_version);
      }
      if (n.node_kind === 'vpn') {
        const ls = await apiFetch<VPNAccountLease[]>(`/api/v1/nodes/${nodeId}/vpn/leases`).catch(() => [] as VPNAccountLease[]);
        setVpnLeases(ls);
      }
      if (n.node_kind === 'relay' || n.node_kind === 'exit') {
        const qParam = n.node_kind === 'relay' ? `relay_id=${encodeURIComponent(nodeId)}` : `exit_id=${encodeURIComponent(nodeId)}`;
        const atts = await apiFetch<RelayAttachment[]>(`/api/v1/relays/attachments?${qParam}`).catch(() => [] as RelayAttachment[]);
        setRelayAttachments(atts);
      }
      if (n.online && (n.node_kind === 'vpn' || !n.node_kind || n.node_kind === 'ipv6')) {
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
    exitLimitsLoadedRef.current = false;
    void loadAll();
  }, [nodeId]);

  useEffect(() => {
    if (node?.node_kind !== 'vpn' && node?.node_kind !== 'relay' && node?.node_kind !== 'exit') return;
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
    const initialSource = vpnLeases[0]?.id || 'auto-warp';
    setVpnLeaseId(initialSource);
    setVpnLocFilter('');
    setVpnWarpEndpoint('');
    setVpnMwSocksAddr('127.0.0.1:1080');
    setVpnMwProtocol('masque');
    setVpnMwUser('');
    setVpnMwPass('');
    setVpnMwCopied(false);
    setVpnCount(1);
    setShowCreateVPN(true);
    if (initialSource !== 'auto-warp' && initialSource !== 'local-microwarp') {
      void loadLocationsForLease(initialSource, vpnLeases);
    } else {
      setVpnLocations([]);
      setVpnLocKey('');
    }
  };

  const handleCreateVPN = async (e: React.FormEvent) => {
    e.preventDefault();
    const isAutoWarp = vpnLeaseId === 'auto-warp';
    const isLocalMW = vpnLeaseId === 'local-microwarp';
    const isLocalMode = isAutoWarp || isLocalMW;
    if (!vpnLeaseId || (!isLocalMode && !vpnLocKey)) return;
    if (vpnUser.trim()) {
      const uErr = validateProxyUsername(vpnUser);
      if (uErr) {
        notify('err', uErr);
        return;
      }
    }
    if (vpnPass) {
      const pChk = checkProxyPassword(vpnPass);
      if (!pChk.ok) {
        notify('err', pChk.error || 'Mật khẩu proxy chưa đạt yêu cầu');
        return;
      }
    }
    const pol = buildCreatePolicyPayload(createPolicy);
    if (pol.error) {
      notify('err', pol.error);
      return;
    }
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/vpn/proxies`, {
        method: 'POST',
        body: isAutoWarp
          ? {
              auto_warp: true,
              warp_endpoint: vpnWarpEndpoint.trim() || undefined,
              count: Number(vpnCount),
              protocol: vpnProto,
              username: vpnUser.trim(),
              password: vpnPass,
              auto_rotate_min: Number(vpnAutoRot),
              idle_disconnect_min: Number(vpnIdleDisc),
              ...pol.payload,
            }
          : isLocalMW
          ? {
              local_microwarp: true,
              microwarp_socks_addr: vpnMwSocksAddr.trim() || '127.0.0.1:1080',
              microwarp_protocol: vpnMwProtocol,
              microwarp_username: vpnMwUser.trim() || undefined,
              microwarp_password: vpnMwPass || undefined,
              count: Number(vpnCount),
              protocol: vpnProto,
              username: vpnUser.trim(),
              password: vpnPass,
              auto_rotate_min: Number(vpnAutoRot),
              ...pol.payload,
            }
          : {
              lease_id: vpnLeaseId,
              location_key: vpnLocKey,
              count: Number(vpnCount),
              protocol: vpnProto,
              username: vpnUser.trim(),
              password: vpnPass,
              auto_rotate_min: Number(vpnAutoRot),
              idle_disconnect_min: Number(vpnIdleDisc),
              vpn_rotate_scope: vpnRotateScope,
              ...pol.payload,
            },
      });
      setShowCreateVPN(false);
      setCreatePolicy(EMPTY_CREATE_POLICY);
      notify(
        'ok',
        isAutoWarp
          ? `Đã khởi tạo ${vpnCount} Cloudflare WARP proxy (Node đang tự đăng ký thiết bị & xác minh Exit IP)...`
          : isLocalMW
          ? `Đã khởi tạo ${vpnCount} MicroWARP Sidecar proxy (đang nối 127.0.0.1 & xác minh Exit IP)...`
          : `Đã khởi tạo ${vpnCount} VPN proxy (đang kết nối & xác minh Exit IP)...`
      );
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
    if (bulkUser.trim()) {
      const uErr = validateProxyUsername(bulkUser);
      if (uErr) {
        notify('err', uErr);
        return;
      }
    }
    if (!bulkRandPass && bulkPass) {
      const pChk = checkProxyPassword(bulkPass);
      if (!pChk.ok) {
        notify('err', pChk.error || 'Mật khẩu proxy chưa đạt yêu cầu');
        return;
      }
    }
    const pol = buildCreatePolicyPayload(createPolicy);
    if (pol.error) {
      notify('err', pol.error);
      return;
    }
    setBusy(true);
    try {
      const res = await apiFetch<Partial<AsyncJobResponse>>(`/api/v1/nodes/${nodeId}/proxies/bulk`, {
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
          ...pol.payload,
        },
      });
      setShowBulk(false);
      setCreatePolicy(EMPTY_CREATE_POLICY);
      if (res?.accepted) {
        setJobRefreshKey((k) => k + 1);
        notify('ok', res.message || `Đã đưa yêu cầu tạo ${bulkCount} proxy vào hàng đợi xử lý nền!`);
      } else {
        notify('ok', `Đã tạo thành công ${bulkCount} proxy!`);
        await loadAll();
      }
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Lỗi tạo proxy');
    } finally {
      setBusy(false);
    }
  };

  const openCreateRelayModal = () => {
    if (!node) return;
    const isExitKind = node.node_kind === 'exit';
    let defaultPartner = '';
    if (isExitKind) {
      defaultPartner =
        relayAttachments.find((a) => a.connected)?.relay_node_id ||
        relayAttachments[0]?.relay_node_id ||
        allNodes.find((n) => n.node_kind === 'relay' && n.online)?.id ||
        allNodes.find((n) => n.node_kind === 'relay')?.id ||
        '';
      setRelayEgressMode(node.ipv6_multi_ready ? '64' : '4');
      setRelayCount(node.ipv6_multi_ready ? 3 : 1);
    } else {
      const firstAtt = relayAttachments.find((a) => a.connected) || relayAttachments[0];
      defaultPartner =
        firstAtt?.exit_node_id ||
        allNodes.find((n) => n.node_kind === 'exit' && n.online)?.id ||
        allNodes.find((n) => n.node_kind === 'exit')?.id ||
        '';
      const exitObj = allNodes.find((n) => n.id === defaultPartner);
      setRelayEgressMode(exitObj?.ipv6_multi_ready ? '64' : '4');
      setRelayCount(exitObj?.ipv6_multi_ready ? 3 : 1);
    }
    setRelayPartnerId(defaultPartner);
    setRelayProto('mixed');
    setRelayUser('rx');
    setRelayPass('');
    setRelayRandPass(false);
    setRelayIPv6Mode('random');
    setRelayAutoRot(0);
    setRelayStrategy('pinned');
    setRelayPoolScope('explicit');
    setRelayExitPool(isExitKind ? [node.id] : defaultPartner ? [defaultPartner] : []);
    setRelayTagFilter('');
    setRelayFailbackMode('auto');
    setRelayRotateMode('ipv6_then_exit');
    setShowCreateRelay(true);
  };

  const toggleOrderedPoolItem = (list: string[], id: string): string[] =>
    list.includes(id) ? list.filter((x) => x !== id) : [...list, id];

  const moveOrderedPoolItem = (list: string[], idx: number, dir: -1 | 1): string[] => {
    const next = idx + dir;
    if (next < 0 || next >= list.length) return list;
    const cp = [...list];
    const tmp = cp[idx];
    cp[idx] = cp[next];
    cp[next] = tmp;
    return cp;
  };

  const handleSaveExitMaxConns = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const cap = Math.max(0, Number(exitMaxConns) || 0);
      await apiFetch(`/api/v1/nodes/${nodeId}`, {
        method: 'PATCH',
        body: { exit_max_conns: cap },
      });
      setExitMaxConns(cap);
      notify(
        'ok',
        cap > 0
          ? `Đã giới hạn tối đa ${cap} kết nối đồng thời trên NAT Exit Node (đã đồng bộ tới Relay)`
          : 'Đã gỡ giới hạn kết nối tối đa (không giới hạn) trên NAT Exit Node'
      );
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Cập nhật giới hạn kết nối thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateRelayProxies = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!node) return;
    const isExitKind = node.node_kind === 'exit';
    if (isExitKind && !relayPartnerId) return;
    const isMultiExit = relayStrategy !== 'pinned';
    const parsedTags = relayTagFilter
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (!isExitKind && !isMultiExit && !relayPartnerId) {
      notify('err', 'Vui lòng chọn NAT Exit Node cho chiến lược cố định (Pinned)');
      return;
    }
    if (isMultiExit && relayPoolScope === 'explicit' && relayExitPool.length === 0 && !relayPartnerId) {
      notify('err', 'Vui lòng chọn ít nhất 1 NAT Exit Node trong danh sách Pool');
      return;
    }
    if (isMultiExit && relayPoolScope === 'tag' && parsedTags.length === 0) {
      notify('err', 'Vui lòng nhập ít nhất 1 tag khi chọn phạm vi lọc theo Tag');
      return;
    }
    if (relayUser.trim()) {
      const uErr = validateProxyUsername(relayUser);
      if (uErr) {
        notify('err', uErr);
        return;
      }
    }
    if (!relayRandPass && relayPass) {
      const pChk = checkProxyPassword(relayPass);
      if (!pChk.ok) {
        notify('err', pChk.error || 'Mật khẩu proxy chưa đạt yêu cầu');
        return;
      }
    }
    const pol = buildCreatePolicyPayload(createPolicy);
    if (pol.error) {
      notify('err', pol.error);
      return;
    }
    setBusy(true);
    try {
      const primaryExitId = isExitKind ? node.id : relayPartnerId;
      let orderedPool = relayExitPool.filter(Boolean);
      if (isMultiExit && relayPoolScope === 'explicit' && primaryExitId) {
        orderedPool = [primaryExitId, ...orderedPool.filter((id) => id !== primaryExitId)];
      }
      const body: Record<string, unknown> = {
        relay_node_id: isExitKind ? relayPartnerId : node.id,
        exit_node_id: primaryExitId,
        count: Number(relayCount),
        protocol: relayProto,
        username_prefix: relayUser.trim() || 'rx',
        same_password: relayRandPass ? '' : relayPass,
        random_password: relayRandPass,
        egress_mode: relayEgressMode,
        ipv6_mode: relayIPv6Mode,
        auto_rotate_min: Number(relayAutoRot) || 0,
        relay_strategy: relayStrategy,
        relay_pool_scope: isMultiExit ? relayPoolScope : 'explicit',
        relay_exit_pool: isMultiExit && relayPoolScope === 'explicit' ? orderedPool : [],
        relay_tag_filter: isMultiExit && relayPoolScope === 'tag' ? parsedTags : [],
        relay_failback_mode: relayFailbackMode,
        relay_rotate_mode: relayRotateMode,
        ...pol.payload,
      };
      const res = await apiFetch<Partial<AsyncJobResponse>>(`/api/v1/nodes/${nodeId}/relay/proxies`, {
        method: 'POST',
        body,
      });
      setShowCreateRelay(false);
      setCreatePolicy(EMPTY_CREATE_POLICY);
      if (res?.accepted) {
        setJobRefreshKey((k) => k + 1);
        notify('ok', res.message || `Đã đưa yêu cầu tạo ${relayCount} Relay Proxy vào hàng đợi xử lý theo từng đợt!`);
      } else {
        notify('ok', `Đã tạo thành công ${relayCount} Relay Proxy!`);
        await loadAll();
      }
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Tạo Relay Proxy thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleAttachPartner = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!node || !attachPartnerId) return;
    setBusy(true);
    try {
      const relayId = node.node_kind === 'relay' ? node.id : attachPartnerId;
      const exitId = node.node_kind === 'relay' ? attachPartnerId : node.id;
      await apiFetch(`/api/v1/relays/${relayId}/exits`, {
        method: 'POST',
        body: { exit_node_id: exitId },
      });
      setAttachPartnerId('');
      notify('ok', 'Đã gắn kết Relay ↔ NAT Exit và đồng bộ khóa Ed25519 ngay lập tức!');
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Gắn kết thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleDetachPartner = async (relayId: string, exitId: string, label: string) => {
    if (!confirm(`Gỡ liên kết tunnel giữa Relay và "${label}"? Các kết nối đang đi qua tunnel này sẽ bị ngắt ngay.`)) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/relays/${relayId}/exits/${exitId}`, { method: 'DELETE' });
      notify('ok', `Đã gỡ liên kết "${label}" và thu hồi quyền tunnel`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Gỡ liên kết thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleProbeExit = async () => {
    setProbingExit(true);
    try {
      const caps = await apiFetch<ExitCapabilities>(`/api/v1/nodes/${nodeId}/exit/probe`, { method: 'POST' });
      notify(
        'ok',
        caps.ipv6_multi_ready
          ? `Đa IPv6 sẵn sàng ✓ (${caps.ipv6_subnet || caps.ipv6_base || 'OK'})`
          : `Chỉ hỗ trợ IPv4: ${caps.ipv6_multi_reason || 'Router/ISP chưa cấp /64'}`
      );
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Kiểm tra IPv6 thất bại');
    } finally {
      setProbingExit(false);
    }
  };

  const handleUpdateWindowsExit = async () => {
    if (!node) return;
    if (
      !confirm(
        `Cập nhật Windows Exit Node "${node.name}" từ v${normalizeVer(node.version) || '?'} lên v${hubTargetVer}?\n\nBinary sẽ tải trực tiếp từ cache Hub qua tunnel đã xác thực, kiểm tra SHA-256 + PE + smoke test và tự động rollback nếu có lỗi.`
      )
    ) {
      return;
    }
    setUpdatingNode(true);
    try {
      const res = await apiFetch<Partial<AsyncJobResponse>>(`/api/v1/nodes/${node.id}/update`, {
        method: 'POST',
        body: {},
      });
      setJobRefreshKey((k) => k + 1);
      notify('ok', res?.message || `Đã gửi lệnh cập nhật ${node.name} lên v${hubTargetVer}!`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Không khởi chạy được cập nhật');
    } finally {
      setUpdatingNode(false);
    }
  };

  const handleRotate = async (targetProxies: HubMirrorProxy[], all = false, force = false) => {
    setBusy(true);
    try {
      if (node?.node_kind === 'exit') {
        const list = all ? proxies : targetProxies;
        const byRelay = new Map<string, number[]>();
        for (const p of list) {
          const rid = p.node_id;
          if (!rid) continue;
          const arr = byRelay.get(rid) || [];
          arr.push(p.port);
          byRelay.set(rid, arr);
        }
        let okTotal = 0;
        let total = 0;
        let queuedJobs = 0;
        let lastErr = '';
        for (const [rid, ports] of byRelay.entries()) {
          const res = await apiFetch<{ results?: { port: number; error?: string }[] } & Partial<AsyncJobResponse>>(
            `/api/v1/nodes/${rid}/proxies/rotate`,
            { method: 'POST', body: { ports, all: false, force, reason: 'hub-ui' } }
          );
          if (res?.accepted) {
            queuedJobs++;
            continue;
          }
          const items = res.results || [];
          total += items.length;
          okTotal += items.filter((r) => !r.error).length;
          const errItem = items.find((r) => r.error);
          if (errItem?.error) lastErr = errItem.error;
        }
        if (queuedJobs > 0) {
          setJobRefreshKey((k) => k + 1);
          notify('ok', `Đã đưa ${queuedJobs} tác vụ xoay Relay Proxy hàng loạt vào hàng đợi xử lý nền!`);
        } else if (okTotal === 0 && lastErr) {
          notify('err', lastErr);
        } else {
          notify('ok', `Đã xoay IP / chuyển Exit thành công cho ${okTotal}/${total} Relay port`);
        }
        setSelectedKeys([]);
        await loadAll();
        return;
      }

      const ports = targetProxies.map((p) => p.port);
      const res = await apiFetch<
        { results?: { port: number; new_ip?: string; error?: string }[] } & Partial<AsyncRotateResponse> & Partial<AsyncJobResponse>
      >(
        `/api/v1/nodes/${nodeId}/proxies/rotate`,
        {
          method: 'POST',
          body: { ports, all, force, reason: 'hub-ui' },
        }
      );
      if (res.accepted) {
        if (res.job) {
          setJobRefreshKey((k) => k + 1);
          notify('ok', res.message || `Đã đưa yêu cầu xoay ${res.total ?? ports.length} proxy vào hàng đợi xử lý nền!`);
        } else {
          notify('ok', res.message || `Đã gửi lệnh xoay nền VPN cho ${res.ports?.length ?? 0} port (đang cập nhật Exit IP...)`);
          window.setTimeout(() => void loadAll(), 2000);
        }
        setSelectedKeys([]);
      } else {
        const list = res.results || [];
        const okCount = list.filter((r) => !r.error).length;
        const firstErr = list.find((r) => r.error)?.error;
        const switchedItem = list.find((r) => !r.error && r.new_ip?.startsWith('exit:'));
        if (okCount === 0 && firstErr) {
          notify('err', firstErr);
        } else if (isRelay && switchedItem && list.length === 1) {
          notify('ok', `Port ${switchedItem.port} đã chuyển sang ${switchedItem.new_ip?.replace(/^exit:/, 'Exit ')}`);
        } else if (isRelay) {
          notify('ok', `Đã xoay IP / chuyển Exit thành công cho ${okCount}/${list.length} Relay port`);
        } else {
          notify('ok', `Đã xoay IPv6 thành công cho ${okCount}/${list.length} port (<5ms, 0 ảnh hưởng port khác)`);
        }
        setSelectedKeys([]);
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

    // Populate Relay strategy settings
    const rs = p.relay_strategy;
    setEditRelayPrimaryExit(p.relay_exit_node_id || '');
    setEditRelayStrategy(
      rs === 'failover' || rs === 'round_robin' || rs === 'least_conns' || rs === 'lowest_latency' || rs === 'random'
        ? rs
        : 'pinned'
    );
    const rps = p.relay_pool_scope;
    setEditRelayPoolScope(rps === 'all_attached' || rps === 'tag' ? rps : 'explicit');
    const initialPool = p.relay_exit_pool && p.relay_exit_pool.length > 0
      ? [...p.relay_exit_pool]
      : p.relay_exit_node_id
      ? [p.relay_exit_node_id]
      : [];
    setEditRelayExitPool(initialPool);
    setEditRelayTagFilter((p.relay_tag_filter || []).join(', '));
    setEditRelayFailback(p.relay_failback_mode === 'sticky' ? 'sticky' : 'auto');
    const rrm = p.relay_rotate_mode;
    setEditRelayRotateMode(rrm === 'switch_exit' || rrm === 'same_exit_only' ? rrm : 'ipv6_then_exit');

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
    const isPortRelay = isRelay || isExit || editPort.backend === 'relay';
    if (isPortVPN && editRotateScope === 'pool' && editRotatePool.length === 0) {
      notify('err', 'Vui lòng chọn ít nhất 1 vị trí Geo trong danh sách xoay (pool)');
      return;
    }
    const parsedRelayTags = editRelayTagFilter
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (isPortRelay && editRelayStrategy !== 'pinned') {
      if (editRelayPoolScope === 'explicit' && editRelayExitPool.length === 0 && !editRelayPrimaryExit) {
        notify('err', 'Vui lòng chọn ít nhất 1 NAT Exit Node trong Pool');
        return;
      }
      if (editRelayPoolScope === 'tag' && parsedRelayTags.length === 0) {
        notify('err', 'Vui lòng nhập ít nhất 1 tag khi chọn phạm vi lọc theo Tag');
        return;
      }
    }
    setBusy(true);
    try {
      const ownerNodeId = editPort.node_id || nodeId;
      const body: Record<string, unknown> = {
        auto_rotate_min: isPortRelay
          ? Math.max(0, Number(editAutoRot) || 0)
          : Number(editAutoRot) < 0
          ? -1
          : Number(editAutoRot) || 0,
      };
      if (isPortVPN) {
        body.idle_disconnect_min = Number(editIdleDisc) < 0 ? -1 : Number(editIdleDisc) || 0;
        body.vpn_rotate_scope = editRotateScope;
        body.vpn_rotate_pool = editRotateScope === 'pool' ? editRotatePool : [];
        if (editVpnLoc && editVpnLoc !== editPort.vpn_location) {
          body.vpn_location = editVpnLoc;
        }
      }
      if (isPortRelay) {
        let orderedPool = editRelayExitPool.filter(Boolean);
        if (editRelayStrategy !== 'pinned' && editRelayPoolScope === 'explicit' && editRelayPrimaryExit) {
          orderedPool = [editRelayPrimaryExit, ...orderedPool.filter((id) => id !== editRelayPrimaryExit)];
        }
        body.relay_exit_node_id = editRelayPrimaryExit;
        body.relay_strategy = editRelayStrategy;
        body.relay_pool_scope = editRelayStrategy === 'pinned' ? 'explicit' : editRelayPoolScope;
        body.relay_exit_pool = editRelayStrategy !== 'pinned' && editRelayPoolScope === 'explicit' ? orderedPool : [];
        body.relay_tag_filter = editRelayStrategy !== 'pinned' && editRelayPoolScope === 'tag' ? parsedRelayTags : [];
        body.relay_failback_mode = editRelayFailback;
        body.relay_rotate_mode = editRelayRotateMode;
      }
      await apiFetch(`/api/v1/nodes/${ownerNodeId}/proxies/${editPort.port}`, {
        method: 'PATCH',
        body,
      });
      const switchedGeo = isPortVPN && editVpnLoc && editVpnLoc !== editPort.vpn_location;
      setEditPort(null);
      notify(
        'ok',
        isPortRelay
          ? `Đã cập nhật chiến lược định tuyến & xoay Exit cho port ${editPort.port}`
          : switchedGeo
          ? `Đã lưu cài đặt & đang đổi Geo port ${editPort.port} sang ${editVpnLoc} (chạy nền)...`
          : `Đã cập nhật chiến lược xoay & ngắt nhàn rỗi cho port ${editPort.port}`
      );
      await loadAll();
      if (switchedGeo) {
        window.setTimeout(() => void loadAll(), 2500);
      }
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Lưu cài đặt thất bại');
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

  const handleDeleteProxies = async (targetProxies: HubMirrorProxy[]) => {
    if (targetProxies.length === 0) return;
    const previewPorts = targetProxies.slice(0, 12).map((p) => p.port).join(', ');
    const portSummary =
      targetProxies.length > 12 ? `${previewPorts}, ... (+${targetProxies.length - 12} port khác)` : previewPorts;
    if (!confirm(`Xóa ${targetProxies.length} proxy port (${portSummary})?`)) return;
    setBusy(true);
    try {
      const byNode = new Map<string, number[]>();
      for (const p of targetProxies) {
        const nid = p.node_id || nodeId;
        const arr = byNode.get(nid) || [];
        arr.push(p.port);
        byNode.set(nid, arr);
      }
      let queuedAny = false;
      for (const [nid, ports] of byNode.entries()) {
        const res = await apiFetch<Partial<AsyncJobResponse>>(`/api/v1/nodes/${nid}/proxies/delete`, {
          method: 'POST',
          body: { ports, force: true },
        });
        if (res?.accepted) {
          queuedAny = true;
        }
      }
      if (queuedAny) {
        setJobRefreshKey((k) => k + 1);
        notify('ok', `Đã đưa yêu cầu xóa ${targetProxies.length} proxy vào hàng đợi xử lý nền!`);
      } else {
        notify('ok', `Đã xóa ${targetProxies.length} proxy`);
        await loadAll();
      }
      setSelectedKeys([]);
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
      const res = await apiFetch<Partial<AsyncJobResponse>>(`/api/v1/nodes/${nodeId}/proxies/egress-mode`, {
        method: 'POST',
        body: { ports, egress_mode: mode },
      });
      if (res?.accepted) {
        setJobRefreshKey((k) => k + 1);
        notify('ok', res.message || `Đã đưa yêu cầu đổi chế độ -${mode} cho ${ports.length} port vào hàng đợi!`);
      } else {
        notify('ok', `Đã đổi ${ports.length} port sang chế độ -${mode}`);
        await loadAll();
      }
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

  const handleIssueRotateLink = async (p: HubMirrorProxy) => {
    try {
      const ownerNodeId = p.node_id || nodeId;
      const res = await apiFetch<{ url: string; post_url: string }>(`/api/v1/nodes/${ownerNodeId}/proxies/${p.port}/rotate-link`, {
        method: 'POST',
      });
      setRotateLinkInfo({ port: p.port, url: res.url, post_url: res.post_url });
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Không tạo được Quick Rotate Link');
    }
  };

  const saveDNSValues = async (domainId: string, sub: string) => {
    try {
      await apiFetch(`/api/v1/nodes/${nodeId}/dns`, {
        method: 'PUT',
        body: { domain_id: domainId, subdomain: sub },
      });
      const sharedCount = node && node.node_kind !== 'exit'
        ? allNodes.filter((other) => {
            if (other.id === node.id || other.node_kind === 'exit') return false;
            const hidA = (node.host_id || node.machine_id || '').trim();
            const hidB = (other.host_id || other.machine_id || '').trim();
            const ipA = (node.ipv4_public || '').trim();
            const ipB = (other.ipv4_public || '').trim();
            return hidA !== '' && hidA === hidB && ipA !== '' && ipA === ipB;
          }).length
        : 0;
      notify(
        'ok',
        sharedCount > 0
          ? `Đã cập nhật Subdomain dùng chung cho cả VPS (${sharedCount + 1} node cùng máy)`
          : 'Đã cập nhật Subdomain & Cloudflare A Record (TTL 60s, Gray Cloud)'
      );
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Cập nhật DNS thất bại');
    }
  };

  const handleSaveDNS = async (e: React.FormEvent) => {
    e.preventDefault();
    await saveDNSValues(dnsDomainId, dnsSub);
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

  const proxyKey = (p: HubMirrorProxy) => `${p.node_id || nodeId}:${p.port}`;

  const filtered = proxies.filter((p) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      String(p.port).includes(q) ||
      p.username.toLowerCase().includes(q) ||
      p.egress_ip.toLowerCase().includes(q) ||
      p.protocol.toLowerCase().includes(q) ||
      (p.relay_exit_node_name || '').toLowerCase().includes(q) ||
      (p.node_name || '').toLowerCase().includes(q)
    );
  });

  const toggleSelect = (key: string) => {
    setSelectedKeys((prev) => (prev.includes(key) ? prev.filter((x) => x !== key) : [...prev, key]));
  };

  const totalPages = pageSize > 0 ? Math.max(1, Math.ceil(filtered.length / pageSize)) : 1;
  const safePage = Math.min(page, totalPages);
  const visibleProxies =
    pageSize > 0 ? filtered.slice((safePage - 1) * pageSize, safePage * pageSize) : filtered;
  const allVisibleSelected =
    visibleProxies.length > 0 && visibleProxies.every((p) => selectedKeys.includes(proxyKey(p)));

  const toggleSelectVisible = (checked: boolean) => {
    const visibleSet = new Set(visibleProxies.map(proxyKey));
    if (checked) {
      setSelectedKeys((prev) => Array.from(new Set([...prev, ...visibleProxies.map(proxyKey)])));
    } else {
      setSelectedKeys((prev) => prev.filter((k) => !visibleSet.has(k)));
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
    const fallbackHost =
      node && node.node_kind !== 'exit'
        ? copyHostMode === 'fqdn'
          ? node.fqdn || node.ipv4_public
          : node.ipv4_public || node.fqdn
        : '';
    const line = formatProxyLine(p, copyFormat, copyHostMode, fallbackHost || '');
    const ok = await copyTextSafe(line);
    if (ok) {
      const k = proxyKey(p);
      setCopiedKey(k);
      setTimeout(() => setCopiedKey((cur) => (cur === k ? null : cur)), 1500);
      notify('ok', `Đã copy port ${p.port}: ${line}`);
    } else {
      notify('err', 'Không thể ghi vào clipboard');
    }
  };

  const handleCopyMany = async (list: HubMirrorProxy[]) => {
    if (list.length === 0) return;
    const fallbackHost =
      node && node.node_kind !== 'exit'
        ? copyHostMode === 'fqdn'
          ? node.fqdn || node.ipv4_public
          : node.ipv4_public || node.fqdn
        : '';
    const text = list.map((p) => formatProxyLine(p, copyFormat, copyHostMode, fallbackHost || '')).join('\n');
    const ok = await copyTextSafe(text);
    if (ok) {
      notify('ok', `Đã copy ${list.length} proxy (${copyFormatDisplayLabel(copyFormat, copyHostMode)})`);
    } else {
      notify('err', 'Không thể ghi vào clipboard');
    }
  };

  if (!node) {
    if (msg?.type === 'err') {
      return (
        <div className="space-y-4">
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-5 text-sm text-rose-200 space-y-3">
            <div className="font-semibold">Không tải được thông tin Node ({nodeId})</div>
            <div className="text-xs text-rose-300/90">{msg.text}</div>
            <button
              onClick={onBack}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 px-3.5 py-2 text-xs font-medium text-white cursor-pointer"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Quay lại Tổng quan Fleet
            </button>
          </div>
        </div>
      );
    }
    return <div className="text-slate-400">Đang tải thông tin Node...</div>;
  }

  const isVPN = node.node_kind === 'vpn';
  const isRelay = node.node_kind === 'relay';
  const isExit = node.node_kind === 'exit';
  const isNativeIPv6 = !isVPN && !isRelay && !isExit;
  const isIPv4OnlyNative = isNativeIPv6 && (node.driver === 'ipv4-only' || !node.ipv6_subnet);

  const selectedProxyList = proxies.filter((p) => selectedKeys.includes(proxyKey(p)));
  const attachedPartnerIds = new Set(
    relayAttachments.map((a) => (isRelay ? a.exit_node_id : a.relay_node_id))
  );
  const availablePartners = allNodes.filter((n) =>
    isRelay ? n.node_kind === 'exit' && !attachedPartnerIds.has(n.id) : n.node_kind === 'relay' && !attachedPartnerIds.has(n.id)
  );
  const selectableRelayPartners = allNodes.filter((n) => (isExit ? n.node_kind === 'relay' : n.node_kind === 'exit'));
  const selectedExitForModal = isExit ? node : allNodes.find((n) => n.id === relayPartnerId);

  const allExitNodes = allNodes.filter((n) => n.node_kind === 'exit');

  const sameHostSiblings = isExit
    ? []
    : allNodes.filter((other) => {
        if (other.id === node.id || other.node_kind === 'exit') return false;
        const hidA = (node.host_id || node.machine_id || '').trim();
        const hidB = (other.host_id || other.machine_id || '').trim();
        const ipA = (node.ipv4_public || '').trim();
        const ipB = (other.ipv4_public || '').trim();
        return hidA !== '' && hidA === hidB && ipA !== '' && ipA === ipB;
      });
  const siblingWithFQDN = sameHostSiblings.find((s) => Boolean(s.fqdn && s.domain_id && s.subdomain));
  const siblingsOutOfSync = node.fqdn
    ? sameHostSiblings.filter((s) => s.fqdn !== node.fqdn)
    : [];
  const hasDomainForCopy = Boolean(node.fqdn) || (isExit && proxies.some((p) => Boolean(p.node_fqdn)));

  const relayStrategyLabel = (st?: string) => {
    switch (st) {
      case 'failover':
        return { text: 'FAILOVER', cls: 'bg-amber-500/15 border-amber-500/30 text-amber-300' };
      case 'round_robin':
        return { text: 'ROUND-ROBIN', cls: 'bg-sky-500/15 border-sky-500/30 text-sky-300' };
      case 'least_conns':
        return { text: 'LEAST CONNS', cls: 'bg-violet-500/15 border-violet-500/30 text-violet-300' };
      case 'lowest_latency':
        return { text: 'LOWEST RTT', cls: 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300' };
      case 'random':
        return { text: 'RANDOM', cls: 'bg-fuchsia-500/15 border-fuchsia-500/30 text-fuchsia-300' };
      default:
        return { text: 'PINNED', cls: 'bg-slate-800 border-slate-700 text-slate-400' };
    }
  };

  const relayStateBadge = (state?: string, transport?: string) => {
    const isOnline = state === 'online';
    const isFailover = state === 'failover';
    const isOverloaded = state === 'overloaded';
    const isActive = isOnline || isFailover;
    const badgeCls = isOnline
      ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
      : isFailover
      ? 'bg-amber-500/15 border-amber-500/40 text-amber-200'
      : isOverloaded
      ? 'bg-orange-500/15 border-orange-500/40 text-orange-300'
      : 'bg-rose-500/15 border-rose-500/30 text-rose-300';
    const badgeText = isOnline
      ? 'online'
      : isFailover
      ? 'failover'
      : isOverloaded
      ? 'quá tải'
      : 'exit offline';
    return (
      <span className="inline-flex items-center gap-1">
        <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase border ${badgeCls}`}>
          {badgeText}
        </span>
        {isActive && transport && (
          <span
            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase border ${
              transport === 'quic'
                ? 'bg-cyan-500/15 border-cyan-500/30 text-cyan-300'
                : 'bg-indigo-500/15 border-indigo-500/30 text-indigo-300'
            }`}
          >
            {transport}
          </span>
        )}
      </span>
    );
  };

  const vpnStateBadge = (state?: string) => {
    switch (state) {
      case 'forwarding':
        return <span className="rounded bg-cyan-500/15 border border-cyan-500/40 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-300 uppercase">forward</span>;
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

  const handleClearForwardQuick = async (p: HubMirrorProxy) => {
    setBusy(true);
    try {
      await apiFetch(`/api/v1/nodes/${p.node_id}/proxies/${p.port}/forward`, { method: 'DELETE' });
      notify('ok', `Đã gỡ Forward trên port ${p.port} — đang quay về VPN gốc`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Gỡ Forward thất bại');
    } finally {
      setBusy(false);
    }
  };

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
                      : isRelay
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                      : isExit
                      ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                      : isIPv4OnlyNative
                      ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                      : 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                  }`}
                >
                  {isVPN
                    ? 'VPN Geo-IPv4'
                    : isRelay
                    ? 'Relay (Node hỗ trợ)'
                    : isExit
                    ? `NAT Exit · ${(node.os_type || 'OS').toUpperCase()}`
                    : isIPv4OnlyNative
                    ? 'IPv6 · Tạm chạy IPv4'
                    : 'IPv6'}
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
                {node.version && (
                  <span className="rounded bg-slate-800/80 border border-slate-700 px-2 py-0.5 text-[11px] font-mono text-slate-300">
                    v{normalizeVer(node.version)}
                  </span>
                )}
                {node.tags?.map((t) => (
                  <span key={t} className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                    {t}
                  </span>
                ))}
              </div>
            )}
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              ID: {node.id} · Driver: {node.driver}
              {isVPN ? ` (${node.singbox_version || '1.14.x'})` : ''}
              {isRelay
                ? ` · Tunnel: ${node.relay_public_addr || node.relay_listen_addr || ':8443'} (QUIC+TCP) · Exits: ${node.connected_exit_count || 0}`
                : isExit
                ? ` · ${node.os_type || 'os'}/${node.arch || 'amd64'} · NIC: ${node.iface || 'auto'} · IPv4: ${node.ipv4_public || node.ipv4_lan || 'NAT'}${
                    node.ipv6_subnet ? ` · ${node.ipv6_subnet}` : ''
                  }`
                : ` · IPv4: ${node.ipv4_public || '—'}${!isVPN ? ` · Subnet: ${node.ipv6_subnet || '—'}` : ` · Leases: ${vpnLeases.length}`}`}
              {!isExit ? ` · Rev: #${node.last_applied_rev}` : ''}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setShowLiveLogs(true)}
            disabled={!node.online}
            title="Xem nhật ký trực tiếp (Live Log) từ Node qua tunnel"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 px-3 py-2 text-xs text-emerald-300 cursor-pointer"
          >
            <Terminal className="h-3.5 w-3.5" /> Xem Log
          </button>
          {!isExit && (
            <button
              onClick={() => void handleSync()}
              disabled={!node.online || busy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 px-3 py-2 text-xs text-slate-200 cursor-pointer"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Sync
            </button>
          )}
          {isExit && (
            <button
              onClick={() => void handleProbeExit()}
              disabled={!node.online || probingExit}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 disabled:opacity-40 px-3 py-2 text-xs text-emerald-300 cursor-pointer"
            >
              <Radio className={`h-3.5 w-3.5 ${probingExit ? 'animate-spin' : ''}`} />
              {probingExit ? 'Đang kiểm tra...' : 'Kiểm tra IPv6 ngay'}
            </button>
          )}
          {hubTargetVer && isOutdatedVer(node.version, hubTargetVer) && (
            isExit && (node.os_type || '').toLowerCase() === 'windows' ? (
              <button
                onClick={() => void handleUpdateWindowsExit()}
                disabled={!node.online || updatingNode}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-40 px-3 py-2 text-xs font-semibold text-slate-950 cursor-pointer"
              >
                <ArrowUpCircle className="h-3.5 w-3.5" />
                {updatingNode ? 'Đang gửi lệnh...' : `Cập nhật lên v${hubTargetVer}`}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  void copyTextSafe('sudo v6node update').then((ok) =>
                    notify(ok ? 'ok' : 'err', ok ? 'Đã copy lệnh: sudo v6node update' : 'Không copy được lệnh')
                  );
                }}
                title="VPS Linux chạy chế độ sandboxing an toàn (0-root). Copy lệnh SSH để nâng cấp:"
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 px-3 py-2 text-xs text-amber-200 cursor-pointer"
              >
                <ArrowUpCircle className="h-3.5 w-3.5 text-amber-300" />
                Bản cũ → Copy <code>sudo v6node update</code>
              </button>
            )
          )}
          {(isNativeIPv6 || isVPN) && (
            <>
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
            </>
          )}
          <button
            onClick={() => void handleDeleteNode()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-3 py-2 text-xs text-rose-300 cursor-pointer"
          >
            <Trash2 className="h-3.5 w-3.5" /> Xóa Node
          </button>
        </div>
      </div>

      <Toast message={msg} onClose={() => setMsg(null)} />

      <JobProgressBanner
        nodeId={nodeId}
        refreshSignal={jobRefreshKey}
        onProgress={() => void loadAll()}
        onNotify={notify}
      />

      {isIPv4OnlyNative && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <div className="space-y-0.5">
            <div className="font-semibold text-amber-300">
              VPS hiện chưa có IPv6 khả dụng — đang chạy tạm chế độ IPv4-only
            </div>
            <div className="text-amber-200/90">
              Node tự động quét IPv6 mỗi 30 giây. Proxy chế độ <code className="font-mono text-amber-100">-64</code> /{' '}
              <code className="font-mono text-amber-100">-46</code> đang chạy bằng IPv4 và sẽ tự động nhận IPv6 ngay khi VPS có subnet IPv6; chế độ{' '}
              <code className="font-mono text-amber-100">-4</code> giữ nguyên IPv4 thuần.
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleSync()}
            disabled={!node.online || busy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400/40 bg-amber-500/20 hover:bg-amber-500/30 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-amber-100 cursor-pointer shrink-0"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
            Kiểm tra IPv6 ngay
          </button>
        </div>
      )}

      {/* Node Config Cards: DNS + Quota (hidden on NAT Exit Node) */}
      {!isExit && (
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
          {node.fqdn ? (
            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-xs space-y-1">
              <div className="text-emerald-300 font-mono font-medium">
                {sameHostSiblings.length > 0 ? 'Domain dùng chung VPS:' : 'Domain hiện tại:'} {node.fqdn} → {node.ipv4_public || '(chờ IPv4)'}
              </div>
              {sameHostSiblings.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-300">
                  <span>
                    Áp dụng chung cho cụm VPS: <strong className="text-white">{[node.name, ...sameHostSiblings.map((s) => s.name)].join(', ')}</strong>
                  </span>
                  {siblingsOutOfSync.length > 0 && node.domain_id && node.subdomain && (
                    <button
                      type="button"
                      onClick={() => void saveDNSValues(node.domain_id!, node.subdomain!)}
                      className="rounded bg-emerald-600/80 hover:bg-emerald-500 px-2 py-0.5 text-[11px] font-medium text-white cursor-pointer"
                    >
                      Đồng bộ sang {siblingsOutOfSync.map((s) => s.name).join(', ')}
                    </button>
                  )}
                </div>
              )}
            </div>
          ) : siblingWithFQDN ? (
            <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
              <div className="text-sky-200">
                Node cùng VPS (<strong className="text-white">{siblingWithFQDN.name}</strong>) đang dùng domain:{' '}
                <span className="font-mono text-emerald-300 font-medium">{siblingWithFQDN.fqdn}</span>
              </div>
              <button
                type="button"
                onClick={() => void saveDNSValues(siblingWithFQDN.domain_id!, siblingWithFQDN.subdomain!)}
                className="rounded bg-sky-600 hover:bg-sky-500 px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer"
              >
                Đồng bộ dùng chung ngay
              </button>
            </div>
          ) : (
            <div className="text-[11px] text-slate-400">
              {sameHostSiblings.length > 0 ? (
                <>
                  Chưa gán tên miền — dùng chung cho cả VPS (<strong className="text-slate-200">{[node.name, ...sameHostSiblings.map((s) => s.name)].join(', ')}</strong>) khi bạn lưu tại đây.
                </>
              ) : (
                'Chưa gán tên miền — sau khi lưu, bạn có thể bật chế độ Copy Proxy bằng Domain thay cho IP.'
              )}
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
      )}

      {/* Relay Node <-> NAT Exit Attachments Card */}
      {isRelay && (
        <div className="rounded-xl border border-cyan-500/30 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Network className="h-4 w-4 text-cyan-400" />
              NAT Exit Nodes đang gắn kết ({relayAttachments.length})
            </div>
            <span className="text-[11px] font-mono text-cyan-300">
              Dual-Stack Tunnel: {node.relay_public_addr || node.relay_listen_addr || '0.0.0.0:8443'} (QUIC UDP + TLS/TCP)
            </span>
          </div>

          {relayAttachments.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-3 text-xs text-slate-400">
              Chưa có NAT Exit Node (Windows/Linux sau router) nào gắn vào Relay này. Chọn Exit Node bên dưới hoặc cài Exit mới với Relay này.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {relayAttachments.map((att) => {
                const exitObj = allNodes.find((n) => n.id === att.exit_node_id);
                return (
                  <div
                    key={att.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Laptop className="h-3.5 w-3.5 text-amber-300 shrink-0" />
                        <span className="text-xs font-semibold text-white truncate">
                          {att.exit_node_name || att.exit_node_id}
                        </span>
                        {att.connected ? (
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase border ${
                              att.transport === 'quic'
                                ? 'bg-cyan-500/15 border-cyan-500/30 text-cyan-300'
                                : 'bg-indigo-500/15 border-indigo-500/30 text-indigo-300'
                            }`}
                          >
                            {att.transport || 'connected'}
                            {att.latency_ms ? ` · ${att.latency_ms}ms` : ''}
                          </span>
                        ) : (
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                            {att.exit_online ? 'đang bắt tay...' : 'chưa kết nối'}
                          </span>
                        )}
                        {exitObj && (
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                              exitObj.ipv6_multi_ready
                                ? 'bg-emerald-500/15 text-emerald-300'
                                : 'bg-slate-800 text-slate-400'
                            }`}
                          >
                            {exitObj.ipv6_multi_ready ? 'Đa IPv6 ✓' : 'IPv4 Only'}
                          </span>
                        )}
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-mono border ${
                            (att.max_conns || 0) > 0 && (att.active_conns || 0) >= (att.max_conns || 0)
                              ? 'bg-orange-500/15 border-orange-500/40 text-orange-300 font-semibold'
                              : 'bg-slate-900 border-slate-700 text-slate-300'
                          }`}
                          title="Số kết nối đang mở / Giới hạn kết nối tối đa của NAT Exit"
                        >
                          {att.active_conns || 0} / {(att.max_conns || 0) > 0 ? att.max_conns : '∞'} conns
                        </span>
                        {(att.tags || exitObj?.tags || []).map((t) => (
                          <span key={t} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-cyan-300">
                            #{t}
                          </span>
                        ))}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 truncate">
                        {exitObj
                          ? `${(exitObj.os_type || '').toUpperCase()} · ${exitObj.ipv6_subnet || exitObj.ipv4_public || exitObj.ipv4_lan || 'NAT'}`
                          : att.exit_node_id}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void handleDetachPartner(node.id, att.exit_node_id, att.exit_node_name || att.exit_node_id)
                      }
                      title="Gỡ liên kết & ngắt tunnel ngay"
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 px-2 py-1 text-[11px] text-rose-300 cursor-pointer shrink-0"
                    >
                      <Unlink className="h-3 w-3" /> Gỡ
                    </button>
                  </div>
                );
              })}
            </div>
          )}

          {availablePartners.length > 0 && (
            <form onSubmit={handleAttachPartner} className="flex flex-wrap items-center gap-2 pt-1">
              <select
                value={attachPartnerId}
                onChange={(e) => setAttachPartnerId(e.target.value)}
                className="flex-1 min-w-52 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              >
                <option value="">-- Chọn NAT Exit Node để gắn vào Relay này --</option>
                {availablePartners.map((ex) => (
                  <option key={ex.id} value={ex.id}>
                    {ex.name} ({(ex.os_type || 'os').toUpperCase()} · {ex.ipv6_multi_ready ? 'Đa IPv6' : 'IPv4 Only'} · {ex.online ? 'Online' : 'Offline'})
                  </option>
                ))}
              </select>
              <button
                type="submit"
                disabled={!attachPartnerId || busy}
                className="rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
              >
                + Gắn Exit Node
              </button>
            </form>
          )}
        </div>
      )}

      {/* NAT Exit Node Capabilities + Assigned Relay Cards */}
      {isExit && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-xl border border-amber-500/30 bg-slate-900/70 p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Laptop className="h-4 w-4 text-amber-400" />
                Năng lực mạng NAT Exit ({(node.os_type || 'OS').toUpperCase()}/{node.arch || 'amd64'})
              </div>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold border ${
                  node.ipv6_multi_ready
                    ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                    : 'bg-amber-500/15 border-amber-500/30 text-amber-300'
                }`}
              >
                {node.ipv6_multi_ready ? 'Đa IPv6 sẵn sàng ✓' : 'Chỉ IPv4 (1 IP mạng nhà)'}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono bg-slate-950/60 border border-slate-800 rounded-lg p-3">
              <div>
                <span className="text-slate-400 font-sans">Driver:</span>{' '}
                <span className="text-slate-200">{node.driver || '—'}</span>
              </div>
              <div>
                <span className="text-slate-400 font-sans">Card mạng (NIC):</span>{' '}
                <span className="text-slate-200">{node.iface || 'auto'}</span>
              </div>
              <div>
                <span className="text-slate-400 font-sans">IPv4 (Public / LAN):</span>{' '}
                <span className="text-slate-200">{node.ipv4_public || node.ipv4_lan || 'NAT'}</span>
              </div>
              <div>
                <span className="text-slate-400 font-sans">IPv6 Subnet:</span>{' '}
                <span className="text-emerald-300">{node.ipv6_subnet || 'Không có /64'}</span>
              </div>
              {node.ipv6_base && (
                <div className="col-span-2 truncate">
                  <span className="text-slate-400 font-sans">IPv6 Base:</span>{' '}
                  <span className="text-slate-200">{node.ipv6_base}</span>
                </div>
              )}
            </div>
            {!node.ipv6_multi_ready && node.ipv6_multi_reason && (
              <div className="text-[11px] text-amber-200/90 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
                <strong>Lý do chưa tạo được nhiều IPv6:</strong> {node.ipv6_multi_reason}
              </div>
            )}
            <form onSubmit={handleSaveExitMaxConns} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">Giới hạn kết nối tối đa (Max Conns)</span>
                <span className="font-mono text-[11px] text-cyan-300">
                  Đang mở: {node.active_conns} / {(node.exit_max_conns || 0) > 0 ? node.exit_max_conns : '∞'}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="number"
                  min={0}
                  max={100000}
                  value={exitMaxConns}
                  onChange={(e) => setExitMaxConns(Math.max(0, Number(e.target.value) || 0))}
                  className="w-32 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono text-white"
                  placeholder="0 = không giới hạn"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg bg-amber-600/90 hover:bg-amber-500 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
                >
                  Lưu giới hạn
                </button>
                <span className="text-[11px] text-slate-400">
                  (<code>0</code> = không giới hạn)
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Khi đạt trần kết nối đồng thời, Relay tự động tràn (overflow) sang NAT Exit Node khác trong pool nếu port dùng chiến lược đa Exit.
              </p>
            </form>
            <div className="text-[11px] text-slate-400">
              Máy NAT Exit mở <strong>0 port inbound</strong> trên router, bảo vệ LAN nội bộ (<code>192.168.x.x</code> / router) bằng SSRFGuard &amp; chặn SMTP port 25.
            </div>
          </div>

          <div className="rounded-xl border border-cyan-500/30 bg-slate-900/70 p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Network className="h-4 w-4 text-cyan-400" />
                Relay Node hỗ trợ ({relayAttachments.length})
              </div>
              <span className="text-[11px] text-slate-400">Tự ưu tiên QUIC UDP → fallback TCP</span>
            </div>

            {relayAttachments.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-3 text-xs text-slate-400">
                Máy này chưa gắn Relay Node nào. Chọn 1 Relay Node bên dưới để mở đường hầm trung chuyển proxy.
              </div>
            ) : (
              <div className="space-y-2">
                {relayAttachments.map((att) => (
                  <div
                    key={att.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs font-semibold text-white truncate">
                          {att.relay_node_name || att.relay_node_id}
                        </span>
                        {att.connected ? (
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase border ${
                              att.transport === 'quic'
                                ? 'bg-cyan-500/15 border-cyan-500/30 text-cyan-300'
                                : 'bg-indigo-500/15 border-indigo-500/30 text-indigo-300'
                            }`}
                          >
                            {att.transport || 'connected'}
                            {att.latency_ms ? ` · ${att.latency_ms}ms` : ''}
                          </span>
                        ) : (
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                            chưa kết nối
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 truncate">
                        {att.relay_public_addr || att.relay_node_id}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void handleDetachPartner(att.relay_node_id, node.id, att.relay_node_name || att.relay_node_id)
                      }
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 px-2 py-1 text-[11px] text-rose-300 cursor-pointer shrink-0"
                    >
                      <Unlink className="h-3 w-3" /> Gỡ
                    </button>
                  </div>
                ))}
              </div>
            )}

            {availablePartners.length > 0 && (
              <form onSubmit={handleAttachPartner} className="flex items-center gap-2">
                <select
                  value={attachPartnerId}
                  onChange={(e) => setAttachPartnerId(e.target.value)}
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                >
                  <option value="">-- Gắn thêm Relay Node --</option>
                  {availablePartners.map((rl) => (
                    <option key={rl.id} value={rl.id}>
                      {rl.name} ({rl.relay_public_addr || rl.ipv4_public} · {rl.online ? 'Online' : 'Offline'})
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  disabled={!attachPartnerId || busy}
                  className="rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
                >
                  + Gắn Relay
                </button>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Node Default Rotation & Idle Auto-Sleep Settings (IPv6 & VPN only) */}
      {(isNativeIPv6 || isVPN) && (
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
      )}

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
                Copy: {copyHostMode === 'fqdn' && hasDomainForCopy ? opt.domainLabel : opt.label}
              </option>
            ))}
          </select>
          <div
            className="inline-flex rounded-lg border border-slate-700 bg-slate-900 p-0.5 text-xs"
            title={hasDomainForCopy ? `Chọn dùng IP hay Domain (${node.fqdn || 'của Relay'}) khi Copy proxy` : 'Gán Subdomain ở trên để bật chế độ thay IP bằng Domain'}
          >
            <button
              type="button"
              onClick={() => handleChangeCopyHostMode('ipv4')}
              className={`rounded-md px-2.5 py-1.5 font-medium transition cursor-pointer ${
                copyHostMode === 'ipv4' || !hasDomainForCopy
                  ? 'bg-slate-700 text-white'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              IP
            </button>
            <button
              type="button"
              disabled={!hasDomainForCopy}
              onClick={() => handleChangeCopyHostMode('fqdn')}
              title={hasDomainForCopy ? `Thay IP bằng Domain (${node.fqdn || 'FQDN Relay'}) khi copy` : 'Chưa gán Subdomain cho VPS này'}
              className={`rounded-md px-2.5 py-1.5 font-medium transition ${
                !hasDomainForCopy
                  ? 'text-slate-600 cursor-not-allowed'
                  : copyHostMode === 'fqdn'
                  ? 'bg-emerald-600 text-white cursor-pointer'
                  : 'text-emerald-300 hover:text-white cursor-pointer'
              }`}
            >
              Domain{node.fqdn ? ` (${node.fqdn})` : ''}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedKeys.length > 0 ? (
            <>
              <button
                onClick={() => void handleCopyMany(selectedProxyList)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600/90 hover:bg-emerald-500 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5" /> Copy {selectedKeys.length} proxy
              </button>
              <button
                onClick={() => void handleRotate(selectedProxyList, false, false)}
                disabled={(!node.online && !isExit) || busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <RotateCw className="h-3.5 w-3.5" /> Xoay {selectedKeys.length} port
              </button>
              {isNativeIPv6 && (
                <select
                  value=""
                  disabled={!node.online || busy}
                  onChange={(e) => {
                    if (e.target.value)
                      void handleBulkEgressMode(
                        selectedProxyList.map((p) => p.port),
                        e.target.value
                      );
                  }}
                  className="rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-2 text-xs font-semibold text-indigo-200 disabled:opacity-40 cursor-pointer"
                >
                  <option value="">Đổi mode ({selectedKeys.length})...</option>
                  <option value="64">-64 (IPv6 → IPv4)</option>
                  <option value="6" disabled={isIPv4OnlyNative}>
                    -6 (IPv6 thuần{isIPv4OnlyNative ? ' — cần IPv6' : ''})
                  </option>
                  <option value="4">-4 (IPv4 thuần)</option>
                  <option value="46">-46 (IPv4 → IPv6)</option>
                </select>
              )}
              {!isExit && (
                <button
                  onClick={() =>
                    setQuotaEditTarget({
                      nodeId: node.id,
                      nodeName: node.name,
                      bulkPorts: selectedProxyList.map((p) => p.port),
                    })
                  }
                  disabled={!node.online || busy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-40 px-3 py-2 text-xs font-semibold text-emerald-200 cursor-pointer"
                >
                  <ShieldCheck className="h-3.5 w-3.5" /> Hạn mức &amp; WL ({selectedKeys.length})
                </button>
              )}
              <button
                onClick={() => void handleDeleteProxies(selectedProxyList)}
                disabled={(!node.online && !isExit) || busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-40 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" /> Xóa {selectedKeys.length}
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
            onClick={() =>
              isVPN
                ? openCreateVPNModal()
                : isRelay || isExit
                ? openCreateRelayModal()
                : setShowBulk(true)
            }
            disabled={!node.online}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />{' '}
            {isVPN ? 'Tạo VPN Proxy' : isRelay ? 'Tạo Relay Proxy' : isExit ? 'Tạo Proxy qua Relay' : 'Tạo Proxy'}
          </button>
        </div>
      </div>

      {allVisibleSelected && filtered.length > visibleProxies.length && selectedKeys.length < filtered.length && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3.5 py-2 text-xs text-sky-200 flex items-center justify-between">
          <span>Đã chọn {selectedKeys.length} proxy trên trang hiện tại.</span>
          <button
            onClick={() => setSelectedKeys(filtered.map(proxyKey))}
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
                <th className="px-3 py-3">{isExit ? 'Relay Endpoint' : 'Port'}</th>
                <th className="px-3 py-3">Giao thức</th>
                <th className="px-3 py-3">Tài khoản</th>
                <th className="px-3 py-3">{isRelay || isExit ? 'Egress / Tunnel' : 'Egress IP (Gen)'}</th>
                <th className="px-3 py-3">Conns / Traffic</th>
                <th className="px-3 py-3 text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {visibleProxies.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                    Chưa có proxy nào trên Node này. Nhấn{' '}
                    <strong>{isVPN ? 'Tạo VPN Proxy' : isRelay ? 'Tạo Relay Proxy' : isExit ? 'Tạo Proxy qua Relay' : 'Tạo Proxy'}</strong>{' '}
                    để cấp phát.
                  </td>
                </tr>
              ) : (
                visibleProxies.map((p) => {
                  const rowKey = proxyKey(p);
                  const isRowRelay = isRelay || isExit || p.backend === 'relay';
                  const rowOwnerOnline = isExit ? p.node_online : node.online;
                  return (
                  <tr key={rowKey} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2.5">
                      <input
                        type="checkbox"
                        checked={selectedKeys.includes(rowKey)}
                        onChange={() => toggleSelect(rowKey)}
                      />
                    </td>
                    <td className="px-3 py-2.5 font-mono font-semibold text-white">
                      {isExit ? (
                        <div>
                          <div>{p.node_ipv4 || p.node_fqdn || '—'}:{p.port}</div>
                          <div className="text-[10px] font-sans font-normal text-cyan-300 flex flex-wrap items-center gap-1">
                            <span>qua {p.node_name || p.node_id}</span>
                            {p.relay_exit_node_id !== node.id && (
                              <span className="rounded bg-amber-500/15 border border-amber-500/30 px-1 py-0.2 text-[9px] font-semibold text-amber-300">
                                {p.active_exit_node_id === node.id ? 'đang chạy (pool)' : 'dự phòng / pool'}
                              </span>
                            )}
                          </div>
                        </div>
                      ) : (
                        p.port
                      )}
                    </td>
                    <td className="px-3 py-2.5">
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-sky-300 uppercase">
                        {p.protocol}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-300">
                      <button
                        type="button"
                        disabled={!rowOwnerOnline}
                        onClick={() => setCredEditPort(p)}
                        title={rowOwnerOnline ? 'Bấm để đổi tài khoản & mật khẩu proxy' : 'Node đang offline'}
                        className="group inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 -mx-1.5 hover:bg-slate-800/80 hover:text-white disabled:opacity-60 disabled:hover:bg-transparent transition cursor-pointer disabled:cursor-not-allowed text-left"
                      >
                        <span>{p.username}:{showPass ? p.password || '' : '••••••••'}</span>
                        <Pencil className="h-3 w-3 text-slate-500 opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 transition shrink-0" />
                      </button>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-emerald-300">
                      {isVPN || p.backend === 'vpn' ? (
                        <div className="space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {vpnStateBadge(p.forward_target ? 'forwarding' : p.vpn_state)}
                            <span>{p.exit_ip || p.egress_ip || '(đang xác minh...)'}</span>
                            {p.exit_country && <span className="rounded bg-slate-800 px-1 text-[10px] text-amber-300">{p.exit_country}</span>}
                            {p.latency_ms ? <span className="text-[10px] text-slate-400">{p.latency_ms}ms</span> : null}
                          </div>
                          {p.forward_target ? (
                            <div className="text-[10px] flex flex-wrap items-center gap-1.5 font-sans">
                              <span className="rounded bg-cyan-500/15 border border-cyan-500/35 px-1.5 py-0.5 text-cyan-200 font-medium">
                                → {p.forward_target.label || p.forward_target.addr} ({p.forward_target.scheme.toUpperCase()})
                                {p.forward_target.expires_at ? ` · ${formatForwardRemaining(p.forward_target.expires_at)}` : ''}
                              </span>
                              <button
                                type="button"
                                disabled={!node.online || busy}
                                onClick={() => void handleClearForwardQuick(p)}
                                title="Gỡ Forward ngay và quay về VPN gốc"
                                className="inline-flex items-center gap-0.5 rounded border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 disabled:opacity-40 px-1.5 py-0.5 text-[10px] text-amber-300 cursor-pointer"
                              >
                                <Undo2 className="h-2.5 w-2.5" /> Gỡ
                              </button>
                              <span className="text-slate-500 font-mono">
                                (gốc: {p.vpn_provider?.toUpperCase()} · {p.vpn_location || '—'})
                              </span>
                            </div>
                          ) : (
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
                          )}
                          {p.last_error && (
                            <div className="text-[10px] text-rose-400 font-sans truncate max-w-xs" title={p.last_error}>
                              {p.last_error}
                            </div>
                          )}
                        </div>
                      ) : isRowRelay ? (
                        <div className="space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {relayStateBadge(p.relay_state, p.relay_transport)}
                            {p.relay_strategy && p.relay_strategy !== 'pinned' && (
                              <span
                                className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase border ${relayStrategyLabel(p.relay_strategy).cls}`}
                              >
                                {relayStrategyLabel(p.relay_strategy).text}
                              </span>
                            )}
                            <span>{p.egress_ip || 'Dynamic Pool'}</span>
                            {p.latency_ms ? <span className="text-[10px] text-slate-400">{p.latency_ms}ms</span> : null}
                          </div>
                          <div className="text-[10px] text-slate-400 flex flex-wrap items-center gap-1.5 font-sans">
                            <span className="font-mono text-indigo-300">
                              -{getProxyEgressMode(p)} ({p.egress_family})
                            </span>
                            <span>· gen #{p.generation}</span>
                            {!isExit && (
                              p.active_exit_node_id && p.active_exit_node_id !== p.relay_exit_node_id ? (
                                <span className="text-amber-300 font-medium">
                                  → {p.active_exit_node_name || p.active_exit_node_id}{' '}
                                  {p.relay_state === 'failover' ? '(dự phòng)' : ''}
                                </span>
                              ) : (
                                <span className="text-amber-300">
                                  → {p.active_exit_node_name || p.relay_exit_node_name || p.relay_exit_node_id || 'Pool'}
                                </span>
                              )
                            )}
                            {(p.total_exit_count || 0) > 1 && (
                              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                                {p.online_exit_count ?? 0}/{p.total_exit_count} exits
                              </span>
                            )}
                            <button
                              type="button"
                              onClick={() => void openPortSettings(p)}
                              title="Cấu hình chiến lược đa Exit, Failover, Pool & Tự xoay"
                              className="rounded border border-slate-700/80 bg-slate-950/80 hover:border-cyan-500/60 px-1.5 py-0.5 text-[10px] text-cyan-300 cursor-pointer"
                            >
                              {relayStrategyLabel(p.relay_strategy).text}
                              {p.auto_rotate_min > 0 ? ` · ${p.auto_rotate_min}p` : ''}
                            </button>
                          </div>
                        </div>
                      ) : (
                        <>
                          <div>
                            {p.egress_ip ? (
                              p.egress_ip
                            ) : p.egress_family === 'ipv6' ? (
                              <span className="text-amber-300">Chờ IPv6 (đang chạy IPv4)</span>
                            ) : (
                              '—'
                            )}
                          </div>
                          <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-500">
                            <select
                              value={getProxyEgressMode(p)}
                              disabled={!node.online || busy}
                              onChange={(e) => void handleChangeProxyEgressMode(p.port, e.target.value)}
                              title="Đổi chế độ egress (-64, -6, -4, -46)"
                              className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-300 disabled:opacity-50 cursor-pointer"
                            >
                              <option value="64">-64</option>
                              <option value="6" disabled={isIPv4OnlyNative}>
                                -6{isIPv4OnlyNative ? ' (cần IPv6)' : ''}
                              </option>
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
                      <div>
                        {p.active_conns} conn · ↓{formatBytes(p.bytes_out)} ↑{formatBytes(p.bytes_in)}
                      </div>
                      <ProxyPolicyBadges proxy={p} />
                    </td>
                    <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                      <span className="relative inline-block">
                        <button
                          onClick={() => void handleCopyOne(p)}
                          title={`Copy proxy (${copyFormat})`}
                          className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 p-1.5 text-emerald-300 cursor-pointer"
                        >
                          {copiedKey === rowKey ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                        </button>
                        {copiedKey === rowKey && (
                          <span className="pointer-events-none absolute -top-8 left-1/2 -translate-x-1/2 rounded bg-emerald-600 px-2 py-0.5 text-[10px] font-semibold text-white shadow-lg whitespace-nowrap">
                            Đã copy!
                          </span>
                        )}
                      </span>
                      {(isVPN || p.backend === 'vpn') && (
                        <button
                          onClick={() => setSwitchForwardPort(p)}
                          disabled={!node.online || busy}
                          title="Đổi nguồn VPN / Vị trí Geo / Forward tạm thời sang proxy khác (giữ nguyên user:pass & port)"
                          className={`rounded border p-1.5 disabled:opacity-40 cursor-pointer ${
                            p.forward_target
                              ? 'border-cyan-500/60 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300'
                              : 'border-slate-700 bg-slate-900 hover:bg-slate-800 text-cyan-300'
                          }`}
                        >
                          <ArrowLeftRight className="h-3.5 w-3.5" />
                        </button>
                      )}
                      <button
                        onClick={() =>
                          setQuotaEditTarget({
                            nodeId: p.node_id || nodeId,
                            nodeName: p.node_name || node.name,
                            proxy: p,
                          })
                        }
                        disabled={!rowOwnerOnline || busy}
                        title="Cài đặt Hạn sử dụng, Dung lượng (GB), Tốc độ (Mbps) & IP Whitelist"
                        className={`rounded border p-1.5 disabled:opacity-40 cursor-pointer ${
                          p.expires_at ||
                          (p.bandwidth_limit_bytes || 0) > 0 ||
                          (p.speed_limit_kbps || 0) > 0 ||
                          (p.ip_whitelist?.length || 0) > 0 ||
                          (p.auth_mode && p.auth_mode !== 'userpass')
                            ? 'border-emerald-500/60 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300'
                            : 'border-slate-700 bg-slate-900 hover:bg-slate-800 text-emerald-300'
                        }`}
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => void openPortSettings(p)}
                        disabled={!rowOwnerOnline || busy}
                        title={
                          isRowRelay
                            ? 'Cấu hình chiến lược đa Exit, Failover, Pool & Xoay Exit'
                            : isVPN
                            ? 'Cài đặt xoay IP, tự ngắt VPN & đổi Geo'
                            : 'Cài đặt tự xoay IP cho port'
                        }
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-violet-300 cursor-pointer"
                      >
                        <SlidersHorizontal className="h-3.5 w-3.5" />
                      </button>
                      {(isVPN || p.backend === 'vpn') && p.vpn_provider !== 'microwarp' && !p.forward_target && (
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
                      {(() => {
                        const canSwitchExit =
                          isRowRelay &&
                          Boolean(p.relay_strategy && p.relay_strategy !== 'pinned') &&
                          p.relay_rotate_mode !== 'same_exit_only';
                        const isForwarding = Boolean(p.forward_target);
                        const disableRotate =
                          !rowOwnerOnline ||
                          busy ||
                          isForwarding ||
                          (isRowRelay && p.egress_family === 'ipv4' && !canSwitchExit);
                        return (
                          <button
                            onClick={() => void handleRotate([p], false, false)}
                            disabled={disableRotate}
                            title={
                              isForwarding
                                ? 'Đang bật Forward tạm thời — hãy gỡ Forward trước khi xoay IP VPN'
                                : isVPN
                                ? 'Đổi IP VPN (theo chiến lược xoay của port)'
                                : isRowRelay
                                ? canSwitchExit
                                  ? 'Xoay IP / Chuyển sang NAT Exit Node tiếp theo trong pool'
                                  : p.egress_family === 'ipv4'
                                  ? 'Slot IPv4 cố định (pinned) chỉ có 1 IP — hãy đổi chiến lược sang Failover/Pool để xoay Exit'
                                  : 'Xoay IPv6 mới trên máy NAT Exit (giữ nguyên Relay port)'
                                : 'Xoay IPv6 (<5ms)'
                            }
                            className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-sky-300 cursor-pointer"
                          >
                            <RotateCw className="h-3.5 w-3.5" />
                          </button>
                        );
                      })()}
                      <button
                        onClick={() => void handleIssueRotateLink(p)}
                        title="Tạo Quick Rotate Link"
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 p-1.5 text-amber-300 cursor-pointer"
                      >
                        <Link2 className="h-3.5 w-3.5" />
                      </button>
                      {!isRowRelay && (
                        <button
                          onClick={() => void handleCheck(p.port)}
                          disabled={!node.online || busy}
                          title="Kiểm tra 2 chiều (Egress + Reachability)"
                          className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-emerald-300 cursor-pointer"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                        <MoveProxyPortButton proxy={p} online={rowOwnerOnline && !busy} onClick={() => setMovePortProxy(p)} />
                      <button
                        onClick={() => void handleDeleteProxies([p])}
                        disabled={!rowOwnerOnline || busy}
                        title="Xóa port"
                        className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 disabled:opacity-40 p-1.5 text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                  );
                })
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

      {/* Create Relay Proxy Modal (Relay Node & NAT Exit Node) */}
      {showCreateRelay && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 overflow-y-auto">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
            <h3 className="text-lg font-bold text-white">
              {isExit ? `Tạo Proxy qua Relay từ ${node.name}` : `Tạo Relay Proxy trên ${node.name}`}
            </h3>
            {selectableRelayPartners.length === 0 ? (
              <div className="space-y-4">
                <p className="text-sm text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg p-3">
                  {isExit
                    ? 'Chưa có Relay Node nào trên Hub. Hãy cài đặt ít nhất 1 Relay Node (VPS public) trước.'
                    : 'Chưa có NAT Exit Node (máy Windows/Linux) nào trên Hub. Hãy cài đặt ít nhất 1 NAT Exit Node trước.'}
                </p>
                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => setShowCreateRelay(false)}
                    className="rounded-lg bg-slate-800 px-4 py-2 text-xs text-white cursor-pointer"
                  >
                    Đóng
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleCreateRelayProxies} className="space-y-3">
                <div>
                  <label className="block text-xs text-slate-300 mb-1">
                    {isExit
                      ? 'Relay Node mở port public (VPS hỗ trợ) *'
                      : relayStrategy === 'pinned'
                      ? 'NAT Exit Node (máy đích Windows/Linux) *'
                      : 'NAT Exit Node chính (tùy chọn nếu dùng Pool động)'}
                  </label>
                  <select
                    required={isExit || relayStrategy === 'pinned'}
                    value={relayPartnerId}
                    onChange={(e) => {
                      const id = e.target.value;
                      setRelayPartnerId(id);
                      if (!isExit) {
                        const ex = allNodes.find((n) => n.id === id);
                        setRelayEgressMode(ex?.ipv6_multi_ready ? '64' : '4');
                        if (id && !relayExitPool.includes(id)) {
                          setRelayExitPool([id, ...relayExitPool]);
                        }
                      }
                    }}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    {!isExit && relayStrategy !== 'pinned' && (
                      <option value="">-- Tự động theo Pool (Dynamic Auto-Slot) --</option>
                    )}
                    {selectableRelayPartners.map((partner) => (
                      <option key={partner.id} value={partner.id}>
                        {partner.name} ·{' '}
                        {isExit
                          ? `${partner.relay_public_addr || partner.ipv4_public} · ${partner.online ? 'Online' : 'Offline'}`
                          : `${(partner.os_type || 'os').toUpperCase()} · ${
                              partner.ipv6_multi_ready ? 'Đa IPv6 ✓' : 'IPv4 Only'
                            } · ${partner.online ? 'Online' : 'Offline'}`}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Multi-Strategy Exit Routing Selector */}
                <div className="rounded-xl border border-cyan-500/25 bg-slate-950/60 p-3 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-cyan-300">Chiến lược định tuyến NAT Exit</span>
                    <span className="text-[10px] text-slate-400">Chạy 100% cục bộ trên Relay (kể cả khi mất Hub)</span>
                  </div>
                  <select
                    value={relayStrategy}
                    onChange={(e) =>
                      setRelayStrategy(
                        e.target.value as 'pinned' | 'failover' | 'round_robin' | 'least_conns' | 'lowest_latency' | 'random'
                      )
                    }
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                  >
                    <option value="pinned">Pinned — Cố định 1 NAT Exit duy nhất (mặc định)</option>
                    <option value="failover">Failover — Tự chuyển sang Exit dự phòng khi mất mạng / quá tải</option>
                    <option value="round_robin">Round-Robin — Xoay vòng tuần tự qua các Exit online</option>
                    <option value="least_conns">Least Conns — Chọn Exit ít kết nối nhất (tự cân bằng tải)</option>
                    <option value="lowest_latency">Lowest Latency — Ưu tiên Exit có ping RTT thấp nhất</option>
                    <option value="random">Random — Chọn ngẫu nhiên Exit online cho mỗi kết nối</option>
                  </select>

                  {relayStrategy !== 'pinned' && (
                    <div className="space-y-2.5 pt-1 border-t border-slate-800/80">
                      <div className="grid grid-cols-2 gap-2.5">
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">Nguồn Pool Exit</label>
                          <select
                            value={relayPoolScope}
                            onChange={(e) => setRelayPoolScope(e.target.value as 'explicit' | 'all_attached' | 'tag')}
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="explicit">Danh sách chọn tay (có thứ tự)</option>
                            <option value="all_attached">Tất cả Exit gắn vào Relay</option>
                            <option value="tag">Lọc tự động theo Tag Exit</option>
                          </select>
                        </div>
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">Hành vi khi bấm Xoay IP</label>
                          <select
                            value={relayRotateMode}
                            onChange={(e) =>
                              setRelayRotateMode(e.target.value as 'ipv6_then_exit' | 'switch_exit' | 'same_exit_only')
                            }
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="ipv6_then_exit">Xoay IPv6 trước, hết thì đổi Exit</option>
                            <option value="switch_exit">Luôn chuyển sang Exit tiếp theo</option>
                            <option value="same_exit_only">Chỉ xoay IPv6 trên Exit hiện tại</option>
                          </select>
                        </div>
                      </div>

                      {relayStrategy === 'failover' && (
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">Khi Exit chính online trở lại</label>
                          <select
                            value={relayFailbackMode}
                            onChange={(e) => setRelayFailbackMode(e.target.value as 'auto' | 'sticky')}
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="auto">Auto Failback — Tự quay về Exit chính sau 10s ổn định</option>
                            <option value="sticky">Sticky — Giữ nguyên Exit dự phòng cho đến khi lỗi hoặc xoay tay</option>
                          </select>
                        </div>
                      )}

                      {relayPoolScope === 'explicit' && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] text-slate-300">
                            Thứ tự ưu tiên Exit trong Pool ({relayExitPool.length} đã chọn — tự gắn vào Relay nếu chưa liên kết):
                          </div>
                          <div className="max-h-36 overflow-y-auto rounded-lg border border-slate-800 bg-slate-900 divide-y divide-slate-800/70">
                            {relayExitPool.map((eid, idx) => {
                              const ex = allExitNodes.find((n) => n.id === eid);
                              return (
                                <div key={eid} className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs">
                                  <label className="flex items-center gap-2 min-w-0 cursor-pointer">
                                    <input
                                      type="checkbox"
                                      checked
                                      onChange={() => setRelayExitPool(toggleOrderedPoolItem(relayExitPool, eid))}
                                    />
                                    <span className="rounded bg-cyan-500/15 px-1 text-[10px] font-mono text-cyan-300">
                                      #{idx + 1}
                                    </span>
                                    <span className="truncate text-white">{ex?.name || eid}</span>
                                    <span className={`text-[10px] ${ex?.online ? 'text-emerald-400' : 'text-slate-500'}`}>
                                      {ex?.online ? 'online' : 'offline'}
                                    </span>
                                  </label>
                                  <div className="flex items-center gap-1 shrink-0">
                                    <button
                                      type="button"
                                      disabled={idx === 0}
                                      onClick={() => setRelayExitPool(moveOrderedPoolItem(relayExitPool, idx, -1))}
                                      className="rounded border border-slate-700 p-0.5 text-slate-300 hover:bg-slate-800 disabled:opacity-30 cursor-pointer"
                                    >
                                      <ArrowUp className="h-3 w-3" />
                                    </button>
                                    <button
                                      type="button"
                                      disabled={idx === relayExitPool.length - 1}
                                      onClick={() => setRelayExitPool(moveOrderedPoolItem(relayExitPool, idx, 1))}
                                      className="rounded border border-slate-700 p-0.5 text-slate-300 hover:bg-slate-800 disabled:opacity-30 cursor-pointer"
                                    >
                                      <ArrowDown className="h-3 w-3" />
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                            {allExitNodes
                              .filter((ex) => !relayExitPool.includes(ex.id))
                              .map((ex) => (
                                <label
                                  key={ex.id}
                                  className="flex items-center gap-2 px-2.5 py-1.5 text-xs text-slate-400 hover:bg-slate-800/50 cursor-pointer"
                                >
                                  <input
                                    type="checkbox"
                                    checked={false}
                                    onChange={() => setRelayExitPool(toggleOrderedPoolItem(relayExitPool, ex.id))}
                                  />
                                  <span className="truncate">{ex.name}</span>
                                  <span className="text-[10px] text-slate-500">
                                    ({ex.ipv6_multi_ready ? 'Đa IPv6' : 'IPv4'} · {ex.online ? 'online' : 'offline'})
                                  </span>
                                </label>
                              ))}
                          </div>
                        </div>
                      )}

                      {relayPoolScope === 'all_attached' && (
                        <div className="text-[11px] text-cyan-200/90 bg-cyan-500/10 border border-cyan-500/30 rounded-lg px-2.5 py-1.5">
                          Pool tự động gồm toàn bộ NAT Exit Node đã gắn vào Relay này (và tự nhận thêm máy Exit mới gắn sau này).
                        </div>
                      )}

                      {relayPoolScope === 'tag' && (
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">
                            Tag lọc Exit Node (phân tách dấu phẩy, vd: <code>vn, fpt, win</code>)
                          </label>
                          <input
                            type="text"
                            value={relayTagFilter}
                            onChange={(e) => setRelayTagFilter(e.target.value)}
                            placeholder="vn, fpt"
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          />
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {selectedExitForModal && (
                  <div
                    className={`rounded-lg border px-3 py-2 text-[11px] ${
                      selectedExitForModal.ipv6_multi_ready
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                        : 'border-amber-500/30 bg-amber-500/10 text-amber-200'
                    }`}
                  >
                    {selectedExitForModal.ipv6_multi_ready
                      ? `Máy đích "${selectedExitForModal.name}" hỗ trợ Đa IPv6 (${selectedExitForModal.ipv6_subnet || '/64'}) — mỗi port sẽ có 1 địa chỉ IPv6 riêng biệt và xoay được độc lập.`
                      : `Máy đích "${selectedExitForModal.name}" hiện ở chế độ IPv4 Only (${selectedExitForModal.ipv6_multi_reason || 'chưa có /64'}) — các port sẽ ra Internet bằng IPv4 mạng nhà của máy đích.`}
                  </div>
                )}

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Số lượng port</label>
                    <input
                      type="number"
                      min={1}
                      max={500}
                      value={relayCount}
                      onChange={(e) => setRelayCount(Math.max(1, Number(e.target.value) || 1))}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Giao thức</label>
                    <select
                      value={relayProto}
                      onChange={(e) => setRelayProto(e.target.value)}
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
                    <label className="block text-xs text-slate-400 mb-1">Chế độ Egress trên máy đích</label>
                    <select
                      value={relayEgressMode}
                      onChange={(e) => setRelayEgressMode(e.target.value as '64' | '6' | '4' | '46')}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                    >
                      <option value="64" disabled={Boolean(selectedExitForModal && !selectedExitForModal.ipv6_multi_ready)}>
                        -64 — Ưu tiên IPv6 riêng, fallback IPv4
                      </option>
                      <option value="6" disabled={Boolean(selectedExitForModal && !selectedExitForModal.ipv6_multi_ready)}>
                        -6 — IPv6 riêng thuần
                      </option>
                      <option value="4">-4 — IPv4 mạng nhà</option>
                      <option value="46" disabled={Boolean(selectedExitForModal && !selectedExitForModal.ipv6_multi_ready)}>
                        -46 — Ưu tiên IPv4, fallback IPv6
                      </option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Cách sinh IPv6</label>
                    <select
                      value={relayIPv6Mode}
                      disabled={relayEgressMode === '4'}
                      onChange={(e) => setRelayIPv6Mode(e.target.value as 'random' | 'sequential')}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white disabled:opacity-40"
                    >
                      <option value="random">Random (khuyên dùng)</option>
                      <option value="sequential">Sequential</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Tiền tố Username</label>
                    <input
                      type="text"
                      value={relayUser}
                      onChange={(e) => setRelayUser(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">
                      {relayStrategy !== 'pinned' ? 'Tự xoay IP / đổi Exit (phút, 0 = tắt)' : 'Tự xoay IPv6 (phút, 0 = tắt)'}
                    </label>
                    <input
                      type="number"
                      min={0}
                      disabled={relayEgressMode === '4' && relayStrategy === 'pinned'}
                      value={relayAutoRot}
                      onChange={(e) => setRelayAutoRot(Math.max(0, Number(e.target.value) || 0))}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-40"
                    />
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="block text-xs text-slate-400">Mật khẩu chung (để trống nếu tự sinh)</label>
                    {!relayRandPass && (
                      <button
                        type="button"
                        onClick={() => setRelayPass(generateStrongPassword(12))}
                        className="text-[11px] text-sky-300 hover:text-sky-200 cursor-pointer"
                      >
                        Tạo mạnh
                      </button>
                    )}
                  </div>
                  <input
                    type="text"
                    disabled={relayRandPass}
                    value={relayPass}
                    placeholder={`≥ ${MIN_PROXY_PASSWORD_LEN} ký tự: chữ hoa, chữ thường & số`}
                    onChange={(e) => setRelayPass(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-40"
                  />
                  {!relayRandPass && relayPass && !checkProxyPassword(relayPass).ok && (
                    <div className="mt-1 text-[11px] text-rose-400">{checkProxyPassword(relayPass).error}</div>
                  )}
                  <label className="mt-2 inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={relayRandPass}
                      onChange={(e) => setRelayRandPass(e.target.checked)}
                    />
                    Random mật khẩu riêng cho mỗi port
                  </label>
                </div>

                <CreatePolicyFields value={createPolicy} onChange={setCreatePolicy} />

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowCreateRelay(false)}
                    className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 cursor-pointer"
                  >
                    Hủy
                  </button>
                  <button
                    type="submit"
                    disabled={busy || (isExit && !relayPartnerId) || (!isExit && relayStrategy === 'pinned' && !relayPartnerId)}
                    className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                  >
                    {busy ? 'Đang cấp phát...' : 'Tạo Relay Proxy'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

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
                  <option value="64">
                    {isIPv4OnlyNative
                      ? '-64 — Tạm chạy IPv4, tự nâng lên IPv6 khi VPS có IPv6 (khuyên dùng)'
                      : '-64 — Ưu tiên IPv6, fallback IPv4 (mặc định)'}
                  </option>
                  <option value="6" disabled={isIPv4OnlyNative}>
                    {isIPv4OnlyNative
                      ? '-6 — IPv6 thuần (VPS hiện chưa có IPv6)'
                      : '-6 — IPv6 thuần (từ chối đích chỉ có IPv4)'}
                  </option>
                  <option value="4">-4 — IPv4 thuần (dùng IPv4 VPS)</option>
                  <option value="46">-46 — Ưu tiên IPv4, fallback IPv6</option>
                </select>
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block text-xs text-slate-400">Mật khẩu chung (để trống nếu tự sinh)</label>
                  {!bulkRandPass && (
                    <button
                      type="button"
                      onClick={() => setBulkPass(generateStrongPassword(12))}
                      className="text-[11px] text-sky-300 hover:text-sky-200 cursor-pointer"
                    >
                      Tạo mạnh
                    </button>
                  )}
                </div>
                <input
                  type="text"
                  disabled={bulkRandPass}
                  value={bulkPass}
                  placeholder={`≥ ${MIN_PROXY_PASSWORD_LEN} ký tự: chữ hoa, chữ thường & số`}
                  onChange={(e) => setBulkPass(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-40"
                />
                {!bulkRandPass && bulkPass && !checkProxyPassword(bulkPass).ok && (
                  <div className="mt-1 text-[11px] text-rose-400">{checkProxyPassword(bulkPass).error}</div>
                )}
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
              <CreatePolicyFields value={createPolicy} onChange={setCreatePolicy} />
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
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 overflow-y-auto">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4 my-auto">
            <h3 className="text-lg font-bold text-white">Tạo VPN Geo-IPv4 Proxy trên {node.name}</h3>
            <form onSubmit={handleCreateVPN} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Nguồn VPN / Lease *</label>
                <select
                  required
                  value={vpnLeaseId}
                  onChange={(e) => {
                    const val = e.target.value;
                    setVpnLeaseId(val);
                    if (val === 'auto-warp' || val === 'local-microwarp') {
                      setVpnLocations([]);
                      setVpnLocKey('');
                    } else {
                      void loadLocationsForLease(val);
                    }
                  }}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                >
                  <option value="auto-warp">⚡ Cloudflare WARP Free (Tự động)</option>
                  <option value="local-microwarp">🐳 MicroWARP Sidecar (Cục bộ)</option>
                  {vpnLeases.map((l) => (
                    <option key={l.id} value={l.id}>
                      {l.account_name} ({l.provider.toUpperCase()}) · budget {l.seat_budget} seats · partition #{l.partition_index + 1}/{l.partition_total}
                    </option>
                  ))}
                </select>
                {vpnLeases.length === 0 && (
                  <p className="mt-1 text-[11px] text-slate-400">
                    Muốn dùng HMA / NordVPN / ExpressVPN / ZoogVPN / Surfshark / WARP+ License / file <code>.conf/.ovpn</code>? Vào mục <strong>Tài khoản VPN</strong> để thêm &amp; cấp Lease cho node này.
                  </p>
                )}
              </div>

              {vpnLeaseId === 'auto-warp' ? (
                <div className="space-y-2.5">
                  <div className="rounded-lg border border-orange-500/30 bg-orange-500/10 p-3 text-xs text-orange-200 space-y-1">
                    <div className="font-semibold">Cloudflare WARP Free — Tự khởi tạo từng port (0 cần Lease)</div>
                    <p className="text-orange-200/80 text-[11px]">
                      Node tự đăng ký 1 thiết bị WARP độc lập cho mỗi port, mã hóa cục bộ trong <code>node.db</code>, chạy <strong>Pure-Go in-process (0 sing-box, ~1–3MB RAM/port)</strong> và tự dọn sạch khi xóa port.
                    </p>
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Custom Endpoint IP:PORT (tùy chọn, trống = Anycast tự động)</label>
                    <input
                      type="text"
                      placeholder="vd: 162.159.192.1:2408"
                      value={vpnWarpEndpoint}
                      onChange={(e) => setVpnWarpEndpoint(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                    />
                  </div>
                </div>
              ) : vpnLeaseId === 'local-microwarp' ? (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">Địa chỉ SOCKS5 cục bộ *</label>
                      <input
                        type="text"
                        required
                        placeholder="127.0.0.1:1080"
                        value={vpnMwSocksAddr}
                        onChange={(e) => setVpnMwSocksAddr(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-teal-300"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">Chế độ MicroWARP</label>
                      <select
                        value={vpnMwProtocol}
                        onChange={(e) => setVpnMwProtocol(e.target.value as 'masque' | 'wg')}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                      >
                        <option value="masque">MASQUE HTTP/3 (Khuyến nghị)</option>
                        <option value="wg">Kernel WireGuard (~800KB RAM)</option>
                      </select>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Upstream SOCKS5 User (tùy chọn)</label>
                      <input
                        type="text"
                        placeholder="(trống = ALLOW_NO_AUTH=1)"
                        value={vpnMwUser}
                        onChange={(e) => setVpnMwUser(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Upstream SOCKS5 Pass (tùy chọn)</label>
                      <input
                        type="password"
                        placeholder="(trống = ALLOW_NO_AUTH=1)"
                        value={vpnMwPass}
                        onChange={(e) => setVpnMwPass(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                  </div>
                  {(() => {
                    const mwPort = vpnMwSocksAddr.includes(':') ? vpnMwSocksAddr.split(':').pop()?.trim() || '1080' : '1080';
                    const mwName = mwPort === '1080' ? 'microwarp' : `microwarp-${mwPort}`;
                    const mwVol = mwPort === '1080' ? 'microwarp-data' : `microwarp-data-${mwPort}`;
                    const sq = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;
                    const authFlags =
                      vpnMwUser.trim() && vpnMwPass
                        ? `-e SOCKS_USER=${sq(vpnMwUser.trim())} -e SOCKS_PASS=${sq(vpnMwPass)}`
                        : '-e ALLOW_NO_AUTH=1';
                    const mwCmd =
                      vpnMwProtocol === 'masque'
                        ? `docker run -d --name ${mwName} --restart unless-stopped -p 127.0.0.1:${mwPort}:1080 -e TUNNEL_PROTOCOL=masque ${authFlags} -v ${mwVol}:/var/lib/microwarp ghcr.io/ccbkkb/microwarp:latest`
                        : `docker run -d --name ${mwName} --restart unless-stopped --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.src_valid_mark=1 -p 127.0.0.1:${mwPort}:1080 ${authFlags} -v ${mwVol}:/var/lib/microwarp ghcr.io/ccbkkb/microwarp:latest`;
                    return (
                      <div className="rounded-lg border border-teal-500/30 bg-teal-500/10 p-2.5 space-y-1.5 text-[11px] text-teal-100">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold">Lệnh chạy container MicroWARP trên {node.name}:</span>
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard.writeText(mwCmd);
                              setVpnMwCopied(true);
                              setTimeout(() => setVpnMwCopied(false), 1800);
                            }}
                            className="inline-flex items-center gap-1 rounded border border-teal-400/40 bg-teal-950/60 px-2 py-0.5 text-[10px] text-teal-200 hover:bg-teal-900/70 cursor-pointer"
                          >
                            {vpnMwCopied ? <Check className="h-3 w-3 text-emerald-300" /> : <Copy className="h-3 w-3" />}
                            {vpnMwCopied ? 'Đã copy' : 'Copy'}
                          </button>
                        </div>
                        <pre className="rounded bg-slate-950/90 border border-slate-800 p-2 text-[10px] font-mono text-teal-300 overflow-x-auto whitespace-pre-wrap">
                          {mwCmd}
                        </pre>
                        <p className="text-teal-200/80 text-[10px]">
                          Nối thẳng <code>ChainDialer → 127.0.0.1:{mwPort}</code> với <strong>0 sing-box</strong> (~0MB RAM thêm/port). Nếu đổi giữa Kernel WG và MASQUE, xóa container &amp; volume cũ trước (<code>docker rm -f {mwName} &amp;&amp; docker volume rm {mwVol}</code>).
                        </p>
                      </div>
                    );
                  })()}
                </div>
              ) : (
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
              )}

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
                    <div className="flex items-center justify-between mb-1">
                      <label className="block text-xs text-slate-400">Mật khẩu (trống = tự sinh)</label>
                      <button
                        type="button"
                        onClick={() => setVpnPass(generateStrongPassword(12))}
                        className="text-[11px] text-sky-300 hover:text-sky-200 cursor-pointer"
                      >
                        Tạo mạnh
                      </button>
                    </div>
                    <input
                      type="text"
                      value={vpnPass}
                      placeholder={`≥ ${MIN_PROXY_PASSWORD_LEN} ký tự: Hoa, thường, số`}
                      onChange={(e) => setVpnPass(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                    {vpnPass && !checkProxyPassword(vpnPass).ok && (
                      <div className="mt-1 text-[11px] text-rose-400">{checkProxyPassword(vpnPass).error}</div>
                    )}
                  </div>
                </div>

                <div className={`grid ${vpnLeaseId === 'local-microwarp' ? 'grid-cols-1' : vpnLeaseId === 'auto-warp' ? 'grid-cols-2' : 'grid-cols-3'} gap-2.5`}>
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
                  {vpnLeaseId !== 'local-microwarp' && (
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
                  )}
                  {vpnLeaseId !== 'auto-warp' && vpnLeaseId !== 'local-microwarp' && (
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
                  )}
                </div>

                <CreatePolicyFields value={createPolicy} onChange={setCreatePolicy} />

                <div className="text-[11px] text-slate-400 bg-slate-950/60 border border-slate-800 rounded-lg p-2.5">
                  Lưu ý v1: Proxy VPN hỗ trợ <strong>TCP-only</strong> (HTTP/HTTPS &amp; SOCKS5 CONNECT) và tự chống rò DNS (ATYP=0x03) + Kill-Switch tuyệt đối.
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
                    disabled={busy || (vpnLeaseId !== 'auto-warp' && vpnLeaseId !== 'local-microwarp' && !vpnLocKey)}
                    className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                  >
                    {busy ? 'Đang khởi tạo...' : 'Tạo VPN Proxy'}
                  </button>
                </div>
              </form>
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
                  {isRelay || isExit || editPort.backend === 'relay'
                    ? `Chiến lược định tuyến NAT Exit — Port ${editPort.port}`
                    : `Chiến lược xoay IP ${isVPN || editPort.backend === 'vpn' ? '& Đổi Geo' : ''} — Port ${editPort.port}`}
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
                  <span className="text-xs font-semibold uppercase text-slate-300">
                    {isRelay || isExit || editPort.backend === 'relay' ? 'Tự xoay IP / Chuyển Exit định kỳ' : 'Tự xoay IP định kỳ'}
                  </span>
                  {!(isRelay || isExit || editPort.backend === 'relay') && (
                    <span className="text-[11px] text-slate-400">
                      Mặc định Node: {nodeDefaults.default_auto_rotate_min > 0 ? `${nodeDefaults.default_auto_rotate_min} phút` : 'Tắt'}
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2 text-sm text-slate-200">
                  <span>Tự xoay mỗi</span>
                  <input
                    type="number"
                    min={isRelay || isExit || editPort.backend === 'relay' ? 0 : -1}
                    max={10080}
                    value={editAutoRot}
                    onChange={(e) =>
                      setEditAutoRot(
                        Math.max(
                          isRelay || isExit || editPort.backend === 'relay' ? 0 : -1,
                          Number(e.target.value) || 0
                        )
                      )
                    }
                    className="w-24 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-center font-mono text-white"
                  />
                  <span>phút</span>
                  <span className="text-xs text-slate-400">
                    ({editAutoRot < 0 && !(isRelay || isExit || editPort.backend === 'relay')
                      ? `Theo Node (${nodeDefaults.default_auto_rotate_min > 0 ? nodeDefaults.default_auto_rotate_min + 'p' : 'Tắt'})`
                      : editAutoRot === 0
                      ? 'Đang tắt'
                      : `Mỗi ${editAutoRot} phút`})
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(isRelay || isExit || editPort.backend === 'relay'
                    ? [
                        { v: 0, label: 'Tắt' },
                        { v: 5, label: '5 phút' },
                        { v: 15, label: '15 phút' },
                        { v: 30, label: '30 phút' },
                        { v: 60, label: '60 phút' },
                      ]
                    : [
                        { v: -1, label: 'Theo mặc định Node' },
                        { v: 0, label: 'Tắt' },
                        { v: 5, label: '5 phút' },
                        { v: 15, label: '15 phút' },
                        { v: 30, label: '30 phút' },
                        { v: 60, label: '60 phút' },
                      ]
                  ).map((opt) => (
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

              {/* Relay Multi-Strategy Live Editor */}
              {(isRelay || isExit || editPort.backend === 'relay') && (
                <div className="rounded-xl border border-cyan-500/30 bg-slate-950/60 p-4 space-y-3">
                  <div className="text-xs font-semibold uppercase text-cyan-300">
                    Chiến lược định tuyến NAT Exit (cập nhật trực tiếp, 0 ngắt port)
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {(
                      [
                        { id: 'pinned', title: 'Pinned (Cố định)', desc: 'Chỉ đi qua 1 Exit chính, offline sẽ báo lỗi' },
                        { id: 'failover', title: 'Failover (Dự phòng)', desc: 'Tự nhảy sang Exit dự phòng khi lỗi / đầy max_conns' },
                        { id: 'round_robin', title: 'Round-Robin', desc: 'Xoay vòng tuần tự các Exit online theo từng kết nối' },
                        { id: 'least_conns', title: 'Least Conns', desc: 'Chọn Exit ít kết nối / ít tải nhất trong pool' },
                        { id: 'lowest_latency', title: 'Lowest Latency', desc: 'Chọn Exit có ping RTT thấp nhất (ưu tiên QUIC)' },
                        { id: 'random', title: 'Random', desc: 'Chọn ngẫu nhiên 1 Exit online cho mỗi kết nối' },
                      ] as const
                    ).map((st) => (
                      <button
                        key={st.id}
                        type="button"
                        onClick={() => setEditRelayStrategy(st.id)}
                        className={`rounded-lg border p-2.5 text-left cursor-pointer transition ${
                          editRelayStrategy === st.id
                            ? 'border-cyan-500 bg-cyan-500/15 text-white'
                            : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-600'
                        }`}
                      >
                        <div className="text-xs font-semibold">{st.title}</div>
                        <div className="text-[10px] text-slate-400 mt-0.5">{st.desc}</div>
                      </button>
                    ))}
                  </div>

                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">NAT Exit Node chính</label>
                    <select
                      value={editRelayPrimaryExit}
                      onChange={(e) => {
                        const id = e.target.value;
                        setEditRelayPrimaryExit(id);
                        if (id && !editRelayExitPool.includes(id)) {
                          setEditRelayExitPool([id, ...editRelayExitPool]);
                        }
                      }}
                      className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                    >
                      {editRelayStrategy !== 'pinned' && (
                        <option value="">-- Không cố định (tự động theo Pool) --</option>
                      )}
                      {allExitNodes.map((ex) => (
                        <option key={ex.id} value={ex.id}>
                          {ex.name} ({ex.ipv6_multi_ready ? 'Đa IPv6' : 'IPv4'} · {ex.online ? 'Online' : 'Offline'})
                        </option>
                      ))}
                    </select>
                  </div>

                  {editRelayStrategy !== 'pinned' && (
                    <div className="space-y-3 pt-2 border-t border-slate-800">
                      <div className="grid grid-cols-2 gap-2.5">
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">Phạm vi Pool Exit</label>
                          <select
                            value={editRelayPoolScope}
                            onChange={(e) =>
                              setEditRelayPoolScope(e.target.value as 'explicit' | 'all_attached' | 'tag')
                            }
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="explicit">Danh sách chọn tay (có thứ tự)</option>
                            <option value="all_attached">Tất cả Exit gắn vào Relay</option>
                            <option value="tag">Lọc tự động theo Tag Exit</option>
                          </select>
                        </div>
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">Khi bấm Xoay IP / Quick Link</label>
                          <select
                            value={editRelayRotateMode}
                            onChange={(e) =>
                              setEditRelayRotateMode(
                                e.target.value as 'ipv6_then_exit' | 'switch_exit' | 'same_exit_only'
                              )
                            }
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="ipv6_then_exit">Xoay IPv6 trước, hết thì đổi Exit</option>
                            <option value="switch_exit">Luôn chuyển sang Exit tiếp theo</option>
                            <option value="same_exit_only">Chỉ xoay IPv6 trên Exit hiện tại</option>
                          </select>
                        </div>
                      </div>

                      {editRelayStrategy === 'failover' && (
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">Chế độ quay về (Failback)</label>
                          <select
                            value={editRelayFailback}
                            onChange={(e) => setEditRelayFailback(e.target.value as 'auto' | 'sticky')}
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="auto">Auto — Tự quay về Exit chính sau 10s online ổn định</option>
                            <option value="sticky">Sticky — Giữ nguyên Exit dự phòng tới khi lỗi hoặc xoay</option>
                          </select>
                        </div>
                      )}

                      {editRelayPoolScope === 'explicit' && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] text-slate-300">
                            Thứ tự ưu tiên Pool ({editRelayExitPool.length} Exit đã chọn):
                          </div>
                          <div className="max-h-40 overflow-y-auto rounded-lg border border-slate-800 bg-slate-900 divide-y divide-slate-800/70">
                            {editRelayExitPool.map((eid, idx) => {
                              const ex = allExitNodes.find((n) => n.id === eid);
                              return (
                                <div key={eid} className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs">
                                  <label className="flex items-center gap-2 min-w-0 cursor-pointer">
                                    <input
                                      type="checkbox"
                                      checked
                                      onChange={() =>
                                        setEditRelayExitPool(toggleOrderedPoolItem(editRelayExitPool, eid))
                                      }
                                    />
                                    <span className="rounded bg-cyan-500/15 px-1 text-[10px] font-mono text-cyan-300">
                                      #{idx + 1}
                                    </span>
                                    <span className="truncate text-white">{ex?.name || eid}</span>
                                    <span className={`text-[10px] ${ex?.online ? 'text-emerald-400' : 'text-slate-500'}`}>
                                      {ex?.online ? 'online' : 'offline'}
                                    </span>
                                  </label>
                                  <div className="flex items-center gap-1 shrink-0">
                                    <button
                                      type="button"
                                      disabled={idx === 0}
                                      onClick={() =>
                                        setEditRelayExitPool(moveOrderedPoolItem(editRelayExitPool, idx, -1))
                                      }
                                      className="rounded border border-slate-700 p-0.5 text-slate-300 hover:bg-slate-800 disabled:opacity-30 cursor-pointer"
                                    >
                                      <ArrowUp className="h-3 w-3" />
                                    </button>
                                    <button
                                      type="button"
                                      disabled={idx === editRelayExitPool.length - 1}
                                      onClick={() =>
                                        setEditRelayExitPool(moveOrderedPoolItem(editRelayExitPool, idx, 1))
                                      }
                                      className="rounded border border-slate-700 p-0.5 text-slate-300 hover:bg-slate-800 disabled:opacity-30 cursor-pointer"
                                    >
                                      <ArrowDown className="h-3 w-3" />
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                            {allExitNodes
                              .filter((ex) => !editRelayExitPool.includes(ex.id))
                              .map((ex) => (
                                <label
                                  key={ex.id}
                                  className="flex items-center gap-2 px-2.5 py-1.5 text-xs text-slate-400 hover:bg-slate-800/50 cursor-pointer"
                                >
                                  <input
                                    type="checkbox"
                                    checked={false}
                                    onChange={() =>
                                      setEditRelayExitPool(toggleOrderedPoolItem(editRelayExitPool, ex.id))
                                    }
                                  />
                                  <span className="truncate">{ex.name}</span>
                                  <span className="text-[10px] text-slate-500">
                                    ({ex.ipv6_multi_ready ? 'Đa IPv6' : 'IPv4'} · {ex.online ? 'online' : 'offline'})
                                  </span>
                                </label>
                              ))}
                          </div>
                        </div>
                      )}

                      {editRelayPoolScope === 'all_attached' && (
                        <div className="text-[11px] text-cyan-200/90 bg-cyan-500/10 border border-cyan-500/30 rounded-lg px-2.5 py-1.5">
                          Tự động sử dụng tất cả NAT Exit Node gắn vào Relay Node này.
                        </div>
                      )}

                      {editRelayPoolScope === 'tag' && (
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">
                            Tag lọc Exit Node (phân tách dấu phẩy, vd: <code>vn, fpt</code>)
                          </label>
                          <input
                            type="text"
                            value={editRelayTagFilter}
                            onChange={(e) => setEditRelayTagFilter(e.target.value)}
                            placeholder="vn, fpt"
                            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          />
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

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

      {movePortProxy && (
        <MoveProxyPortModal
          proxy={movePortProxy}
          onClose={() => setMovePortProxy(null)}
          onMoved={(port, syncPending) => {
            setProxies((list) => list.map((proxy) =>
              proxy.node_id === movePortProxy.node_id && proxy.proxy_id === movePortProxy.proxy_id
                ? { ...proxy, port, active_conns: 0 }
                : proxy
            ));
            setSelectedKeys([]);
            setMovePortProxy(null);
            notify('ok', 'Đã chuyển sang cổng ' + port + (syncPending ? ', Hub đang đồng bộ' : ''));
            if (!syncPending) void loadAll();
          }}
        />
      )}

      {/* VPN Live Source Switch & Temporary Upstream Forward Modal */}
      {switchForwardPort && (
        <VPNSourceForwardModal
          proxy={switchForwardPort}
          leases={vpnLeases}
          onClose={() => setSwitchForwardPort(null)}
          onDone={(text) => {
            setSwitchForwardPort(null);
            notify('ok', text);
            void loadAll();
          }}
        />
      )}

      {/* Click-to-Edit Proxy Username & Password Modal */}
      {credEditPort && (
        <ProxyCredentialsModal
          proxy={credEditPort}
          ownerNodeId={credEditPort.node_id || nodeId}
          onClose={() => setCredEditPort(null)}
          onSaved={(text) => {
            setCredEditPort(null);
            notify('ok', text);
            void loadAll();
          }}
        />
      )}

      {/* Node Live Log Viewer Modal (Plan 013) */}
      {showLiveLogs && (
        <LiveLogModal
          title={`Nhật ký trực tiếp — ${node.name}`}
          subtitle={`ID: ${node.id} · ${node.node_kind || 'ipv6'} · tự động làm mới mỗi 2 giây qua tunnel`}
          endpoint={`/api/v1/nodes/${node.id}/live-logs`}
          onClose={() => setShowLiveLogs(false)}
        />
      )}

      {/* Per-Proxy & Bulk Quota / Speed Limit / IP Whitelist Modal (Plan 013) */}
      {quotaEditTarget && (
        <ProxyQuotaModal
          nodeId={quotaEditTarget.nodeId}
          nodeName={quotaEditTarget.nodeName}
          proxy={quotaEditTarget.proxy}
          bulkPorts={quotaEditTarget.bulkPorts}
          onClose={() => setQuotaEditTarget(null)}
          onSaved={(text) => {
            setQuotaEditTarget(null);
            setSelectedKeys([]);
            notify('ok', text);
            void loadAll();
          }}
        />
      )}
    </div>
  );
};
