import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  Forward,
  Globe,
  RefreshCw,
  Search,
  ShieldCheck,
  Undo2,
  X,
} from 'lucide-react';
import { apiFetch } from '../api';
import { HubMirrorProxy, VPNAccountLease, VPNLocation } from '../types';

export function formatForwardRemaining(expiresAt?: string): string {
  if (!expiresAt) return '';
  const diffMs = new Date(expiresAt).getTime() - Date.now();
  if (Number.isNaN(diffMs)) return '';
  if (diffMs <= 0) return 'sắp quay về';
  const totalMin = Math.ceil(diffMs / 60000);
  if (totalMin < 60) return `còn ${totalMin}p`;
  const hours = Math.floor(totalMin / 60);
  const mins = totalMin % 60;
  if (hours < 24) return mins > 0 ? `còn ${hours}g ${mins}p` : `còn ${hours}g`;
  const days = Math.floor(hours / 24);
  const remH = hours % 24;
  return remH > 0 ? `còn ${days}n ${remH}g` : `còn ${days} ngày`;
}

interface Props {
  proxy: HubMirrorProxy;
  leases?: VPNAccountLease[];
  onClose: () => void;
  onDone: (msg: string) => void;
}

type ModalTab = 'source' | 'fleet' | 'custom';

const TTL_PRESETS: { label: string; minutes: number }[] = [
  { label: 'Không giới hạn', minutes: 0 },
  { label: '15 phút', minutes: 15 },
  { label: '1 giờ', minutes: 60 },
  { label: '6 giờ', minutes: 360 },
  { label: '24 giờ', minutes: 1440 },
];

export const VPNSourceForwardModal: React.FC<Props> = ({
  proxy,
  leases: initialLeases,
  onClose,
  onDone,
}) => {
  const [tab, setTab] = useState<ModalTab>(() =>
    proxy.forward_target?.kind === 'custom'
      ? 'custom'
      : proxy.forward_target?.kind === 'fleet'
      ? 'fleet'
      : 'source'
  );
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  // --- Tab 1: Switch VPN Source / Location ---
  const [leases, setLeases] = useState<VPNAccountLease[]>(initialLeases || []);
  const [leasesLoaded, setLeasesLoaded] = useState(Boolean(initialLeases));
  const initialSourceChoice = () => {
    if (proxy.vpn_lease_id?.startsWith('auto-warp:')) return 'auto-warp';
    if (proxy.vpn_lease_id?.startsWith('local-microwarp:')) return 'local-microwarp';
    return proxy.vpn_lease_id || 'auto-warp';
  };
  const [selectedSource, setSelectedSource] = useState<string>(initialSourceChoice);
  const [locations, setLocations] = useState<VPNLocation[]>([]);
  const [locLoading, setLocLoading] = useState(false);
  const [locFilter, setLocFilter] = useState('');
  const [selectedLocKey, setSelectedLocKey] = useState(proxy.vpn_location || '');
  const [serverIPOverride, setServerIPOverride] = useState('');
  const [warpEndpoint, setWarpEndpoint] = useState(
    proxy.vpn_lease_id?.startsWith('auto-warp:') ? proxy.vpn_server_ip || '' : ''
  );
  const [mwSocksAddr, setMwSocksAddr] = useState(
    proxy.vpn_lease_id?.startsWith('local-microwarp:')
      ? proxy.vpn_server_ip || '127.0.0.1:1080'
      : '127.0.0.1:1080'
  );
  const [mwProtocol, setMwProtocol] = useState<'masque' | 'wg'>('masque');
  const [mwUser, setMwUser] = useState('');
  const [mwPass, setMwPass] = useState('');

  // --- Tab 2: Fleet Proxy Forward ---
  const [fleetProxies, setFleetProxies] = useState<HubMirrorProxy[]>([]);
  const [fleetLoading, setFleetLoading] = useState(false);
  const [fleetLoaded, setFleetLoaded] = useState(false);
  const [fleetSearch, setFleetSearch] = useState('');
  const [fleetKindFilter, setFleetKindFilter] = useState<'all' | 'native' | 'vpn' | 'relay'>('all');
  const [selectedFleetKey, setSelectedFleetKey] = useState<string>(() =>
    proxy.forward_target?.kind === 'fleet' && proxy.forward_target.target_node_id && proxy.forward_target.target_port
      ? `${proxy.forward_target.target_node_id}:${proxy.forward_target.target_port}`
      : ''
  );
  const [fleetLabel, setFleetLabel] = useState(
    proxy.forward_target?.kind === 'fleet' ? proxy.forward_target.label || '' : ''
  );
  const [fleetTTL, setFleetTTL] = useState(0);

  // --- Tab 3: Custom Upstream Forward ---
  const [customPaste, setCustomPaste] = useState('');
  const [customScheme, setCustomScheme] = useState<'socks5' | 'http'>(
    proxy.forward_target?.kind === 'custom' && proxy.forward_target.scheme === 'http' ? 'http' : 'socks5'
  );
  const [customAddr, setCustomAddr] = useState(
    proxy.forward_target?.kind === 'custom' ? proxy.forward_target.addr || '' : ''
  );
  const [customUser, setCustomUser] = useState('');
  const [customPass, setCustomPass] = useState('');
  const [customLabel, setCustomLabel] = useState(
    proxy.forward_target?.kind === 'custom' ? proxy.forward_target.label || '' : ''
  );
  const [customTTL, setCustomTTL] = useState(0);

  // Load node's VPN leases if not passed in by parent (e.g. opened from FleetProxiesView)
  useEffect(() => {
    if (leasesLoaded) return;
    let cancelled = false;
    apiFetch<VPNAccountLease[]>(`/api/v1/nodes/${proxy.node_id}/vpn/leases`)
      .then((list) => {
        if (!cancelled) {
          setLeases(list || []);
          setLeasesLoaded(true);
        }
      })
      .catch(() => {
        if (!cancelled) setLeasesLoaded(true);
      });
    return () => {
      cancelled = true;
    };
  }, [leasesLoaded, proxy.node_id]);

  // Load locations whenever a Hub VPN lease is selected in Tab 1
  const selectedLeaseObj = useMemo(
    () => leases.find((l) => l.id === selectedSource) || null,
    [leases, selectedSource]
  );

  const isMultiLocProvider = Boolean(
    selectedLeaseObj &&
      selectedLeaseObj.provider !== 'file' &&
      selectedLeaseObj.provider !== 'warp' &&
      selectedLeaseObj.provider !== 'microwarp'
  );

  useEffect(() => {
    if (!selectedLeaseObj || !isMultiLocProvider) {
      setLocations([]);
      return;
    }
    let cancelled = false;
    setLocLoading(true);
    apiFetch<VPNLocation[]>(
      `/api/v1/nodes/${proxy.node_id}/vpn/locations?lease_id=${encodeURIComponent(selectedLeaseObj.id)}`
    )
      .then((list) => {
        if (cancelled) return;
        const locs = list || [];
        setLocations(locs);
        if (locs.length > 0 && !locs.some((l) => l.key === selectedLocKey)) {
          setSelectedLocKey(locs[0].key);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setLocations([]);
          setErrMsg(err instanceof Error ? err.message : 'Không tải được danh sách vị trí Geo');
        }
      })
      .finally(() => {
        if (!cancelled) setLocLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedLeaseObj?.id, isMultiLocProvider, proxy.node_id]);

  // Load Fleet proxies when Tab 2 is opened
  useEffect(() => {
    if (tab !== 'fleet' || fleetLoaded) return;
    let cancelled = false;
    setFleetLoading(true);
    apiFetch<HubMirrorProxy[]>('/api/v1/fleet/proxies')
      .then((list) => {
        if (!cancelled) {
          setFleetProxies(list || []);
          setFleetLoaded(true);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setErrMsg(err instanceof Error ? err.message : 'Không tải được danh sách Fleet proxy');
        }
      })
      .finally(() => {
        if (!cancelled) setFleetLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tab, fleetLoaded]);

  const filteredLocations = useMemo(() => {
    const q = locFilter.trim().toLowerCase();
    if (!q) return locations;
    return locations.filter(
      (l) =>
        l.label.toLowerCase().includes(q) ||
        l.country.toLowerCase().includes(q) ||
        l.country_name.toLowerCase().includes(q) ||
        l.city.toLowerCase().includes(q) ||
        l.key.toLowerCase().includes(q)
    );
  }, [locations, locFilter]);

  const filteredFleet = useMemo(() => {
    const q = fleetSearch.trim().toLowerCase();
    return fleetProxies.filter((item) => {
      if (!item.enabled) return false;
      if (item.node_id === proxy.node_id && item.port === proxy.port) return false;
      const backend = item.backend || 'native';
      if (fleetKindFilter !== 'all' && backend !== fleetKindFilter) return false;
      if (!q) return true;
      return (
        (item.node_name || '').toLowerCase().includes(q) ||
        (item.node_ipv4 || '').toLowerCase().includes(q) ||
        String(item.port).includes(q) ||
        (item.exit_ip || item.egress_ip || '').toLowerCase().includes(q) ||
        (item.exit_country || '').toLowerCase().includes(q) ||
        (item.vpn_location || '').toLowerCase().includes(q) ||
        (item.vpn_provider || '').toLowerCase().includes(q) ||
        (item.note || '').toLowerCase().includes(q)
      );
    });
  }, [fleetProxies, fleetSearch, fleetKindFilter, proxy.node_id, proxy.port]);

  // Smart 1-line upstream proxy parser for Tab 3 (Custom)
  const parseCustomProxyString = (raw: string) => {
    setCustomPaste(raw);
    const s = raw.trim();
    if (!s) return;

    let work = s;
    if (/^socks5h?:\/\//i.test(work)) {
      setCustomScheme('socks5');
      work = work.replace(/^socks5h?:\/\//i, '');
    } else if (/^https?:\/\//i.test(work)) {
      setCustomScheme('http');
      work = work.replace(/^https?:\/\//i, '');
    }
    // Strip trailing slash
    work = work.replace(/\/+$/, '');

    // Format: user:pass@host:port
    const atIdx = work.lastIndexOf('@');
    if (atIdx > 0) {
      const credPart = work.slice(0, atIdx);
      const hostPart = work.slice(atIdx + 1);
      const colonIdx = credPart.indexOf(':');
      if (colonIdx >= 0) {
        setCustomUser(credPart.slice(0, colonIdx));
        setCustomPass(credPart.slice(colonIdx + 1));
      } else {
        setCustomUser(credPart);
        setCustomPass('');
      }
      setCustomAddr(hostPart);
      return;
    }

    // Format: host:port:user:pass (4 colon-separated parts, IPv4/hostname)
    const parts = work.split(':');
    if (parts.length === 4 && /^\d+$/.test(parts[1])) {
      setCustomAddr(`${parts[0]}:${parts[1]}`);
      setCustomUser(parts[2]);
      setCustomPass(parts[3]);
      return;
    }
    // Format: host:port
    if (parts.length === 2 && /^\d+$/.test(parts[1])) {
      setCustomAddr(work);
    }
  };

  const handleClearForward = async () => {
    setBusy(true);
    setErrMsg('');
    try {
      await apiFetch(`/api/v1/nodes/${proxy.node_id}/proxies/${proxy.port}/forward`, {
        method: 'DELETE',
      });
      onDone(`Đã gỡ Forward trên port ${proxy.port} — đang quay về VPN gốc (${proxy.vpn_provider?.toUpperCase() || 'VPN'})`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Gỡ Forward thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitSource = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrMsg('');
    try {
      const body: Record<string, unknown> = { clear_forward: true };
      if (selectedSource === 'auto-warp') {
        body.auto_warp = true;
        if (warpEndpoint.trim()) body.warp_endpoint = warpEndpoint.trim();
      } else if (selectedSource === 'local-microwarp') {
        body.local_microwarp = true;
        body.microwarp_socks_addr = mwSocksAddr.trim();
        body.microwarp_protocol = mwProtocol;
        if (mwUser.trim()) body.microwarp_username = mwUser.trim();
        if (mwPass) body.microwarp_password = mwPass;
      } else {
        body.lease_id = selectedSource;
        if (isMultiLocProvider && selectedLocKey) {
          body.location_key = selectedLocKey;
        }
        if (serverIPOverride.trim()) {
          body.server_ip = serverIPOverride.trim();
        }
      }
      await apiFetch(`/api/v1/nodes/${proxy.node_id}/proxies/${proxy.port}/source`, {
        method: 'POST',
        body,
      });
      onDone(`Đã chuyển nguồn VPN cho port ${proxy.port} (giữ nguyên user:pass & port)!`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Chuyển nguồn VPN thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitFleet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFleetKey) {
      setErrMsg('Hãy chọn 1 proxy đích trong danh sách Fleet');
      return;
    }
    const lastColon = selectedFleetKey.lastIndexOf(':');
    const targetNodeID = selectedFleetKey.slice(0, lastColon);
    const targetPort = Number(selectedFleetKey.slice(lastColon + 1));
    setBusy(true);
    setErrMsg('');
    try {
      await apiFetch(`/api/v1/nodes/${proxy.node_id}/proxies/${proxy.port}/forward`, {
        method: 'PUT',
        body: {
          mode: 'fleet',
          target_node_id: targetNodeID,
          target_port: targetPort,
          label: fleetLabel.trim() || undefined,
          ttl_minutes: Math.max(0, Number(fleetTTL) || 0),
        },
      });
      const targetObj = fleetProxies.find((x) => `${x.node_id}:${x.port}` === selectedFleetKey);
      const targetName = fleetLabel.trim() || `${targetObj?.node_name || targetNodeID}:${targetPort}`;
      onDone(`Port ${proxy.port} đang Forward tạm thời → ${targetName} (đã giải phóng RAM & seat VPN)!`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Gắn Fleet Forward thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!customAddr.trim()) {
      setErrMsg('Nhập địa chỉ proxy đích (host:port)');
      return;
    }
    setBusy(true);
    setErrMsg('');
    try {
      await apiFetch(`/api/v1/nodes/${proxy.node_id}/proxies/${proxy.port}/forward`, {
        method: 'PUT',
        body: {
          mode: 'custom',
          scheme: customScheme,
          addr: customAddr.trim(),
          username: customUser,
          password: customPass,
          label: customLabel.trim() || undefined,
          ttl_minutes: Math.max(0, Number(customTTL) || 0),
        },
      });
      onDone(`Port ${proxy.port} đang Forward tạm thời → ${customLabel.trim() || customAddr.trim()}!`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Gắn Custom Forward thất bại');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 overflow-y-auto">
      <div className="w-full max-w-2xl rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4 my-auto">
        {/* Header */}
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <ArrowLeftRight className="h-5 w-5 text-cyan-400" />
              <h3 className="text-lg font-bold text-white">
                Chuyển nguồn / Vị trí / Forward — Port {proxy.port}
              </h3>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Giữ nguyên <span className="font-mono text-emerald-300">{proxy.node_ipv4 || proxy.node_name}:{proxy.port}</span> ·{' '}
              <span className="font-mono text-slate-200">{proxy.username}</span> · giao thức{' '}
              <span className="uppercase text-sky-300">{proxy.protocol}</span> & Quick Rotate Link.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-800 bg-slate-950 hover:bg-slate-800 p-1.5 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Active Forward Banner */}
        {proxy.forward_target && (
          <div className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-0.5 text-xs">
              <div className="flex flex-wrap items-center gap-1.5 font-semibold text-cyan-200">
                <Forward className="h-3.5 w-3.5 text-cyan-400" />
                <span>
                  Đang Forward tạm thời →{' '}
                  <span className="font-mono text-white">
                    {proxy.forward_target.label || proxy.forward_target.addr}
                  </span>
                </span>
                <span className="rounded bg-cyan-500/20 border border-cyan-500/40 px-1.5 py-0.5 text-[10px] uppercase">
                  {proxy.forward_target.scheme}
                </span>
                {proxy.forward_target.expires_at && (
                  <span className="rounded bg-amber-500/20 border border-amber-500/40 px-1.5 py-0.5 text-[10px] text-amber-200">
                    {formatForwardRemaining(proxy.forward_target.expires_at)}
                  </span>
                )}
              </div>
              <div className="text-[11px] text-slate-300">
                VPN gốc đang bảo lưu:{' '}
                <span className="font-mono text-violet-300">
                  {proxy.vpn_provider?.toUpperCase() || 'VPN'} · {proxy.vpn_location || '—'}
                </span>
              </div>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleClearForward()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer shrink-0"
            >
              <Undo2 className="h-3.5 w-3.5" /> Gỡ Forward — Quay về VPN gốc
            </button>
          </div>
        )}

        {/* Tabs */}
        <div className="grid grid-cols-3 gap-1.5 rounded-xl bg-slate-950 p-1 border border-slate-800">
          <button
            type="button"
            onClick={() => {
              setTab('source');
              setErrMsg('');
            }}
            className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition cursor-pointer ${
              tab === 'source'
                ? 'bg-violet-600 text-white shadow'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            }`}
          >
            <Globe className="h-3.5 w-3.5" /> Đổi Nguồn / Vị trí
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('fleet');
              setErrMsg('');
            }}
            className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition cursor-pointer ${
              tab === 'fleet'
                ? 'bg-cyan-600 text-white shadow'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            }`}
          >
            <Forward className="h-3.5 w-3.5" /> Forward Proxy Fleet
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('custom');
              setErrMsg('');
            }}
            className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition cursor-pointer ${
              tab === 'custom'
                ? 'bg-emerald-600 text-white shadow'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" /> Forward Ngoài (Custom)
          </button>
        </div>

        {errMsg && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {errMsg}
          </div>
        )}

        {/* TAB 1: Switch VPN Source / Location */}
        {tab === 'source' && (
          <form onSubmit={handleSubmitSource} className="space-y-3.5">
            <div>
              <label className="block text-xs text-slate-300 mb-1">Chọn nguồn VPN đích</label>
              <select
                value={selectedSource}
                onChange={(e) => {
                  setSelectedSource(e.target.value);
                  setServerIPOverride('');
                  setErrMsg('');
                }}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                <optgroup label="Nguồn cục bộ (0 sing-box, không tốn seat Hub)">
                  <option value="auto-warp">Cloudflare WARP 1-Click (Pure-Go In-Process)</option>
                  <option value="local-microwarp">MicroWARP Sidecar cục bộ (127.0.0.1)</option>
                </optgroup>
                {leases.length > 0 && (
                  <optgroup label="VPN Leases đã gán cho Node này">
                    {leases.map((l) => (
                      <option key={l.id} value={l.id}>
                        {l.account_name || l.account_id} · {l.provider.toUpperCase()} (seat budget: {l.seat_budget})
                      </option>
                    ))}
                  </optgroup>
                )}
              </select>
            </div>

            {selectedSource === 'auto-warp' && (
              <div className="rounded-xl border border-orange-500/30 bg-orange-500/5 p-3 space-y-2">
                <div className="text-xs text-orange-200">
                  Dùng Cloudflare WARP Pure-Go nội bộ (~1–3 MB RAM, 0 sing-box).
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Endpoint Cloudflare WARP tùy chọn (để trống = Anycast tự động)
                  </label>
                  <input
                    type="text"
                    placeholder="vd: 162.159.192.1:2408"
                    value={warpEndpoint}
                    onChange={(e) => setWarpEndpoint(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                  />
                </div>
              </div>
            )}

            {selectedSource === 'local-microwarp' && (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-3 space-y-2.5">
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Địa chỉ SOCKS5 cục bộ *</label>
                    <input
                      type="text"
                      required
                      value={mwSocksAddr}
                      onChange={(e) => setMwSocksAddr(e.target.value)}
                      placeholder="127.0.0.1:1080"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-mono text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Giao thức MicroWARP</label>
                    <select
                      value={mwProtocol}
                      onChange={(e) => setMwProtocol(e.target.value as 'masque' | 'wg')}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                    >
                      <option value="masque">MASQUE</option>
                      <option value="wg">WireGuard</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <input
                    type="text"
                    placeholder="Username (tùy chọn)"
                    value={mwUser}
                    onChange={(e) => setMwUser(e.target.value)}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  />
                  <input
                    type="password"
                    placeholder="Password (tùy chọn)"
                    value={mwPass}
                    onChange={(e) => setMwPass(e.target.value)}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
              </div>
            )}

            {selectedLeaseObj && isMultiLocProvider && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs text-slate-300">
                    Chọn vị trí Geo ({locations.length} khu vực)
                  </label>
                  {locLoading && (
                    <span className="inline-flex items-center gap-1 text-[11px] text-sky-300">
                      <RefreshCw className="h-3 w-3 animate-spin" /> Đang tải...
                    </span>
                  )}
                </div>
                <div className="relative">
                  <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2.5" />
                  <input
                    type="text"
                    placeholder="Lọc quốc gia / thành phố (vd: SG, Japan, US, New York)..."
                    value={locFilter}
                    onChange={(e) => setLocFilter(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-white"
                  />
                </div>
                <div className="max-h-48 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/70 divide-y divide-slate-800/60">
                  {filteredLocations.length === 0 ? (
                    <div className="px-3 py-4 text-center text-xs text-slate-500">
                      {locLoading ? 'Đang tải danh sách vị trí...' : 'Không có vị trí phù hợp'}
                    </div>
                  ) : (
                    filteredLocations.slice(0, 120).map((loc) => {
                      const active = selectedLocKey === loc.key;
                      return (
                        <button
                          key={loc.key}
                          type="button"
                          onClick={() => setSelectedLocKey(loc.key)}
                          className={`w-full flex items-center justify-between px-3 py-2 text-left text-xs cursor-pointer transition ${
                            active
                              ? 'bg-violet-600/25 text-white font-semibold'
                              : 'text-slate-300 hover:bg-slate-800/60'
                          }`}
                        >
                          <span>
                            <span className="inline-block w-7 font-mono text-amber-300">{loc.country}</span>
                            {loc.label}
                          </span>
                          <span className="font-mono text-[10px] text-slate-400">
                            {loc.server_count} srv
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            )}

            {selectedLeaseObj && (
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Server IP cụ thể (tùy chọn — để trống để tự chọn server tốt nhất)
                </label>
                <input
                  type="text"
                  placeholder="vd: 194.35.233.24"
                  value={serverIPOverride}
                  onChange={(e) => setServerIPOverride(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                />
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
              >
                Hủy
              </button>
              <button
                type="submit"
                disabled={busy || (isMultiLocProvider && !selectedLocKey)}
                className="rounded-lg bg-violet-600 hover:bg-violet-500 disabled:opacity-40 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                {busy ? 'Đang chuyển...' : 'Áp dụng nguồn VPN mới'}
              </button>
            </div>
          </form>
        )}

        {/* TAB 2: Forward to Fleet Proxy */}
        {tab === 'fleet' && (
          <form onSubmit={handleSubmitFleet} className="space-y-3.5">
            <div className="text-xs text-slate-300 bg-cyan-500/5 border border-cyan-500/20 rounded-lg px-3 py-2">
              Chọn bất kỳ proxy nào trong <strong>Tất cả Proxy</strong> (IPv6, Relay/NAT Exit hoặc VPN khác). Hub tự ghép
              thông tin xác thực nội bộ (tự dùng <span className="font-mono text-cyan-300">127.0.0.1</span> nếu cùng VPS) và{' '}
              <strong>dừng ngay tiến trình VPN</strong> của port {proxy.port} để tiết kiệm RAM & seat.
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-44">
                <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2.5" />
                <input
                  type="text"
                  placeholder="Tìm node, port, IP, quốc gia, ghi chú..."
                  value={fleetSearch}
                  onChange={(e) => setFleetSearch(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-white"
                />
              </div>
              <div className="flex items-center gap-1">
                {(
                  [
                    { id: 'all', label: 'Tất cả' },
                    { id: 'native', label: 'IPv6' },
                    { id: 'vpn', label: 'VPN' },
                    { id: 'relay', label: 'Relay' },
                  ] as const
                ).map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setFleetKindFilter(f.id)}
                    className={`rounded-lg px-2.5 py-1.5 text-[11px] font-semibold cursor-pointer ${
                      fleetKindFilter === f.id
                        ? 'bg-cyan-600 text-white'
                        : 'border border-slate-700 bg-slate-950 text-slate-400 hover:text-white'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="max-h-52 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/70 divide-y divide-slate-800/70">
              {fleetLoading ? (
                <div className="px-3 py-6 text-center text-xs text-slate-400">
                  Đang tải danh sách proxy trên Fleet...
                </div>
              ) : filteredFleet.length === 0 ? (
                <div className="px-3 py-6 text-center text-xs text-slate-500">
                  Không có proxy đích nào khả dụng khớp bộ lọc.
                </div>
              ) : (
                filteredFleet.slice(0, 150).map((item) => {
                  const k = `${item.node_id}:${item.port}`;
                  const active = selectedFleetKey === k;
                  const backend = item.backend || 'native';
                  const sameVPS =
                    item.node_id === proxy.node_id ||
                    (Boolean(proxy.node_ipv4) && item.node_ipv4 === proxy.node_ipv4);
                  return (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setSelectedFleetKey(k)}
                      className={`w-full flex items-center justify-between gap-2 px-3 py-2 text-left text-xs cursor-pointer transition ${
                        active ? 'bg-cyan-600/25 text-white' : 'text-slate-300 hover:bg-slate-800/60'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`inline-block h-2 w-2 rounded-full ${
                              item.node_online ? 'bg-emerald-400' : 'bg-slate-600'
                            }`}
                          />
                          <span className="font-semibold text-white">{item.node_name || item.node_id}</span>
                          <span className="font-mono text-cyan-300">:{item.port}</span>
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-sky-300">
                            {item.protocol}
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                              backend === 'vpn'
                                ? 'bg-violet-500/20 text-violet-300'
                                : backend === 'relay'
                                ? 'bg-cyan-500/20 text-cyan-300'
                                : 'bg-sky-500/20 text-sky-300'
                            }`}
                          >
                            {backend === 'native' ? 'IPv6' : backend}
                          </span>
                          {sameVPS && (
                            <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-1.5 py-0.5 text-[10px] text-emerald-300">
                              Cùng VPS
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">
                          IP ra: {item.exit_ip || item.egress_ip || '—'}
                          {item.exit_country ? ` [${item.exit_country}]` : ''}
                          {item.vpn_location ? ` · ${item.vpn_location}` : ''}
                          {item.note ? ` · ${item.note}` : ''}
                        </div>
                      </div>
                      <span
                        className={`h-4 w-4 rounded-full border shrink-0 flex items-center justify-center ${
                          active ? 'border-cyan-400 bg-cyan-500' : 'border-slate-600'
                        }`}
                      >
                        {active && <span className="h-1.5 w-1.5 rounded-full bg-white" />}
                      </span>
                    </button>
                  );
                })
              )}
            </div>

            {/* TTL & Label */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Tự động quay về VPN gốc sau (phút, 0 = giữ cho tới khi gỡ tay)
                </label>
                <div className="flex flex-wrap gap-1 mb-1.5">
                  {TTL_PRESETS.map((p) => (
                    <button
                      key={p.minutes}
                      type="button"
                      onClick={() => setFleetTTL(p.minutes)}
                      className={`rounded px-2 py-0.5 text-[10px] font-medium cursor-pointer ${
                        fleetTTL === p.minutes
                          ? 'bg-cyan-600 text-white'
                          : 'border border-slate-700 bg-slate-950 text-slate-400 hover:text-white'
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                <input
                  type="number"
                  min={0}
                  max={43200}
                  value={fleetTTL}
                  onChange={(e) => setFleetTTL(Math.max(0, Number(e.target.value) || 0))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Nhãn hiển thị (tùy chọn)</label>
                <input
                  type="text"
                  placeholder="Mặc định: <tên-node>:<port>"
                  value={fleetLabel}
                  onChange={(e) => setFleetLabel(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white mt-6"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
              >
                Hủy
              </button>
              <button
                type="submit"
                disabled={busy || !selectedFleetKey}
                className="rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                {busy ? 'Đang kích hoạt...' : 'Bật Forward sang Proxy Fleet'}
              </button>
            </div>
          </form>
        )}

        {/* TAB 3: Custom External Proxy Forward */}
        {tab === 'custom' && (
          <form onSubmit={handleSubmitCustom} className="space-y-3.5">
            <div>
              <label className="block text-xs text-slate-300 mb-1">
                Dán nhanh 1 dòng proxy (tự động tách giao thức, host:port, user, pass)
              </label>
              <input
                type="text"
                placeholder="socks5://user:pass@1.2.3.4:1080  hoặc  1.2.3.4:8080:user:pass"
                value={customPaste}
                onChange={(e) => parseCustomProxyString(e.target.value)}
                className="w-full rounded-lg border border-emerald-500/40 bg-slate-950 px-3 py-2 text-xs font-mono text-emerald-200"
              />
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Giao thức upstream</label>
                <select
                  value={customScheme}
                  onChange={(e) => setCustomScheme(e.target.value as 'socks5' | 'http')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                >
                  <option value="socks5">SOCKS5 (ATYP=0x03)</option>
                  <option value="http">HTTP CONNECT</option>
                </select>
              </div>
              <div className="col-span-2">
                <label className="block text-[11px] text-slate-400 mb-1">Địa chỉ upstream (host:port) *</label>
                <input
                  type="text"
                  required
                  placeholder="203.0.113.10:1080"
                  value={customAddr}
                  onChange={(e) => setCustomAddr(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Username upstream (tùy chọn)</label>
                <input
                  type="text"
                  value={customUser}
                  onChange={(e) => setCustomUser(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Password upstream (tùy chọn)</label>
                <input
                  type="password"
                  value={customPass}
                  onChange={(e) => setCustomPass(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Tự quay về VPN gốc sau (phút, 0 = không giới hạn)
                </label>
                <div className="flex flex-wrap gap-1 mb-1.5">
                  {TTL_PRESETS.map((p) => (
                    <button
                      key={p.minutes}
                      type="button"
                      onClick={() => setCustomTTL(p.minutes)}
                      className={`rounded px-2 py-0.5 text-[10px] font-medium cursor-pointer ${
                        customTTL === p.minutes
                          ? 'bg-emerald-600 text-white'
                          : 'border border-slate-700 bg-slate-950 text-slate-400 hover:text-white'
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                <input
                  type="number"
                  min={0}
                  max={43200}
                  value={customTTL}
                  onChange={(e) => setCustomTTL(Math.max(0, Number(e.target.value) || 0))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Nhãn hiển thị (tùy chọn)</label>
                <input
                  type="text"
                  placeholder="vd: Residential US #1"
                  value={customLabel}
                  onChange={(e) => setCustomLabel(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white mt-6"
                />
              </div>
            </div>

            <div className="text-[11px] text-slate-400 bg-slate-950/80 border border-slate-800 rounded-lg px-3 py-2">
              Bảo mật: chặn IP loopback/LAN/metadata chống SSRF; thông tin đăng nhập upstream được mã hóa AES-256-GCM tại
              VPN Node và tự động khôi phục VPN gốc kể cả khi mất kết nối Hub.
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
              >
                Hủy
              </button>
              <button
                type="submit"
                disabled={busy || !customAddr.trim()}
                className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                {busy ? 'Đang kích hoạt...' : 'Bật Forward Custom'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
