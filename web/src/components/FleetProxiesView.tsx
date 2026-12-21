import React, { useEffect, useRef, useState } from 'react';
import { ArrowLeftRight, Download, Layers, Search, Send, Eye, EyeOff, Copy, Check, Undo2, ShieldCheck } from 'lucide-react';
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
import { AsyncJobResponse, HubMirrorProxy } from '../types';
import { Toast } from './Toast';
import { MoveProxyPortButton, MoveProxyPortModal } from './MoveProxyPortModal';
import { JobProgressBanner } from './JobProgressBanner';
import { VPNSourceForwardModal, formatForwardRemaining } from './VPNSourceForwardModal';
import { ProxyPolicyBadges, ProxyQuotaModal } from './ProxyQuotaModal';

export const FleetProxiesView: React.FC = () => {
  const [proxies, setProxies] = useState<HubMirrorProxy[]>([]);
  const [movePortProxy, setMovePortProxy] = useState<HubMirrorProxy | null>(null);
  const [search, setSearch] = useState('');
  const [proto, setProto] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [copyFormat, setCopyFormat] = useState<ProxyCopyFormat>(() => loadCopyFormat());
  const [copyHostMode, setCopyHostMode] = useState<ProxyHostMode>(() => loadCopyHostMode());
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Export modal
  const [showExport, setShowExport] = useState(false);
  const [expFormat, setExpFormat] = useState('user:pass@host:port');
  const [expHostMode, setExpHostMode] = useState('ipv4');
  const [expText, setExpText] = useState('');

  // Fleet Allocate modal
  const [showAlloc, setShowAlloc] = useState(false);
  const [switchForwardPort, setSwitchForwardPort] = useState<HubMirrorProxy | null>(null);
  const [quotaEditPort, setQuotaEditPort] = useState<HubMirrorProxy | null>(null);
  const [allocCount, setAllocCount] = useState(5);
  const [allocTags, setAllocTags] = useState('');
  const [allocProto, setAllocProto] = useState('mixed');
  const [allocUser, setAllocUser] = useState('fleet');
  const [jobRefreshKey, setJobRefreshKey] = useState(0);
  const [msg, setMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const notify = (type: 'ok' | 'err', text: string) => {
    setMsg({ type, text });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setMsg(null), 3500);
  };

  const load = async () => {
    const params = new URLSearchParams();
    if (search.trim()) params.set('q', search.trim());
    if (proto) params.set('protocol', proto);
    const list = await apiFetch<HubMirrorProxy[]>(`/api/v1/fleet/proxies?${params.toString()}`);
    setProxies(list);
    setSelectedKeys([]);
  };

  const proxyKey = (p: HubMirrorProxy) => `${p.node_id}:${p.port}`;

  const toggleSelectKey = (key: string) => {
    setSelectedKeys((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]));
  };

  const handleCopyOne = async (p: HubMirrorProxy) => {
    const line = formatProxyLine(p, copyFormat, copyHostMode);
    if (await copyTextSafe(line)) {
      const k = proxyKey(p);
      setCopiedKey(k);
      setTimeout(() => setCopiedKey((cur) => (cur === k ? null : cur)), 1500);
      notify('ok', `Đã copy: ${line}`);
    }
  };

  const handleCopyMany = async (list: HubMirrorProxy[]) => {
    if (list.length === 0) return;
    const text = list.map((p) => formatProxyLine(p, copyFormat, copyHostMode)).join('\n');
    if (await copyTextSafe(text)) {
      notify('ok', `Đã copy ${list.length} proxy (${copyFormatDisplayLabel(copyFormat, copyHostMode)})`);
    }
  };

  useEffect(() => {
    void load();
  }, [proto]);

  const handleExport = async (sendTelegram = false) => {
    const params = new URLSearchParams({
      format: expFormat,
      host_mode: expHostMode,
    });
    if (search.trim()) params.set('q', search.trim());
    if (proto) params.set('protocol', proto);
    if (sendTelegram) params.set('send_telegram', '1');
    try {
      const txt = await apiFetch<string>(`/api/v1/fleet/export?${params.toString()}`, { rawText: true });
      setExpText(txt);
      if (sendTelegram) notify('ok', 'Đã gửi danh sách proxy lên Telegram!');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Export thất bại');
    }
  };

  const handleAllocate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch<{ allocated?: number } & Partial<AsyncJobResponse>>('/api/v1/fleet/allocate', {
        method: 'POST',
        body: {
          count: Number(allocCount),
          tags: allocTags.split(',').map((s) => s.trim()).filter(Boolean),
          protocol: allocProto,
          username_prefix: allocUser,
          random_password: true,
        },
      });
      setShowAlloc(false);
      if (res?.accepted) {
        setJobRefreshKey((k) => k + 1);
        notify('ok', res.message || `Đã đưa yêu cầu cấp phát ${allocCount} proxy Fleet vào hàng đợi!`);
      } else {
        notify('ok', `Đã tự động cấp phát ${res.allocated ?? allocCount} proxy trên Fleet!`);
        await load();
      }
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Cấp phát thất bại');
    }
  };

  const handleClearForward = async (p: HubMirrorProxy) => {
    try {
      await apiFetch(`/api/v1/nodes/${p.node_id}/proxies/${p.port}/forward`, { method: 'DELETE' });
      notify('ok', `Đã gỡ Forward trên ${p.node_name || p.node_id}:${p.port} — đang quay về VPN gốc`);
      await load();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Gỡ Forward thất bại');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Tất cả Proxy (Fleet Mirror)</h2>
          <p className="text-sm text-slate-400">Tìm kiếm tức thì toàn bộ cụm VPS từ Mirror DB mã hóa AES-256-GCM</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowAlloc(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Layers className="h-4 w-4" /> Cấp phát Fleet
          </button>
          <button
            onClick={() => {
              setShowExport(true);
              void handleExport(false);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3.5 py-2 text-xs text-slate-200 cursor-pointer"
          >
            <Download className="h-4 w-4" /> Export / Telegram
          </button>
        </div>
      </div>

      <Toast message={msg} onClose={() => setMsg(null)} />

      <JobProgressBanner
        fleetOnly
        refreshSignal={jobRefreshKey}
        onProgress={() => void load()}
        onNotify={notify}
      />

      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-60">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Tìm theo node, IP, FQDN, port, username, IPv6..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void load()}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 pl-9 pr-3 py-2 text-sm text-white"
          />
        </div>
        <select
          value={proto}
          onChange={(e) => setProto(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
        >
          <option value="">Tất cả giao thức</option>
          <option value="mixed">Mixed</option>
          <option value="socks5">SOCKS5</option>
          <option value="http">HTTP</option>
        </select>
        <button
          onClick={() => void load()}
          className="rounded-lg bg-slate-800 hover:bg-slate-700 px-4 py-2 text-sm text-white cursor-pointer"
        >
          Tìm
        </button>
        <button
          onClick={() => setShowPass(!showPass)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-300 cursor-pointer"
        >
          {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          {showPass ? 'Ẩn pass' : 'Hiện pass'}
        </button>
        <select
          value={copyFormat}
          onChange={(e) => {
            const v = e.target.value as ProxyCopyFormat;
            setCopyFormat(v);
            saveCopyFormat(v);
          }}
          className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-slate-200 font-mono"
        >
          {COPY_FORMAT_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              Copy: {copyHostMode === 'fqdn' ? opt.domainLabel : opt.label}
            </option>
          ))}
        </select>
        <div
          className="inline-flex rounded-lg border border-slate-700 bg-slate-900 p-0.5 text-xs"
          title="Chọn dùng IP hay thay IP bằng Domain khi Copy proxy (tự fallback về IP nếu node chưa gán domain)"
        >
          <button
            type="button"
            onClick={() => {
              setCopyHostMode('ipv4');
              saveCopyHostMode('ipv4');
            }}
            className={`rounded-md px-2.5 py-1.5 font-medium transition cursor-pointer ${
              copyHostMode === 'ipv4' ? 'bg-slate-700 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            IP
          </button>
          <button
            type="button"
            onClick={() => {
              setCopyHostMode('fqdn');
              saveCopyHostMode('fqdn');
            }}
            className={`rounded-md px-2.5 py-1.5 font-medium transition cursor-pointer ${
              copyHostMode === 'fqdn' ? 'bg-emerald-600 text-white' : 'text-emerald-300 hover:text-white'
            }`}
          >
            Domain
          </button>
        </div>
        {selectedKeys.length > 0 ? (
          <button
            onClick={() => {
              const selSet = new Set(selectedKeys);
              void handleCopyMany(proxies.filter((p) => selSet.has(proxyKey(p))));
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Copy className="h-3.5 w-3.5" /> Copy {selectedKeys.length} proxy
          </button>
        ) : (
          proxies.length > 0 && (
            <button
              onClick={() => void handleCopyMany(proxies)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 px-3 py-2 text-xs font-medium text-emerald-300 cursor-pointer"
            >
              <Copy className="h-3.5 w-3.5" /> Copy ({proxies.length})
            </button>
          )
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 uppercase text-slate-400">
              <tr>
                <th className="px-3 py-3 w-8">
                  <input
                    type="checkbox"
                    checked={proxies.length > 0 && selectedKeys.length === proxies.length}
                    onChange={(e) => setSelectedKeys(e.target.checked ? proxies.map(proxyKey) : [])}
                  />
                </th>
                <th className="px-4 py-3">Node</th>
                <th className="px-4 py-3">Endpoint (Host:Port)</th>
                <th className="px-4 py-3">Proto</th>
                <th className="px-4 py-3">Credentials</th>
                <th className="px-4 py-3">Egress IP</th>
                <th className="px-4 py-3">Traffic</th>
                <th className="px-4 py-3 text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 font-mono">
              {proxies.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center font-sans text-slate-400">
                    Không có proxy nào phù hợp bộ lọc.
                  </td>
                </tr>
              ) : (
                proxies.map((p) => {
                  const key = proxyKey(p);
                  return (
                    <tr key={key} className="hover:bg-slate-800/30">
                      <td className="px-3 py-2.5">
                        <input
                          type="checkbox"
                          checked={selectedKeys.includes(key)}
                          onChange={() => toggleSelectKey(key)}
                        />
                      </td>
                      <td className="px-4 py-2.5 font-sans">
                        <span className="font-medium text-white">{p.node_name}</span>
                        <span className={`ml-2 inline-block h-2 w-2 rounded-full ${p.node_online ? 'bg-emerald-400' : 'bg-slate-600'}`} />
                      </td>
                      <td className="px-4 py-2.5 text-slate-200">
                        <div>{p.node_ipv4 || '—'}:{p.port}</div>
                        {p.node_fqdn && <div className="text-[11px] text-emerald-400">{p.node_fqdn}:{p.port}</div>}
                      </td>
                      <td className="px-4 py-2.5 text-sky-300 uppercase">{p.protocol}</td>
                      <td className="px-4 py-2.5 text-slate-300">
                        {p.username}:{showPass ? p.password || '' : '••••••••'}
                      </td>
                      <td className="px-4 py-2.5 text-emerald-300">
                        <div>{p.exit_ip || p.egress_ip || '—'}</div>
                        {p.backend === 'vpn' && (
                          p.forward_target ? (
                            <div className="text-[10px] font-sans space-y-0.5 mt-0.5">
                              <div className="inline-flex flex-wrap items-center gap-1 rounded bg-cyan-500/15 border border-cyan-500/35 px-1.5 py-0.5 text-cyan-200 font-medium">
                                <span>
                                  FORWARD → {p.forward_target.label || p.forward_target.addr} ({p.forward_target.scheme.toUpperCase()})
                                  {p.forward_target.expires_at ? ` · ${formatForwardRemaining(p.forward_target.expires_at)}` : ''}
                                </span>
                              </div>
                              <div className="text-slate-500">
                                VPN gốc: {p.vpn_provider?.toUpperCase()} · {p.vpn_location || '—'}
                              </div>
                            </div>
                          ) : (
                            <div className="text-[10px] text-violet-300 font-sans">
                              VPN · {p.vpn_state || 'starting'} · {p.vpn_location || p.vpn_provider}
                            </div>
                          )
                        )}
                        {p.backend === 'relay' && (
                          <div className="text-[10px] text-cyan-300 font-sans flex flex-wrap items-center gap-1">
                            <span>
                              RELAY{p.relay_strategy && p.relay_strategy !== 'pinned' ? ` [${p.relay_strategy.toUpperCase()}]` : ''}
                              {p.relay_transport ? ` · ${p.relay_transport.toUpperCase()}` : ''} ·{' '}
                              {p.relay_state === 'online'
                                ? 'online'
                                : p.relay_state === 'failover'
                                ? 'failover'
                                : p.relay_state === 'overloaded'
                                ? 'quá tải'
                                : 'exit offline'}{' '}
                              → {p.active_exit_node_name || p.relay_exit_node_name || p.active_exit_node_id || p.relay_exit_node_id || 'pool'}
                              {(p.total_exit_count || 0) > 1 ? ` (${p.online_exit_count ?? 0}/${p.total_exit_count} exits)` : ''}
                            </span>
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-slate-400">
                        <div>
                          {p.active_conns} conn · ↓{formatBytes(p.bytes_out)} ↑{formatBytes(p.bytes_in)}
                        </div>
                        <ProxyPolicyBadges proxy={p} />
                      </td>
                      <td className="px-4 py-2.5 text-right whitespace-nowrap space-x-1.5">
                        <MoveProxyPortButton proxy={p} online={p.node_online} onClick={() => setMovePortProxy(p)} />
                        <button
                          onClick={() => setQuotaEditPort(p)}
                          disabled={!p.node_online}
                          title="Cấu hình Hạn sử dụng, Dung lượng (GB), Tốc độ (Mbps) & IP Whitelist"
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
                        {p.backend === 'vpn' && (
                          <>
                            <button
                              onClick={() => setSwitchForwardPort(p)}
                              disabled={!p.node_online}
                              title="Đổi nguồn VPN / Vị trí Geo / Forward tạm thời (giữ nguyên user:pass & port)"
                              className={`rounded border p-1.5 disabled:opacity-40 cursor-pointer ${
                                p.forward_target
                                  ? 'border-cyan-500/60 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300'
                                  : 'border-slate-700 bg-slate-900 hover:bg-slate-800 text-cyan-300'
                              }`}
                            >
                              <ArrowLeftRight className="h-3.5 w-3.5" />
                            </button>
                            {p.forward_target && (
                              <button
                                onClick={() => void handleClearForward(p)}
                                disabled={!p.node_online}
                                title="Gỡ Forward ngay — quay về VPN gốc"
                                className="rounded border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 disabled:opacity-40 p-1.5 text-amber-300 cursor-pointer"
                              >
                                <Undo2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </>
                        )}
                        <span className="relative inline-block">
                          <button
                            onClick={() => void handleCopyOne(p)}
                            title={`Copy proxy (${copyFormat})`}
                            className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 p-1.5 text-emerald-300 cursor-pointer"
                          >
                            {copiedKey === key ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                          </button>
                          {copiedKey === key && (
                            <span className="pointer-events-none absolute -top-8 left-1/2 -translate-x-1/2 rounded bg-emerald-600 px-2 py-0.5 text-[10px] font-semibold text-white shadow-lg whitespace-nowrap">
                              Đã copy!
                            </span>
                          )}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Export Modal */}
      {showExport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-4">
            <h3 className="text-lg font-bold text-white">Export Danh sách Proxy</h3>
            <div className="flex flex-wrap gap-3">
              <select
                value={expHostMode}
                onChange={(e) => setExpHostMode(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                <option value="ipv4">Theo IPv4 Public</option>
                <option value="fqdn">Theo Subdomain FQDN</option>
              </select>
              <select
                value={expFormat}
                onChange={(e) => setExpFormat(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                <option value="user:pass@host:port">user:pass@host:port</option>
                <option value="host:port:user:pass">host:port:user:pass</option>
                <option value="url">socks5://user:pass@host:port</option>
                <option value="json">JSON</option>
              </select>
              <button
                onClick={() => void handleExport(false)}
                className="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs text-white cursor-pointer"
              >
                Tạo danh sách
              </button>
              <button
                onClick={() => void handleExport(true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-2 text-xs text-white cursor-pointer"
              >
                <Send className="h-3.5 w-3.5" /> Gửi Telegram
              </button>
            </div>
            <textarea
              readOnly
              value={expText}
              rows={10}
              className="w-full rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-emerald-300"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => void navigator.clipboard.writeText(expText)}
                className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                Copy toàn bộ
              </button>
              <button onClick={() => setShowExport(false)} className="rounded-lg bg-slate-800 px-4 py-2 text-xs text-white cursor-pointer">
                Đóng
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Fleet Allocate Modal */}
      {showAlloc && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-4">
            <h3 className="text-lg font-bold text-white">Cấp phát tự động trên Fleet</h3>
            <p className="text-xs text-slate-400">
              Hệ thống tự chọn các VPS online còn trống quota nhiều nhất, khóa mutex theo node và cấp port nguyên tử.
            </p>
            <form onSubmit={handleAllocate} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Số lượng proxy cần cấp</label>
                <input
                  type="number"
                  min={1}
                  value={allocCount}
                  onChange={(e) => setAllocCount(Number(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Lọc theo Node Tags (để trống = mọi node)</label>
                <input
                  type="text"
                  placeholder="sg, prod"
                  value={allocTags}
                  onChange={(e) => setAllocTags(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Giao thức</label>
                  <select
                    value={allocProto}
                    onChange={(e) => setAllocProto(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    <option value="mixed">Mixed</option>
                    <option value="socks5">SOCKS5</option>
                    <option value="http">HTTP</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Username prefix</label>
                  <input
                    type="text"
                    value={allocUser}
                    onChange={(e) => setAllocUser(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setShowAlloc(false)} className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 cursor-pointer">
                  Hủy
                </button>
                <button type="submit" className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer">
                  Cấp phát
                </button>
              </div>
            </form>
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
            if (!syncPending) void load();
          }}
        />
      )}

      {/* VPN Live Source Switch & Temporary Upstream Forward Modal */}
      {switchForwardPort && (
        <VPNSourceForwardModal
          proxy={switchForwardPort}
          onClose={() => setSwitchForwardPort(null)}
          onDone={(text) => {
            setSwitchForwardPort(null);
            notify('ok', text);
            void load();
          }}
        />
      )}

      {/* Per-Proxy Quota / Speed Limit / IP Whitelist Modal */}
      {quotaEditPort && (
        <ProxyQuotaModal
          nodeId={quotaEditPort.node_id}
          nodeName={quotaEditPort.node_name || quotaEditPort.node_id}
          proxy={quotaEditPort}
          onClose={() => setQuotaEditPort(null)}
          onSaved={(text) => {
            setQuotaEditPort(null);
            notify('ok', text);
            void load();
          }}
        />
      )}
    </div>
  );
};
