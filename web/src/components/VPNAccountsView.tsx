import React, { useEffect, useRef, useState } from 'react';
import { Plus, Trash2, KeyRound, Server, Upload, ShieldCheck, RefreshCw, Copy, Check } from 'lucide-react';
import { apiFetch } from '../api';
import { HubNode, VPNAccount, VPNAccountLease } from '../types';
import { Toast } from './Toast';

export const VPNAccountsView: React.FC = () => {
  const [accounts, setAccounts] = useState<VPNAccount[]>([]);
  const [leases, setLeases] = useState<VPNAccountLease[]>([]);
  const [vpnNodes, setVpnNodes] = useState<HubNode[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  // Add account modal
  type ProviderChoice = 'hma' | 'nordvpn' | 'expressvpn' | 'zoogvpn' | 'surfshark' | 'warp' | 'microwarp' | 'file';
  const [showAdd, setShowAdd] = useState(false);
  const [provider, setProvider] = useState<ProviderChoice>('hma');
  const [name, setName] = useState('');
  const [label, setLabel] = useState('');
  const [maxConcurrent, setMaxConcurrent] = useState(5);
  const [hmaLicenseKey, setHmaLicenseKey] = useState('');
  const [nordCred, setNordCred] = useState('');
  const [surfsharkCred, setSurfsharkCred] = useState('');
  const [surfsharkAddr, setSurfsharkAddr] = useState('');
  const [warpMode, setWarpMode] = useState<'auto' | 'manual'>('auto');
  const [warpLicenseKey, setWarpLicenseKey] = useState('');
  const [warpEndpoint, setWarpEndpoint] = useState('');
  const [warpPrivateKey, setWarpPrivateKey] = useState('');
  const [warpReserved, setWarpReserved] = useState('');
  const [warpAddressV4, setWarpAddressV4] = useState('');
  const [mwSocksAddr, setMwSocksAddr] = useState('127.0.0.1:1080');
  const [mwProtocol, setMwProtocol] = useState<'wg' | 'masque'>('masque');
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const [configContent, setConfigContent] = useState('');
  const [ovpnUser, setOvpnUser] = useState('');
  const [ovpnPass, setOvpnPass] = useState('');
  const [country, setCountry] = useState('');
  const [city, setCity] = useState('');

  // Assign lease modal
  const [leaseAccount, setLeaseAccount] = useState<VPNAccount | null>(null);
  const [leaseNodeId, setLeaseNodeId] = useState('');
  const [seatBudget, setSeatBudget] = useState(1);

  const notify = (type: 'ok' | 'err', text: string) => {
    setMsg({ type, text });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setMsg(null), 4000);
  };

  const loadAll = async () => {
    setLoading(true);
    try {
      const [accs, ls, nodes] = await Promise.all([
        apiFetch<VPNAccount[]>('/api/v1/vpn/accounts'),
        apiFetch<VPNAccountLease[]>('/api/v1/vpn/leases'),
        apiFetch<HubNode[]>('/api/v1/nodes'),
      ]);
      setAccounts(accs);
      setLeases(ls);
      setVpnNodes(nodes.filter((n) => n.node_kind === 'vpn'));
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Lỗi tải danh sách VPN');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    if (!name.trim()) {
      setName(f.name.replace(/\.(conf|ovpn|txt)$/i, ''));
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        if (provider === 'surfshark') {
          setSurfsharkCred(reader.result);
        } else {
          setConfigContent(reader.result);
        }
      }
    };
    reader.readAsText(f);
  };

  const handleCreateAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const needsUserPass =
        provider === 'file' || provider === 'expressvpn' || provider === 'zoogvpn' || provider === 'microwarp';
      const acceptsGeoTag = provider === 'file' || provider === 'microwarp';
      await apiFetch('/api/v1/vpn/accounts', {
        method: 'POST',
        body: {
          name: name.trim(),
          provider,
          label: label.trim(),
          max_concurrent: Number(maxConcurrent),
          hma_license_key: provider === 'hma' ? hmaLicenseKey.trim() : undefined,
          nord_credential: provider === 'nordvpn' ? nordCred.trim() : undefined,
          surfshark_credential: provider === 'surfshark' ? surfsharkCred.trim() : undefined,
          surfshark_address: provider === 'surfshark' && surfsharkAddr.trim() ? surfsharkAddr.trim() : undefined,
          warp_license_key: provider === 'warp' && warpMode === 'auto' && warpLicenseKey.trim() ? warpLicenseKey.trim() : undefined,
          warp_endpoint: provider === 'warp' && warpEndpoint.trim() ? warpEndpoint.trim() : undefined,
          warp_private_key: provider === 'warp' && warpMode === 'manual' ? warpPrivateKey.trim() : undefined,
          warp_reserved: provider === 'warp' && warpMode === 'manual' && warpReserved.trim() ? warpReserved.trim() : undefined,
          warp_address_v4: provider === 'warp' && warpMode === 'manual' && warpAddressV4.trim() ? warpAddressV4.trim() : undefined,
          microwarp_socks_addr: provider === 'microwarp' ? mwSocksAddr.trim() : undefined,
          microwarp_protocol: provider === 'microwarp' ? mwProtocol : undefined,
          config_content: provider === 'file' ? configContent : undefined,
          username: needsUserPass && ovpnUser.trim() ? ovpnUser.trim() : undefined,
          password: needsUserPass && ovpnPass ? ovpnPass : undefined,
          country: acceptsGeoTag && country.trim() ? country.trim().toUpperCase() : undefined,
          city: acceptsGeoTag && city.trim() ? city.trim() : undefined,
        },
      });
      setShowAdd(false);
      setName('');
      setLabel('');
      setHmaLicenseKey('');
      setNordCred('');
      setSurfsharkCred('');
      setSurfsharkAddr('');
      setWarpMode('auto');
      setWarpLicenseKey('');
      setWarpEndpoint('');
      setWarpPrivateKey('');
      setWarpReserved('');
      setWarpAddressV4('');
      setMwSocksAddr('127.0.0.1:1080');
      setMwProtocol('masque');
      setConfigContent('');
      setOvpnUser('');
      setOvpnPass('');
      setCountry('');
      setCity('');
      notify('ok', 'Đã lưu tài khoản VPN (mã hóa AES-256-GCM tại Hub)!');
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Thêm tài khoản VPN thất bại');
    } finally {
      setBusy(false);
    }
  };

  const copySnippet = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedCmd(key);
      window.setTimeout(() => setCopiedCmd((cur) => (cur === key ? null : cur)), 1800);
    } catch {
      notify('err', 'Không thể copy lệnh vào clipboard');
    }
  };

  const handleRefreshAccount = async (acc: VPNAccount) => {
    setBusy(true);
    try {
      await apiFetch(`/api/v1/vpn/accounts/${acc.id}/refresh`, { method: 'POST' });
      notify('ok', `Đã làm mới credentials cho "${acc.name}" và đồng bộ xuống các VPN Node!`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Làm mới credentials thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteAccount = async (acc: VPNAccount) => {
    if (!confirm(`Xóa tài khoản VPN "${acc.name}" và thu hồi toàn bộ lease trên các VPN Node?`)) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/vpn/accounts/${acc.id}`, { method: 'DELETE' });
      notify('ok', `Đã xóa tài khoản "${acc.name}"`);
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Xóa thất bại');
    } finally {
      setBusy(false);
    }
  };

  const openAssignLease = (acc: VPNAccount) => {
    setLeaseAccount(acc);
    const avail = Math.max(1, acc.max_concurrent - acc.allocated_seats);
    const defaultBudget = acc.provider === 'file' ? 1 : acc.provider === 'microwarp' ? 10 : 2;
    setSeatBudget(Math.min(avail, defaultBudget));
    setLeaseNodeId(vpnNodes[0]?.id || '');
  };

  const handleAssignLease = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!leaseAccount || !leaseNodeId) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/vpn/accounts/${leaseAccount.id}/leases`, {
        method: 'POST',
        body: {
          node_id: leaseNodeId,
          seat_budget: Number(seatBudget),
        },
      });
      setLeaseAccount(null);
      notify('ok', 'Đã cấp VPN Lease và tự động đồng bộ xuống VPN Node!');
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Cấp lease thất bại');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteLease = async (lease: VPNAccountLease) => {
    if (!confirm(`Thu hồi lease "${lease.account_name}" khỏi node "${lease.node_name}"?`)) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/vpn/leases/${lease.id}`, { method: 'DELETE' });
      notify('ok', 'Đã thu hồi lease và đồng bộ lại phân vùng server');
      await loadAll();
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Thu hồi lease thất bại');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Tài khoản VPN & Phân bổ Lease</h2>
          <p className="text-sm text-slate-400">
            Quản lý tài khoản dùng chung toàn cụm (HMA, NordVPN, ExpressVPN, ZoogVPN, Surfshark, Cloudflare WARP+ / Key hoặc file <code>.conf/.ovpn</code>) và cấp seat budget độc lập cho từng VPN Node. Riêng <strong>Cloudflare WARP Free (tự khởi tạo)</strong> và <strong>MicroWARP Sidecar (cục bộ)</strong> tạo trực tiếp 1-click ngay trong từng VPN Node mà không cần tạo tài khoản ở đây.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs text-slate-200 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Làm mới
          </button>
          <button
            onClick={() => {
              setProvider('hma');
              setMaxConcurrent(5);
              setShowAdd(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Plus className="h-4 w-4" /> Thêm Tài khoản VPN
          </button>
        </div>
      </div>

      <Toast message={msg} onClose={() => setMsg(null)} />

      {!loading && vpnNodes.length === 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200 space-y-1.5">
          <div className="font-semibold text-amber-100">Chưa có VPN Node (v6node-vpn) nào kết nối về Hub</div>
          <p>
            Vào mục <strong>Tổng quan Fleet → Thêm VPS Node → chọn VPN Geo-IPv4 (v6node-vpn)</strong> để lấy lệnh 1-liner cài đặt.
            Bạn có thể chạy lệnh đó trực tiếp trên <strong>VPS đang chạy sẵn v6node (IPv6)</strong> (tự chạy thêm service tách biệt, không ảnh hưởng proxy IPv6) hoặc trên <strong>VPS mới chỉ có IPv4</strong>.
          </p>
        </div>
      )}

      {/* Accounts List */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3.5 flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-violet-400" />
            <span>Kho Tài khoản VPN (mã hóa AES-256-GCM)</span>
          </div>
          <span className="text-xs text-slate-400">{accounts.length} tài khoản</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Tên / Nhãn</th>
                <th className="px-4 py-3">Provider</th>
                <th className="px-4 py-3">Seats đã cấp / Giới hạn</th>
                <th className="px-4 py-3">Chi tiết</th>
                <th className="px-4 py-3 text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {accounts.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                    Chưa có tài khoản VPN nào. Nhấn <strong>Thêm Tài khoản VPN</strong> để nhập HMA, NordVPN, ExpressVPN, ZoogVPN, Surfshark, Cloudflare WARP, MicroWARP hoặc file <code>.conf/.ovpn</code>.
                  </td>
                </tr>
              ) : (
                accounts.map((a) => {
                  const pct = a.max_concurrent > 0 ? Math.min(100, Math.round((a.allocated_seats / a.max_concurrent) * 100)) : 0;
                  return (
                    <tr key={a.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <div className="font-semibold text-white">{a.name}</div>
                        <div className="text-[11px] text-slate-500 font-mono">{a.id}{a.label ? ` · ${a.label}` : ''}</div>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`rounded px-2 py-0.5 text-[11px] font-semibold uppercase ${
                            a.provider === 'hma'
                              ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                              : a.provider === 'nordvpn'
                              ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                              : a.provider === 'expressvpn'
                              ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                              : a.provider === 'zoogvpn'
                              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                              : a.provider === 'surfshark'
                              ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                              : a.provider === 'warp'
                              ? 'bg-orange-500/15 text-orange-300 border border-orange-500/30'
                              : a.provider === 'microwarp'
                              ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30'
                              : 'bg-violet-500/15 text-violet-300 border border-violet-500/30'
                          }`}
                        >
                          {a.provider === 'file'
                            ? `FILE (${a.meta?.kind || 'vpn'})`
                            : a.provider === 'warp'
                            ? 'WARP'
                            : a.provider === 'microwarp'
                            ? 'MicroWARP'
                            : a.provider}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="text-slate-200 font-mono">
                          {a.allocated_seats} / {a.max_concurrent} seats
                        </div>
                        <div className="mt-1 h-1.5 w-24 rounded-full bg-slate-800 overflow-hidden">
                          <div className="h-full bg-violet-500" style={{ width: `${pct}%` }} />
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-400 font-mono">
                        {a.provider === 'hma'
                          ? `${a.meta?.license_hint || 'se-platform'}${a.meta?.expires_at ? ' · HSD ' + a.meta.expires_at : ''}`
                          : a.provider === 'expressvpn'
                          ? `${a.meta?.user_hint || 'openvpn'} · UDP 1195`
                          : a.provider === 'zoogvpn'
                          ? `${a.meta?.username || 'openvpn'} · UDP 1194`
                          : a.provider === 'surfshark'
                          ? `${a.meta?.key_hint || 'wireguard'} · ${a.meta?.address || '10.14.0.2/16'}`
                          : a.provider === 'warp'
                          ? `${a.meta?.account_type || 'free'}${a.meta?.client_id ? ' · id ' + a.meta.client_id : ''}${a.meta?.endpoint ? ' · ' + a.meta.endpoint : ''} · in-process (0 sing-box)`
                          : a.provider === 'microwarp'
                          ? `${(a.meta?.protocol || 'wg').toUpperCase()} · ${a.meta?.socks_addr || '127.0.0.1:1080'} · 0 sing-box`
                          : a.meta?.country
                          ? `${a.meta.country}${a.meta.city ? ' · ' + a.meta.city : ''}`
                          : a.meta?.protocol || '—'}
                      </td>
                      <td className="px-4 py-3 text-right space-x-2">
                        {(a.provider === 'hma' || a.provider === 'warp') && (
                          <button
                            onClick={() => void handleRefreshAccount(a)}
                            disabled={busy}
                            title={
                              a.provider === 'warp'
                                ? 'Đăng ký lại danh tính Cloudflare WARP mới (PrivateKey + Reserved) & đồng bộ xuống VPN Node'
                                : 'Làm mới HMA OpenVPN credentials từ se-platform & đồng bộ xuống VPN Node'
                            }
                            className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 disabled:opacity-40 px-2.5 py-1.5 text-amber-300 cursor-pointer"
                          >
                            <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} /> Làm mới Creds
                          </button>
                        )}
                        <button
                          onClick={() => openAssignLease(a)}
                          disabled={vpnNodes.length === 0}
                          title={vpnNodes.length === 0 ? 'Cần có ít nhất 1 VPN Node (v6node-vpn)' : 'Cấp seat budget cho VPN Node'}
                          className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 disabled:opacity-40 px-2.5 py-1.5 text-emerald-300 cursor-pointer"
                        >
                          <Server className="h-3.5 w-3.5" /> Cấp Lease
                        </button>
                        <button
                          onClick={() => void handleDeleteAccount(a)}
                          disabled={busy}
                          className="rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 p-1.5 text-rose-300 cursor-pointer"
                          title="Xóa tài khoản"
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
      </div>

      {/* Leases Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3.5 flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold text-white">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            <span>Lease đã phân bổ xuống VPN Node (tự động chia phân vùng server không trùng lặp)</span>
          </div>
          <span className="text-xs text-slate-400">{leases.length} lease</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Tài khoản VPN</th>
                <th className="px-4 py-3">VPN Node</th>
                <th className="px-4 py-3">Seat Budget</th>
                <th className="px-4 py-3">Phân vùng Server (H1)</th>
                <th className="px-4 py-3">Rev</th>
                <th className="px-4 py-3 text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {leases.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                    Chưa có lease nào được cấp. Hãy cài 1 VPN Node (<code>VPN_ONLY=1</code>) rồi bấm <strong>Cấp Lease</strong>.
                  </td>
                </tr>
              ) : (
                leases.map((l) => (
                  <tr key={l.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-medium text-white">
                      {l.account_name} <span className="text-[10px] text-slate-400 uppercase ml-1">({l.provider})</span>
                    </td>
                    <td className="px-4 py-3 text-emerald-300 font-medium">{l.node_name || l.node_id}</td>
                    <td className="px-4 py-3 font-mono text-white">{l.seat_budget} slots</td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      Partition #{l.partition_index + 1} / {l.partition_total}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">v{l.rev}</td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => void handleDeleteLease(l)}
                        disabled={busy}
                        className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-2 py-1 text-rose-300 cursor-pointer"
                      >
                        <Trash2 className="h-3 w-3" /> Thu hồi
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add Account Modal */}
      {showAdd && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 overflow-y-auto">
          <div className="w-full max-w-xl rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
            <h3 className="text-lg font-bold text-white">Thêm Tài khoản VPN mới</h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {(
                [
                  { id: 'hma', label: 'HMA VPN (License)', seats: 5, active: 'border-amber-500 bg-amber-500/15 text-amber-200' },
                  { id: 'nordvpn', label: 'NordVPN (NordLynx)', seats: 6, active: 'border-sky-500 bg-sky-500/15 text-sky-200' },
                  { id: 'expressvpn', label: 'ExpressVPN (OVPN)', seats: 8, active: 'border-rose-500 bg-rose-500/15 text-rose-200' },
                  { id: 'zoogvpn', label: 'ZoogVPN (OVPN)', seats: 5, active: 'border-emerald-500 bg-emerald-500/15 text-emerald-200' },
                  { id: 'surfshark', label: 'Surfshark (WG)', seats: 10, active: 'border-cyan-500 bg-cyan-500/15 text-cyan-200' },
                  { id: 'warp', label: 'WARP+ / Key', seats: 5, active: 'border-orange-500 bg-orange-500/15 text-orange-200' },
                  { id: 'file', label: 'File (.conf / .ovpn)', seats: 1, active: 'border-violet-500 bg-violet-500/15 text-violet-200' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setProvider(tab.id);
                    setMaxConcurrent(tab.seats);
                  }}
                  className={`rounded-lg border px-2.5 py-2 text-xs font-semibold cursor-pointer ${
                    provider === tab.id ? tab.active : 'border-slate-700 bg-slate-950 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <form onSubmit={handleCreateAccount} className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-300 mb-1">Tên tài khoản *</label>
                  <input
                    type="text"
                    required
                    placeholder={
                      provider === 'hma'
                        ? 'vd: hma-pro-01'
                        : provider === 'nordvpn'
                        ? 'vd: nord-team-01'
                        : provider === 'expressvpn'
                        ? 'vd: express-01'
                        : provider === 'zoogvpn'
                        ? 'vd: zoog-01'
                        : provider === 'surfshark'
                        ? 'vd: surfshark-01'
                        : provider === 'warp'
                        ? 'vd: cf-warp-01'
                        : provider === 'microwarp'
                        ? 'vd: microwarp-local'
                        : 'vd: mullvad-us-01'
                    }
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-300 mb-1">Max Concurrent Seats</label>
                  <input
                    type="number"
                    min={1}
                    max={1000}
                    value={maxConcurrent}
                    onChange={(e) => setMaxConcurrent(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-300 mb-1">Ghi chú / Nhãn</label>
                <input
                  type="text"
                  placeholder="vd: Gói 5/10 thiết bị, tự động discover IP động"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>

              {provider === 'hma' ? (
                <div>
                  <label className="block text-xs text-slate-300 mb-1">HMA License / Activation Key *</label>
                  <input
                    type="password"
                    required
                    placeholder="XXXXXX-XXXXXX-XXXXXX"
                    value={hmaLicenseKey}
                    onChange={(e) => setHmaLicenseKey(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                  />
                  <p className="text-[11px] text-slate-400 mt-1">
                    Hub sẽ tự đăng ký 1 thiết bị riêng trên nền tảng <strong>se-platform</strong> (không ảnh hưởng app HMA trên máy tính), lấy OpenVPN credentials + CA và tự động <strong>discover</strong> IP gateway động mỗi khi kết nối/xoay IP.
                  </p>
                </div>
              ) : provider === 'nordvpn' ? (
                <div>
                  <label className="block text-xs text-slate-300 mb-1">
                    Nord Access Token (64 ký tự hex) hoặc NordLynx Private Key (44 ký tự base64) *
                  </label>
                  <input
                    type="password"
                    required
                    placeholder="Dán access token (chỉ đổi 1 lần lấy private key rồi hủy) hoặc private key..."
                    value={nordCred}
                    onChange={(e) => setNordCred(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                  />
                  <p className="text-[11px] text-slate-400 mt-1">
                    Nếu dán Access Token, Hub chỉ gọi API NordVPN 1 lần duy nhất để lấy static WireGuard private key và <strong>không lưu</strong> Access Token.
                  </p>
                </div>
              ) : provider === 'expressvpn' ? (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">Manual OpenVPN Username *</label>
                      <input
                        type="text"
                        required
                        placeholder="Chuỗi 24 ký tự (không có @)"
                        value={ovpnUser}
                        onChange={(e) => setOvpnUser(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">Manual OpenVPN Password *</label>
                      <input
                        type="password"
                        required
                        placeholder="Manual OpenVPN Password"
                        value={ovpnPass}
                        onChange={(e) => setOvpnPass(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                      />
                    </div>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Lấy tại trang tài khoản ExpressVPN → <strong>Manual configuration → OpenVPN</strong> (không phải email đăng nhập). Danh sách 160+ vị trí & CA3 đã tích hợp sẵn trong v6node.
                  </p>
                </div>
              ) : provider === 'zoogvpn' ? (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">ZoogVPN Username *</label>
                      <input
                        type="text"
                        required
                        placeholder="Email hoặc OpenVPN username"
                        value={ovpnUser}
                        onChange={(e) => setOvpnUser(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">ZoogVPN Password *</label>
                      <input
                        type="password"
                        required
                        placeholder="Mật khẩu tài khoản ZoogVPN"
                        value={ovpnPass}
                        onChange={(e) => setOvpnPass(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                      />
                    </div>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Dùng tài khoản OpenVPN ZoogVPN (UDP 1194). Danh sách vị trí & Easy-RSA CA đã tích hợp sẵn.
                  </p>
                </div>
              ) : provider === 'surfshark' ? (
                <div className="space-y-2.5">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="text-xs text-slate-300">Surfshark WireGuard Private Key hoặc nội dung file .conf *</label>
                      <label className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300 cursor-pointer">
                        <Upload className="h-3.5 w-3.5" /> Chọn file .conf
                        <input type="file" accept=".conf,.txt" onChange={handleFileUpload} className="hidden" />
                      </label>
                    </div>
                    <textarea
                      required
                      rows={4}
                      placeholder="Dán PrivateKey (44 ký tự base64) hoặc toàn bộ file .conf tải từ Surfshark Dashboard → Manual setup → WireGuard..."
                      value={surfsharkCred}
                      onChange={(e) => setSurfsharkCred(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 text-xs font-mono text-cyan-300"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Interface Address IPv4 CIDR (tùy chọn, mặc định 10.14.0.2/16)</label>
                    <input
                      type="text"
                      placeholder="10.14.0.2/16 (tự đọc nếu bạn dán nguyên file .conf)"
                      value={surfsharkAddr}
                      onChange={(e) => setSurfsharkAddr(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                    />
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Hub tự lấy danh sách 100+ cluster WireGuard trực tiếp từ Surfshark public API (cache 12h), không cần đăng nhập mật khẩu tài khoản.
                  </p>
                </div>
              ) : provider === 'warp' ? (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setWarpMode('auto')}
                      className={`rounded-lg border px-3 py-1.5 text-xs font-semibold cursor-pointer ${
                        warpMode === 'auto'
                          ? 'border-orange-500 bg-orange-500/15 text-orange-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      Tự động đăng ký 1-click (Free / WARP+)
                    </button>
                    <button
                      type="button"
                      onClick={() => setWarpMode('manual')}
                      className={`rounded-lg border px-3 py-1.5 text-xs font-semibold cursor-pointer ${
                        warpMode === 'manual'
                          ? 'border-orange-500 bg-orange-500/15 text-orange-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      Nhập thủ công (PrivateKey + Reserved)
                    </button>
                  </div>

                  {warpMode === 'auto' ? (
                    <div className="space-y-2.5">
                      <div>
                        <label className="block text-xs text-slate-300 mb-1">WARP+ License Key (tùy chọn — để trống dùng WARP Free)</label>
                        <input
                          type="password"
                          placeholder="vd: xxxxxxxx-xxxxxxxx-xxxxxxxx (tùy chọn)"
                          value={warpLicenseKey}
                          onChange={(e) => setWarpLicenseKey(e.target.value)}
                          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                        />
                      </div>
                      <div>
                        <label className="block text-xs text-slate-400 mb-1">Custom Endpoint IP:PORT (tùy chọn — trống = pool Anycast Cloudflare)</label>
                        <input
                          type="text"
                          placeholder="vd: 162.159.192.1:2408"
                          value={warpEndpoint}
                          onChange={(e) => setWarpEndpoint(e.target.value)}
                          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                        />
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      <div>
                        <label className="block text-xs text-slate-300 mb-1">WARP WireGuard Private Key (44 ký tự base64) *</label>
                        <input
                          type="password"
                          required
                          placeholder="Dán PrivateKey từ wgcf / warp-cli..."
                          value={warpPrivateKey}
                          onChange={(e) => setWarpPrivateKey(e.target.value)}
                          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                        />
                      </div>
                      <div className="grid grid-cols-2 gap-3">
                        <div>
                          <label className="block text-xs text-slate-400 mb-1">Reserved / client_id (tùy chọn)</label>
                          <input
                            type="text"
                            placeholder="base64 (vd: AQID) hoặc 1,2,3"
                            value={warpReserved}
                            onChange={(e) => setWarpReserved(e.target.value)}
                            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                          />
                        </div>
                        <div>
                          <label className="block text-xs text-slate-400 mb-1">Address IPv4 (mặc định 172.16.0.2/32)</label>
                          <input
                            type="text"
                            placeholder="172.16.0.2/32"
                            value={warpAddressV4}
                            onChange={(e) => setWarpAddressV4(e.target.value)}
                            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-white"
                          />
                        </div>
                      </div>
                      <div>
                        <label className="block text-xs text-slate-400 mb-1">Custom Endpoint IP:PORT (tùy chọn)</label>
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
                  <p className="text-[11px] text-slate-400">
                    Chạy <strong>Pure-Go WireGuard in-process</strong> trực tiếp trong <code>v6node-vpn</code> (<strong>0 tiến trình sing-box</strong>, ~1–3MB RAM/port, <strong>không cần Docker / CAP_NET_ADMIN</strong>), phân giải DNS &amp; lọc SSRF hoàn toàn trong tunnel, hỗ trợ tự ngắt khi rảnh (15p) + Wake-on-Demand và làm mới danh tính 1-click.
                  </p>
                </div>
              ) : provider === 'microwarp' ? (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">Địa chỉ SOCKS5 cục bộ (loopback) *</label>
                      <input
                        type="text"
                        required
                        placeholder="127.0.0.1:1080"
                        value={mwSocksAddr}
                        onChange={(e) => setMwSocksAddr(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-teal-300"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-300 mb-1">Chế độ MicroWARP</label>
                      <select
                        value={mwProtocol}
                        onChange={(e) => setMwProtocol(e.target.value as 'wg' | 'masque')}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                      >
                        <option value="masque">MASQUE HTTP/3 (khuyến nghị — vượt chặn UDP, không cần NET_ADMIN)</option>
                        <option value="wg">Kernel WireGuard (~800KB RAM, yêu cầu mở UDP 2408)</option>
                      </select>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">SOCKS5 Username (nếu bật auth)</label>
                      <input
                        type="text"
                        placeholder="(trống nếu không bật auth)"
                        value={ovpnUser}
                        onChange={(e) => setOvpnUser(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">SOCKS5 Password (nếu bật auth)</label>
                      <input
                        type="password"
                        placeholder="(trống nếu không bật auth)"
                        value={ovpnPass}
                        onChange={(e) => setOvpnPass(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Nhãn Quốc gia (tùy chọn, vd: CF, SG)</label>
                      <input
                        type="text"
                        maxLength={2}
                        placeholder="CF"
                        value={country}
                        onChange={(e) => setCountry(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white uppercase"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Ghi chú vị trí (tùy chọn)</label>
                      <input
                        type="text"
                        placeholder="MicroWARP Sidecar"
                        value={city}
                        onChange={(e) => setCity(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                  </div>
                  {(() => {
                    const mwPort = mwSocksAddr.includes(':') ? mwSocksAddr.split(':').pop()?.trim() || '1080' : '1080';
                    const mwName = mwPort === '1080' ? 'microwarp' : `microwarp-${mwPort}`;
                    const mwVol = mwPort === '1080' ? 'microwarp-data' : `microwarp-data-${mwPort}`;
                    const sq = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;
                    const authFlags =
                      ovpnUser.trim() && ovpnPass
                        ? `-e SOCKS_USER=${sq(ovpnUser.trim())} -e SOCKS_PASS=${sq(ovpnPass)}`
                        : '-e ALLOW_NO_AUTH=1';
                    const mwCmd =
                      mwProtocol === 'masque'
                        ? `docker run -d --name ${mwName} --restart unless-stopped -p 127.0.0.1:${mwPort}:1080 -e TUNNEL_PROTOCOL=masque ${authFlags} -v ${mwVol}:/var/lib/microwarp ghcr.io/ccbkkb/microwarp:latest`
                        : `docker run -d --name ${mwName} --restart unless-stopped --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.src_valid_mark=1 -p 127.0.0.1:${mwPort}:1080 ${authFlags} -v ${mwVol}:/var/lib/microwarp ghcr.io/ccbkkb/microwarp:latest`;
                    return (
                      <div className="rounded-lg border border-teal-500/30 bg-teal-500/10 p-3 space-y-2 text-[11px] text-teal-100">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold">
                            Lệnh chạy ccbkkb/MicroWARP trên VPN Node ({mwProtocol === 'masque' ? 'MASQUE HTTP/3' : 'Kernel WireGuard ~800KB RAM'}):
                          </span>
                          <button
                            type="button"
                            onClick={() => void copySnippet('microwarp', mwCmd)}
                            className="inline-flex items-center gap-1 rounded border border-teal-400/40 bg-teal-950/60 px-2 py-0.5 text-[10px] text-teal-200 hover:bg-teal-900/70 cursor-pointer"
                          >
                            {copiedCmd === 'microwarp' ? <Check className="h-3 w-3 text-emerald-300" /> : <Copy className="h-3 w-3" />}
                            {copiedCmd === 'microwarp' ? 'Đã copy' : 'Copy'}
                          </button>
                        </div>
                        <pre className="rounded bg-slate-950/90 border border-slate-800 p-2 text-[10px] font-mono text-teal-300 overflow-x-auto whitespace-pre-wrap">
                          {mwCmd}
                        </pre>
                        <p className="text-teal-200/80">
                          v6node-vpn nối thẳng <code>ChainDialer → 127.0.0.1</code> với <strong>0 tiến trình sing-box</strong> (~0MB RAM thêm mỗi port), giữ nguyên bảo vệ chống rò DNS (<code>ATYP=0x03</code>), chặn SSRF &amp; port 25, auth &amp; thống kê từng port. Nếu đổi giữa Kernel WG và MASQUE, xóa container &amp; volume cũ trước (<code>docker rm -f {mwName} &amp;&amp; docker volume rm {mwVol}</code>).
                        </p>
                      </div>
                    );
                  })()}
                </div>
              ) : (
                <>
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="text-xs text-slate-300">Nội dung file .conf (WireGuard) hoặc .ovpn (OpenVPN) *</label>
                      <label className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300 cursor-pointer">
                        <Upload className="h-3.5 w-3.5" /> Chọn file
                        <input type="file" accept=".conf,.ovpn,.txt" onChange={handleFileUpload} className="hidden" />
                      </label>
                    </div>
                    <textarea
                      required
                      rows={6}
                      placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = ...&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = ..."
                      value={configContent}
                      onChange={(e) => setConfigContent(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 text-xs font-mono text-emerald-300"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Username OpenVPN (nếu có)</label>
                      <input
                        type="text"
                        value={ovpnUser}
                        onChange={(e) => setOvpnUser(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Password OpenVPN (nếu có)</label>
                      <input
                        type="password"
                        value={ovpnPass}
                        onChange={(e) => setOvpnPass(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Mã quốc gia (vd: US, SG, JP)</label>
                      <input
                        type="text"
                        maxLength={2}
                        placeholder="US"
                        value={country}
                        onChange={(e) => setCountry(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white uppercase"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Thành phố / Mô tả</label>
                      <input
                        type="text"
                        placeholder="New York"
                        value={city}
                        onChange={(e) => setCity(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                      />
                    </div>
                  </div>
                </>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAdd(false)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                >
                  {busy ? 'Đang kiểm tra...' : 'Lưu tài khoản'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Assign Lease Modal */}
      {leaseAccount && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
            <h3 className="text-lg font-bold text-white">Cấp Lease — {leaseAccount.name}</h3>
            <p className="text-xs text-slate-400">
              Còn lại <strong>{Math.max(0, leaseAccount.max_concurrent - leaseAccount.allocated_seats)}</strong> / {leaseAccount.max_concurrent} seats. Hub sẽ tự chia phân vùng server không trùng lặp giữa các VPN Node.
            </p>
            <form onSubmit={handleAssignLease} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Chọn VPN Node *</label>
                <select
                  required
                  value={leaseNodeId}
                  onChange={(e) => setLeaseNodeId(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                >
                  {vpnNodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name} ({n.online ? 'Online' : 'Offline'} · {n.ipv4_public || n.id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Seat Budget cấp cho Node này</label>
                <input
                  type="number"
                  min={1}
                  max={leaseAccount.max_concurrent}
                  value={seatBudget}
                  onChange={(e) => setSeatBudget(Number(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
                <p className="text-[11px] text-slate-400 mt-1">
                  Gợi ý: Nếu muốn xoay Blue/Green không rớt kết nối, hãy cấp dư ít nhất 1 seat so với số cổng VPN đang chạy.
                </p>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setLeaseAccount(null)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  disabled={busy || !leaseNodeId}
                  className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                >
                  {busy ? 'Đang đồng bộ...' : 'Cấp Lease ngay'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
