import React, { useEffect, useState } from 'react';
import {
  Download,
  Plus,
  Ban,
  Trash2,
  X,
  RefreshCw,
  ShieldCheck,
  MonitorDown,
  Info,
  Link2,
  Link2Off,
  Copy,
  Check,
  RotateCw,
} from 'lucide-react';
import { apiFetch } from '../api';
import { ExitInstaller, HubNode } from '../types';

interface Props {
  relayNodes: HubNode[];
  onClose: () => void;
}

export const ExitInstallersModal: React.FC<Props> = ({ relayNodes, onClose }) => {
  const [items, setItems] = useState<ExitInstaller[]>([]);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState('');
  const [okMsg, setOkMsg] = useState('');

  // Create form state
  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState('');
  const [namePrefix, setNamePrefix] = useState('');
  const [relayNodeId, setRelayNodeId] = useState(relayNodes[0]?.id || '');
  const [tags, setTags] = useState('');
  const [installMode, setInstallMode] = useState<'auto' | 'service' | 'portable'>('auto');
  const [relayTransport, setRelayTransport] = useState<'auto' | 'quic' | 'tcp'>('auto');
  const [maxUses, setMaxUses] = useState(0);
  const [expiresHours, setExpiresHours] = useState(0);
  const [publicDownload, setPublicDownload] = useState(true);
  const [creating, setCreating] = useState(false);

  // Per-row action state
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadList = async () => {
    setLoading(true);
    setErrMsg('');
    try {
      const list = await apiFetch<ExitInstaller[]>('/api/v1/exit-installers');
      setItems(list || []);
      if (!list || list.length === 0) {
        setShowForm(true);
      }
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Không tải được danh sách bộ cài');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadList();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setErrMsg('');
    setOkMsg('');
    try {
      const created = await apiFetch<ExitInstaller>('/api/v1/exit-installers', {
        method: 'POST',
        body: {
          name: name.trim(),
          name_prefix: namePrefix.trim(),
          relay_node_id: relayNodeId,
          tags: tags.split(',').map((s) => s.trim()).filter(Boolean),
          install_mode: installMode,
          relay_transport: relayTransport,
          max_uses: Number(maxUses) || 0,
          expires_hours: Number(expiresHours) || 0,
          public_download: publicDownload,
        },
      });
      setItems((prev) => [created, ...prev]);
      setName('');
      setNamePrefix('');
      setTags('');
      setMaxUses(0);
      setExpiresHours(0);
      setPublicDownload(true);
      setShowForm(false);
      setOkMsg(`Đã tạo bộ cài "${created.name}". Bạn có thể bấm "Tải .exe" hoặc "Copy link" để gửi trực tiếp cho máy Windows.`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Tạo bộ cài thất bại');
    } finally {
      setCreating(false);
    }
  };

  const handleDownload = async (inst: ExitInstaller) => {
    setDownloadingId(inst.id);
    setErrMsg('');
    setOkMsg('');
    try {
      const res = await fetch(`/api/v1/exit-installers/${inst.id}/download`, {
        method: 'GET',
        credentials: 'same-origin',
      });
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        try {
          const data = await res.json();
          if (data?.error) msg = data.error;
        } catch {
          const txt = await res.text();
          if (txt) msg = txt;
        }
        throw new Error(msg);
      }
      const disp = res.headers.get('Content-Disposition') || '';
      const match = disp.match(/filename="([^"]+)"/i);
      const fileName = match?.[1] || `v6node-exit-${inst.id.slice(0, 8)}.exe`;
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      setOkMsg(`Đã tải xuống ${fileName} (${(blob.size / (1024 * 1024)).toFixed(1)} MB). File này có thể chép & mở trực tiếp trên nhiều máy Windows.`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Tải file .exe thất bại');
    } finally {
      setDownloadingId(null);
    }
  };

  const handleRevoke = async (inst: ExitInstaller) => {
    if (!window.confirm(`Thu hồi bộ cài "${inst.name}"?\n\nCác máy Windows đã cài trước đó vẫn hoạt động bình thường, nhưng máy mới sẽ không thể dùng file .exe này để đăng ký nữa.`)) {
      return;
    }
    setBusyId(inst.id);
    setErrMsg('');
    setOkMsg('');
    try {
      await apiFetch(`/api/v1/exit-installers/${inst.id}/revoke`, { method: 'POST' });
      setItems((prev) => prev.map((x) => (x.id === inst.id ? { ...x, revoked: true, download_url: '' } : x)));
      setOkMsg(`Đã thu hồi bộ cài "${inst.name}".`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Thu hồi thất bại');
    } finally {
      setBusyId(null);
    }
  };

  const handleUpdateShare = async (inst: ExitInstaller, opts: { public_download?: boolean; rotate_token?: boolean }) => {
    setBusyId(inst.id);
    setErrMsg('');
    setOkMsg('');
    try {
      const updated = await apiFetch<ExitInstaller>(`/api/v1/exit-installers/${inst.id}/share`, {
        method: 'POST',
        body: opts,
      });
      setItems((prev) => prev.map((x) => (x.id === inst.id ? updated : x)));
      if (opts.rotate_token) {
        setOkMsg(`Đã đổi link tải mới cho "${inst.name}" (link cũ lập tức vô hiệu, các máy đã cài không bị ảnh hưởng).`);
      } else if (opts.public_download === false) {
        setOkMsg(`Đã tắt link tải công khai của "${inst.name}".`);
      } else if (opts.public_download === true) {
        setOkMsg(`Đã bật link tải công khai cho "${inst.name}".`);
      }
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Cập nhật link tải thất bại');
    } finally {
      setBusyId(null);
    }
  };

  const handleCopyLink = (inst: ExitInstaller) => {
    if (!inst.download_url) return;
    void navigator.clipboard.writeText(inst.download_url);
    setCopiedId(inst.id);
    setTimeout(() => setCopiedId((cur) => (cur === inst.id ? null : cur)), 1800);
  };

  const handleDelete = async (inst: ExitInstaller) => {
    if (!window.confirm(`Xóa vĩnh viễn hồ sơ bộ cài "${inst.name}" khỏi Hub?\n\nCác file .exe đã tải trước đó sẽ không thể đăng ký máy mới nữa (các máy đã cài không bị ảnh hưởng).`)) {
      return;
    }
    setBusyId(inst.id);
    setErrMsg('');
    setOkMsg('');
    try {
      await apiFetch(`/api/v1/exit-installers/${inst.id}`, { method: 'DELETE' });
      setItems((prev) => prev.filter((x) => x.id !== inst.id));
      setOkMsg(`Đã xóa bộ cài "${inst.name}".`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Xóa bộ cài thất bại');
    } finally {
      setBusyId(null);
    }
  };

  const isExpired = (inst: ExitInstaller) =>
    Boolean(inst.expires_at && new Date(inst.expires_at).getTime() <= Date.now());

  const isExhausted = (inst: ExitInstaller) =>
    inst.max_uses > 0 && inst.used_count >= inst.max_uses;

  const modeLabel = (m: string) => {
    if (m === 'service') return 'Windows Service (Admin)';
    if (m === 'portable') return 'Portable Tray (No-UAC)';
    return 'Tự động (Service → Portable)';
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
      <div className="w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 px-6 py-4">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-xl bg-amber-500/15 border border-amber-500/30 p-2.5 text-amber-300">
              <MonitorDown className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-white">Bộ cài 1-Click Windows NAT Exit (.exe)</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Kiểu MeshCentral: tải 1 file <code>.exe</code> duy nhất và mở trực tiếp trên nhiều máy Windows — tự đặt tên theo ComputerName, tự gắn Relay và chạy ẩn trong System Tray.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
            title="Đóng"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
          {/* Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-slate-400">
              {items.length} hồ sơ bộ cài · Token được mã hóa AES-256-GCM và tự gỡ sạch khỏi <code>v6node.exe</code> sau khi cài
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void loadList()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-300 cursor-pointer"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
                Làm mới
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowForm((v) => !v);
                  setErrMsg('');
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 px-3.5 py-1.5 text-xs font-semibold text-white cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                {showForm ? 'Ẩn biểu mẫu' : 'Tạo bộ cài mới'}
              </button>
            </div>
          </div>

          {errMsg && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
              {errMsg}
            </div>
          )}
          {okMsg && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-200">
              {okMsg}
            </div>
          )}

          {/* Create Form */}
          {showForm && (
            <form
              onSubmit={handleCreate}
              className="rounded-xl border border-amber-500/30 bg-slate-950/70 p-4 space-y-3.5"
            >
              <div className="text-xs font-semibold uppercase tracking-wide text-amber-300">
                Tạo hồ sơ bộ cài Windows mới (tái sử dụng nhiều máy)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Tên bộ cài *</label>
                  <input
                    type="text"
                    required
                    placeholder="vd: Văn phòng HN, Dàn máy nhà"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Tiền tố tên Node (tuỳ chọn)
                  </label>
                  <input
                    type="text"
                    placeholder="vd: vp → vp-DESKTOP-01"
                    value={namePrefix}
                    onChange={(e) => setNamePrefix(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Gắn sẵn Relay Node</label>
                  <select
                    value={relayNodeId}
                    onChange={(e) => setRelayNodeId(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  >
                    <option value="">-- Không gắn sẵn (gắn thủ công sau) --</option>
                    {relayNodes.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name} ({r.relay_public_addr || r.ipv4_public || r.id}) {r.online ? '· Online' : '· Offline'}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Tags mặc định (cách nhau dấu phẩy)</label>
                  <input
                    type="text"
                    placeholder="vd: win, home, vnpt"
                    value={tags}
                    onChange={(e) => setTags(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Chế độ cài đặt trên Windows</label>
                  <select
                    value={installMode}
                    onChange={(e) => setInstallMode(e.target.value as 'auto' | 'service' | 'portable')}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  >
                    <option value="auto">Tự động (Service nếu duyệt UAC → fallback Portable)</option>
                    <option value="service">Windows Service bắt buộc (Yêu cầu UAC, đa IPv6)</option>
                    <option value="portable">Portable User Tray (0 UAC, IPv4 + Base IPv6)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Giao thức Tunnel tới Relay</label>
                  <select
                    value={relayTransport}
                    onChange={(e) => setRelayTransport(e.target.value as 'auto' | 'quic' | 'tcp')}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  >
                    <option value="auto">Auto (Ưu tiên QUIC UDP → tự fallback TLS/TCP)</option>
                    <option value="quic">Chỉ QUIC UDP</option>
                    <option value="tcp">Chỉ TLS 1.3 + yamux TCP</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Giới hạn số máy cài tối đa (0 = không giới hạn)
                  </label>
                  <input
                    type="number"
                    min={0}
                    max={100000}
                    value={maxUses}
                    onChange={(e) => setMaxUses(Math.max(0, Number(e.target.value)))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Hết hạn sau (giờ, 0 = không hết hạn)
                  </label>
                  <input
                    type="number"
                    min={0}
                    max={87600}
                    value={expiresHours}
                    onChange={(e) => setExpiresHours(Math.max(0, Number(e.target.value)))}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
                  />
                </div>
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none pt-0.5">
                <input
                  type="checkbox"
                  checked={publicDownload}
                  onChange={(e) => setPublicDownload(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-900 text-amber-500"
                />
                <span>Bật link tải trực tiếp (người nhận mở trình duyệt trên máy Windows là tải được <code>.exe</code> ngay, không cần đăng nhập Hub)</span>
              </label>
              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowForm(false)}
                  className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-1.5 text-xs font-semibold text-white cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {creating ? 'Đang tạo...' : 'Lưu bộ cài'}
                </button>
              </div>
            </form>
          )}

          {/* Installers List */}
          {loading ? (
            <div className="py-10 text-center text-sm text-slate-400">Đang tải danh sách bộ cài...</div>
          ) : items.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 py-8 text-center text-xs text-slate-400">
              Chưa có hồ sơ bộ cài Windows nào. Hãy tạo hồ sơ đầu tiên ở trên để tải file <code>.exe</code> 1-click.
            </div>
          ) : (
            <div className="space-y-3">
              {items.map((inst) => {
                const expired = isExpired(inst);
                const exhausted = isExhausted(inst);
                const disabledDownload = inst.revoked || expired;
                return (
                  <div
                    key={inst.id}
                    className={`rounded-xl border p-4 transition ${
                      inst.revoked || expired
                        ? 'border-slate-800 bg-slate-950/40 opacity-75'
                        : 'border-slate-800 bg-slate-950/80'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1.5 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-semibold text-white text-sm">{inst.name}</span>
                          {inst.revoked ? (
                            <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase bg-rose-500/15 text-rose-300 border border-rose-500/30">
                              Đã thu hồi
                            </span>
                          ) : expired ? (
                            <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase bg-amber-500/15 text-amber-300 border border-amber-500/30">
                              Hết hạn
                            </span>
                          ) : exhausted ? (
                            <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase bg-amber-500/15 text-amber-300 border border-amber-500/30">
                              Đã đủ lượt
                            </span>
                          ) : (
                            <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                              Đang hoạt động
                            </span>
                          )}
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                            {modeLabel(inst.install_mode)}
                          </span>
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-sky-300 uppercase">
                            {inst.relay_transport || 'auto'}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
                          <span>
                            Đã cài:{' '}
                            <strong className="text-white">
                              {inst.used_count} / {inst.max_uses > 0 ? inst.max_uses : '∞'}
                            </strong>{' '}
                            máy
                          </span>
                          <span>
                            Relay:{' '}
                            <strong className="text-teal-300">
                              {inst.relay_node_name || (inst.relay_node_id ? inst.relay_node_id.slice(0, 8) : 'Chưa gắn')}
                            </strong>
                          </span>
                          {inst.name_prefix && (
                            <span>
                              Tiền tố: <code className="text-amber-300">{inst.name_prefix}-*</code>
                            </span>
                          )}
                          <span>
                            Hết hạn:{' '}
                            {inst.expires_at
                              ? new Date(inst.expires_at).toLocaleString('vi-VN')
                              : 'Không hết hạn'}
                          </span>
                        </div>

                        {inst.tags && inst.tags.length > 0 && (
                          <div className="flex flex-wrap gap-1 pt-0.5">
                            {inst.tags.map((t) => (
                              <span
                                key={t}
                                className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-300"
                              >
                                #{t}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={disabledDownload || downloadingId === inst.id}
                          onClick={() => void handleDownload(inst)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 px-3 py-1.5 text-xs font-semibold text-white transition cursor-pointer disabled:cursor-not-allowed"
                          title={disabledDownload ? 'Bộ cài đã bị thu hồi hoặc hết hạn' : 'Tải file cài đặt Windows (.exe)'}
                        >
                          <Download className={`h-3.5 w-3.5 ${downloadingId === inst.id ? 'animate-bounce' : ''}`} />
                          {downloadingId === inst.id ? 'Đang tải...' : 'Tải .exe'}
                        </button>
                        {!inst.revoked && (
                          <button
                            type="button"
                            disabled={busyId === inst.id}
                            onClick={() => void handleRevoke(inst)}
                            className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 px-2.5 py-1.5 text-xs text-amber-200 cursor-pointer"
                            title="Thu hồi token (chặn máy mới, không ngắt máy đã cài)"
                          >
                            <Ban className="h-3.5 w-3.5" />
                            Thu hồi
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={busyId === inst.id}
                          onClick={() => void handleDelete(inst)}
                          className="rounded-lg border border-slate-700 hover:border-rose-500/50 hover:bg-rose-500/10 p-1.5 text-slate-400 hover:text-rose-300 cursor-pointer"
                          title="Xóa hồ sơ bộ cài"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>

                    {/* Shareable Direct Download Link Bar */}
                    {!inst.revoked && !expired && (
                      <div className="mt-3 pt-3 border-t border-slate-800/80 flex flex-wrap items-center gap-2">
                        {inst.public_download && inst.download_url ? (
                          <>
                            <div className="flex-1 min-w-[200px] flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/90 px-2.5 py-1.5">
                              <Link2 className="h-3.5 w-3.5 text-sky-400 shrink-0" />
                              <code className="text-[11px] text-sky-300 truncate select-all" title={inst.download_url}>
                                {inst.download_url}
                              </code>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleCopyLink(inst)}
                              className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 px-2.5 py-1.5 text-xs font-medium text-sky-200 cursor-pointer"
                              title="Copy link tải trực tiếp để gửi cho máy Windows"
                            >
                              {copiedId === inst.id ? (
                                <>
                                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                                  Đã copy
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3.5 w-3.5" />
                                  Copy link
                                </>
                              )}
                            </button>
                            <button
                              type="button"
                              disabled={busyId === inst.id}
                              onClick={() => void handleUpdateShare(inst, { rotate_token: true })}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-1.5 text-xs text-slate-300 cursor-pointer"
                              title="Đổi sang link tải mới (link cũ lập tức vô hiệu)"
                            >
                              <RotateCw className="h-3.5 w-3.5" />
                              Đổi link
                            </button>
                            <button
                              type="button"
                              disabled={busyId === inst.id}
                              onClick={() => void handleUpdateShare(inst, { public_download: false })}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-1.5 text-xs text-slate-400 hover:text-amber-200 cursor-pointer"
                              title="Tắt link tải công khai (chỉ Admin mới tải được trong Web UI)"
                            >
                              <Link2Off className="h-3.5 w-3.5" />
                              Tắt link
                            </button>
                          </>
                        ) : (
                          <div className="flex items-center justify-between w-full gap-2 text-xs text-slate-500">
                            <span className="inline-flex items-center gap-1.5">
                              <Link2Off className="h-3.5 w-3.5" />
                              Link tải công khai đang tắt (chỉ Admin đã đăng nhập mới tải được).
                            </span>
                            <button
                              type="button"
                              disabled={busyId === inst.id}
                              onClick={() => void handleUpdateShare(inst, { public_download: true })}
                              className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 px-2.5 py-1 text-xs text-sky-200 cursor-pointer"
                            >
                              <Link2 className="h-3.5 w-3.5" />
                              Bật link tải
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {/* Info Note */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 text-xs text-slate-400 space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-slate-200">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              <span>Cơ chế hoạt động & Lưu ý Windows SmartScreen</span>
            </div>
            <ul className="list-disc pl-5 space-y-1 leading-relaxed">
              <li>
                Hub chỉ tải <code>v6node-windows-amd64.exe</code> đúng 1 lần về cache đĩa (xác thực SHA-256) và đóng dấu trực tiếp khi stream (~32 KB RAM). Tải lại cùng 1 hồ sơ luôn ra <strong>cùng 1 mã SHA-256</strong>.
              </li>
              <li>
                Khi mở file <code>.exe</code> trên máy Windows mới: nếu hiện hộp thoại xanh Windows SmartScreen (do binary open-source chưa mua chứng chỉ EV), bấm <strong>More info → Run anyway</strong> (chỉ 1 lần duy nhất).
              </li>
              <li>
                Bộ cài tự gỡ bỏ hoàn toàn token trước khi chép <code>v6node.exe</code> vào hệ thống. Muốn gỡ bỏ bất kỳ lúc nào, bấm chuột phải vào icon ở System Tray → <strong>Gỡ cài đặt v6node Exit...</strong>.
              </li>
            </ul>
            <div className="flex items-center gap-1.5 text-[11px] text-slate-500 pt-0.5">
              <Info className="h-3.5 w-3.5 shrink-0" />
              <span>Link tải <code>/api/v1/d/&lt;token&gt;</code> có chống bot preview (Zalo/Telegram), rate-limit 10 lượt/phút/IP và tự khóa khi thu hồi, hết hạn hoặc đủ lượt. Nếu bật Cloudflare Access trên domain Hub, hãy Bypass thêm <code>/api/v1/d/*</code>.</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
