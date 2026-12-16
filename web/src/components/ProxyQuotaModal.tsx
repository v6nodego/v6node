import React, { useState } from 'react';
import { ShieldCheck, Gauge, Calendar, HardDrive, Plus, X, RotateCcw } from 'lucide-react';
import { apiFetch } from '../api';
import { HubMirrorProxy } from '../types';

const GIB = 1024 * 1024 * 1024;

export function formatBytesCompact(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 10 || i === 0 ? v.toFixed(i === 0 ? 0 : 1) : v.toFixed(2)} ${units[i]}`;
}

export function formatExpiryCountdown(expiresAt?: string): { text: string; tone: 'ok' | 'warn' | 'expired' } | null {
  if (!expiresAt) return null;
  const ts = new Date(expiresAt).getTime();
  if (Number.isNaN(ts)) return null;
  const diffMs = ts - Date.now();
  if (diffMs <= 0) {
    return { text: 'Hết hạn', tone: 'expired' };
  }
  const hrs = diffMs / 3600000;
  if (hrs < 24) {
    const h = Math.max(1, Math.floor(hrs));
    return { text: `Còn ${h}h`, tone: 'warn' };
  }
  const days = Math.ceil(hrs / 24);
  if (days <= 3) {
    return { text: `Còn ${days}d`, tone: 'warn' };
  }
  return { text: `Còn ${days}d`, tone: 'ok' };
}

export const ProxyPolicyBadges: React.FC<{ proxy: HubMirrorProxy }> = ({ proxy }) => {
  const exp = formatExpiryCountdown(proxy.expires_at);
  const bwLimit = proxy.bandwidth_limit_bytes || 0;
  const bwUsed = proxy.bandwidth_used_bytes || 0;
  const bwPct = bwLimit > 0 ? Math.min(100, Math.round((bwUsed / bwLimit) * 100)) : 0;
  const speedKbps = proxy.speed_limit_kbps || 0;
  const wlCount = proxy.ip_whitelist?.length || 0;
  const authMode = proxy.auth_mode || 'userpass';

  const hasAny =
    Boolean(exp) ||
    bwLimit > 0 ||
    speedKbps > 0 ||
    wlCount > 0 ||
    authMode !== 'userpass' ||
    Boolean(proxy.disable_reason);

  if (!hasAny) return null;

  return (
    <div className="mt-1 flex flex-wrap items-center gap-1">
      {proxy.disable_reason === 'expired' && (
        <span className="inline-flex items-center rounded bg-rose-500/20 border border-rose-500/40 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
          Tắt: Hết hạn
        </span>
      )}
      {proxy.disable_reason === 'quota_exceeded' && (
        <span className="inline-flex items-center rounded bg-rose-500/20 border border-rose-500/40 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
          Tắt: Hết dung lượng
        </span>
      )}
      {exp && proxy.disable_reason !== 'expired' && (
        <span
          title={`Hết hạn lúc: ${new Date(proxy.expires_at!).toLocaleString()}`}
          className={`inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium border ${
            exp.tone === 'expired'
              ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
              : exp.tone === 'warn'
              ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
              : 'bg-sky-500/10 border-sky-500/30 text-sky-300'
          }`}
        >
          ⏳ {exp.text}
        </span>
      )}
      {bwLimit > 0 && (
        <span
          title={`Dung lượng đã dùng: ${formatBytesCompact(bwUsed)} / ${formatBytesCompact(bwLimit)} (${bwPct}%)`}
          className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-mono border ${
            bwPct >= 95
              ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
              : bwPct >= 80
              ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
              : 'bg-slate-800 border-slate-700 text-slate-300'
          }`}
        >
          <span>
            {formatBytesCompact(bwUsed)}/{formatBytesCompact(bwLimit)}
          </span>
          <span className="inline-block h-1.5 w-8 overflow-hidden rounded-full bg-slate-950">
            <span
              className={`block h-full ${bwPct >= 95 ? 'bg-rose-400' : bwPct >= 80 ? 'bg-amber-400' : 'bg-emerald-400'}`}
              style={{ width: `${bwPct}%` }}
            />
          </span>
        </span>
      )}
      {speedKbps > 0 && (
        <span
          title={`Giới hạn tốc độ: ${speedKbps >= 1000 ? `${(speedKbps / 1000).toFixed(speedKbps % 1000 === 0 ? 0 : 1)} Mbps` : `${speedKbps} Kbps`}`}
          className="inline-flex items-center rounded bg-violet-500/15 border border-violet-500/35 px-1.5 py-0.5 text-[10px] text-violet-300"
        >
          ⚡ {speedKbps >= 1000 ? `${speedKbps / 1000}M` : `${speedKbps}K`}
        </span>
      )}
      {(authMode !== 'userpass' || wlCount > 0) && (
        <span
          title={`Chế độ xác thực: ${authMode}${wlCount > 0 ? ` — IP: ${proxy.ip_whitelist?.join(', ')}` : ''}`}
          className="inline-flex items-center rounded bg-emerald-500/15 border border-emerald-500/35 px-1.5 py-0.5 text-[10px] text-emerald-300"
        >
          🔒 {authMode === 'whitelist_only' ? `WL-only (${wlCount})` : authMode === 'whitelist_and_pass' ? `WL+Pass (${wlCount})` : authMode === 'whitelist_or_pass' ? `WL|Pass (${wlCount})` : `WL (${wlCount})`}
        </span>
      )}
    </div>
  );
};

function toLocalDateTimeInput(iso?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export interface ProxyQuotaModalProps {
  nodeId: string;
  nodeName: string;
  /** Single proxy to edit, or null when operating in bulk mode across `bulkPorts`. */
  proxy?: HubMirrorProxy | null;
  bulkPorts?: number[];
  onClose: () => void;
  onSaved: (message: string) => void;
}

export const ProxyQuotaModal: React.FC<ProxyQuotaModalProps> = ({
  nodeId,
  nodeName,
  proxy,
  bulkPorts,
  onClose,
  onSaved,
}) => {
  const isBulk = !proxy && (bulkPorts?.length || 0) > 0;
  const [expiresLocal, setExpiresLocal] = useState<string>(proxy ? toLocalDateTimeInput(proxy.expires_at) : '');
  const [clearExpires, setClearExpires] = useState<boolean>(false);
  const [bwLimitGB, setBwLimitGB] = useState<string>(
    proxy && proxy.bandwidth_limit_bytes && proxy.bandwidth_limit_bytes > 0
      ? String(Number((proxy.bandwidth_limit_bytes / GIB).toFixed(2)))
      : '0'
  );
  const [resetUsed, setResetUsed] = useState<boolean>(false);
  const [speedMbps, setSpeedMbps] = useState<string>(
    proxy && proxy.speed_limit_kbps && proxy.speed_limit_kbps > 0
      ? String(Number((proxy.speed_limit_kbps / 1000).toFixed(2)))
      : '0'
  );
  const [authMode, setAuthMode] = useState<string>(proxy?.auth_mode || 'userpass');
  const [whitelistText, setWhitelistText] = useState<string>((proxy?.ip_whitelist || []).join('\n'));
  const [applyExpiry, setApplyExpiry] = useState<boolean>(!isBulk);
  const [applyBw, setApplyBw] = useState<boolean>(!isBulk);
  const [applySpeed, setApplySpeed] = useState<boolean>(!isBulk);
  const [applyWhitelist, setApplyWhitelist] = useState<boolean>(!isBulk);

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [fetchingIP, setFetchingIP] = useState(false);

  const setExpiryDaysFromNow = (days: number) => {
    const d = new Date(Date.now() + days * 24 * 3600 * 1000);
    setExpiresLocal(toLocalDateTimeInput(d.toISOString()));
    setClearExpires(false);
    setApplyExpiry(true);
  };

  const handleAddMyIP = async () => {
    setFetchingIP(true);
    setErr('');
    try {
      const res = await apiFetch<{ ip: string }>('/api/v1/echo');
      const myIP = (res.ip || '').trim();
      if (!myIP) {
        setErr('Không nhận diện được IP hiện tại từ Hub /api/v1/echo');
        return;
      }
      const existing = whitelistText
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!existing.includes(myIP)) {
        existing.push(myIP);
      }
      setWhitelistText(existing.join('\n'));
      setApplyWhitelist(true);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Lỗi lấy IP hiện tại');
    } finally {
      setFetchingIP(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');

    const body: Record<string, unknown> = {};
    if (!isBulk || applyExpiry) {
      if (clearExpires || !expiresLocal.trim()) {
        body.clear_expires_at = true;
      } else {
        const dt = new Date(expiresLocal);
        if (Number.isNaN(dt.getTime())) {
          setErr('Ngày giờ hết hạn không hợp lệ');
          return;
        }
        body.expires_at = dt.toISOString();
      }
    }
    if (!isBulk || applyBw) {
      const gb = Number(bwLimitGB);
      if (Number.isNaN(gb) || gb < 0) {
        setErr('Giới hạn dung lượng (GB) phải >= 0');
        return;
      }
      body.bandwidth_limit_bytes = Math.round(gb * GIB);
      if (resetUsed) {
        body.reset_bandwidth_used = true;
      }
    } else if (resetUsed) {
      body.reset_bandwidth_used = true;
    }

    if (!isBulk || applySpeed) {
      const mbps = Number(speedMbps);
      if (Number.isNaN(mbps) || mbps < 0) {
        setErr('Giới hạn tốc độ (Mbps) phải >= 0');
        return;
      }
      body.speed_limit_kbps = Math.round(mbps * 1000);
    }

    if (!isBulk || applyWhitelist) {
      const ips = whitelistText
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if ((authMode === 'whitelist_only' || authMode === 'whitelist_and_pass') && ips.length === 0) {
        setErr(`Chế độ "${authMode}" yêu cầu nhập ít nhất 1 địa chỉ IP hoặc CIDR vào danh sách IP Whitelist.`);
        return;
      }
      body.auth_mode = authMode;
      body.ip_whitelist = ips;
    }

    setBusy(true);
    try {
      if (isBulk && bulkPorts) {
        await apiFetch(`/api/v1/nodes/${nodeId}/proxies/quota`, {
          method: 'POST',
          body: { ports: bulkPorts, ...body },
        });
        onSaved(`Đã cập nhật hạn mức & IP Whitelist cho ${bulkPorts.length} proxy trên ${nodeName}!`);
      } else if (proxy) {
        await apiFetch(`/api/v1/nodes/${nodeId}/proxies/${proxy.port}`, {
          method: 'PATCH',
          body,
        });
        onSaved(`Đã cập nhật hạn mức & IP Whitelist cho port ${proxy.port}!`);
      }
      onClose();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Cập nhật hạn mức thất bại');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-5 shadow-2xl space-y-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-white flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
              {isBulk
                ? `Hạn mức & IP Whitelist hàng loạt (${bulkPorts?.length} port)`
                : `Hạn mức, Tốc độ & IP Whitelist — Port ${proxy?.port}`}
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Node <strong className="text-slate-200">{nodeName}</strong> · Thực thi trực tiếp tại Data Plane (100% offline-safe kể cả khi mất kết nối Hub).
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 p-1 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {err && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {err}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {/* 1. Expiry */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-white">
                {isBulk && (
                  <input
                    type="checkbox"
                    checked={applyExpiry}
                    onChange={(e) => setApplyExpiry(e.target.checked)}
                    className="accent-emerald-500"
                  />
                )}
                <Calendar className="h-3.5 w-3.5 text-sky-400" /> Hạn sử dụng (Auto-Expire)
              </label>
              <div className="flex flex-wrap gap-1">
                {[
                  { label: '+7d', days: 7 },
                  { label: '+30d', days: 30 },
                  { label: '+90d', days: 90 },
                ].map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => setExpiryDaysFromNow(p.days)}
                    className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-0.5 text-[11px] text-sky-300 cursor-pointer"
                  >
                    {p.label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => {
                    setExpiresLocal('');
                    setClearExpires(true);
                    setApplyExpiry(true);
                  }}
                  className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300 cursor-pointer"
                >
                  Vĩnh viễn
                </button>
              </div>
            </div>
            <input
              type="datetime-local"
              disabled={isBulk && !applyExpiry}
              value={clearExpires ? '' : expiresLocal}
              onChange={(e) => {
                setExpiresLocal(e.target.value);
                setClearExpires(false);
                setApplyExpiry(true);
              }}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white disabled:opacity-40"
            />
            <p className="text-[11px] text-slate-500">
              Để trống = không giới hạn thời gian. Nếu proxy đang bị tắt vì hết hạn, gia hạn sẽ tự động bật lại ngay.
            </p>
          </div>

          {/* 2. Bandwidth Quota */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-white">
                {isBulk && (
                  <input
                    type="checkbox"
                    checked={applyBw}
                    onChange={(e) => setApplyBw(e.target.checked)}
                    className="accent-emerald-500"
                  />
                )}
                <HardDrive className="h-3.5 w-3.5 text-emerald-400" /> Hạn mức dung lượng (GB)
              </label>
              <div className="flex gap-1">
                {['0', '10', '50', '100'].map((v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => {
                      setBwLimitGB(v);
                      setApplyBw(true);
                    }}
                    className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-0.5 text-[11px] text-emerald-300 cursor-pointer"
                  >
                    {v === '0' ? '∞' : `${v} GB`}
                  </button>
                ))}
              </div>
            </div>
            <div className="flex items-center gap-3">
              <input
                type="number"
                min="0"
                step="0.1"
                disabled={isBulk && !applyBw}
                value={bwLimitGB}
                onChange={(e) => {
                  setBwLimitGB(e.target.value);
                  setApplyBw(true);
                }}
                className="w-36 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white disabled:opacity-40"
              />
              {proxy && (
                <span className="text-xs text-slate-400">
                  Đã dùng: <strong className="text-slate-200">{formatBytesCompact(proxy.bandwidth_used_bytes)}</strong>
                </span>
              )}
              <label className="ml-auto inline-flex items-center gap-1.5 text-xs text-amber-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={resetUsed}
                  onChange={(e) => setResetUsed(e.target.checked)}
                  className="accent-amber-500"
                />
                <RotateCcw className="h-3 w-3" /> Reset đã dùng về 0
              </label>
            </div>
          </div>

          {/* 3. Speed Limit */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-white">
                {isBulk && (
                  <input
                    type="checkbox"
                    checked={applySpeed}
                    onChange={(e) => setApplySpeed(e.target.checked)}
                    className="accent-emerald-500"
                  />
                )}
                <Gauge className="h-3.5 w-3.5 text-violet-400" /> Giới hạn băng thông (Mbps)
              </label>
              <div className="flex gap-1">
                {['0', '5', '10', '50', '100'].map((v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => {
                      setSpeedMbps(v);
                      setApplySpeed(true);
                    }}
                    className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-0.5 text-[11px] text-violet-300 cursor-pointer"
                  >
                    {v === '0' ? '∞' : `${v}M`}
                  </button>
                ))}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min="0"
                step="0.5"
                disabled={isBulk && !applySpeed}
                value={speedMbps}
                onChange={(e) => {
                  setSpeedMbps(e.target.value);
                  setApplySpeed(true);
                }}
                className="w-36 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white disabled:opacity-40"
              />
              <span className="text-[11px] text-slate-500">0 = không giới hạn (Token Bucket dùng chung toàn bộ kết nối trên port).</span>
            </div>
          </div>

          {/* 4. IP Whitelist & Auth Mode */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-white">
                {isBulk && (
                  <input
                    type="checkbox"
                    checked={applyWhitelist}
                    onChange={(e) => setApplyWhitelist(e.target.checked)}
                    className="accent-emerald-500"
                  />
                )}
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Xác thực &amp; IP Whitelist
              </label>
              <button
                type="button"
                disabled={fetchingIP || (isBulk && !applyWhitelist)}
                onClick={() => void handleAddMyIP()}
                className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 px-2 py-1 text-[11px] font-medium text-emerald-300 disabled:opacity-40 cursor-pointer"
              >
                <Plus className="h-3 w-3" /> {fetchingIP ? 'Đang lấy IP...' : 'Thêm IP hiện tại của tôi'}
              </button>
            </div>

            <select
              disabled={isBulk && !applyWhitelist}
              value={authMode}
              onChange={(e) => {
                setAuthMode(e.target.value);
                setApplyWhitelist(true);
              }}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white disabled:opacity-40"
            >
              <option value="userpass">Mật khẩu (User:Pass mặc định — cho phép mọi IP)</option>
              <option value="whitelist_only">Chỉ IP Whitelist (không cần User:Pass cho client trong danh sách)</option>
              <option value="whitelist_and_pass">IP Whitelist VÀ User:Pass (bảo mật 2 lớp cao nhất)</option>
              <option value="whitelist_or_pass">IP Whitelist HOẶC User:Pass (IP trong danh sách được miễn mật khẩu)</option>
            </select>

            <textarea
              rows={3}
              disabled={isBulk && !applyWhitelist}
              placeholder={'Mỗi dòng 1 IP hoặc CIDR, ví dụ:\n203.0.113.10\n198.51.100.0/24'}
              value={whitelistText}
              onChange={(e) => {
                setWhitelistText(e.target.value);
                setApplyWhitelist(true);
              }}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 disabled:opacity-40"
            />
          </div>

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Hủy
            </button>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50 cursor-pointer"
            >
              {busy ? 'Đang áp dụng...' : 'Lưu chính sách'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export interface CreatePolicyState {
  expiresDays: string; // "" = unlimited, else number of days (e.g. "30")
  bwLimitGB: string;
  speedMbps: string;
  authMode: string;
  whitelistText: string;
}

export const EMPTY_CREATE_POLICY: CreatePolicyState = {
  expiresDays: '',
  bwLimitGB: '0',
  speedMbps: '0',
  authMode: 'userpass',
  whitelistText: '',
};

export function buildCreatePolicyPayload(policy: CreatePolicyState): { payload: Record<string, unknown>; error?: string } {
  const payload: Record<string, unknown> = {};
  const days = Number(policy.expiresDays);
  if (policy.expiresDays.trim() !== '') {
    if (Number.isNaN(days) || days <= 0) {
      return { payload, error: 'Số ngày hết hạn phải > 0' };
    }
    payload.expires_at = new Date(Date.now() + days * 24 * 3600 * 1000).toISOString();
  }
  const gb = Number(policy.bwLimitGB || '0');
  if (Number.isNaN(gb) || gb < 0) {
    return { payload, error: 'Giới hạn dung lượng (GB) phải >= 0' };
  }
  if (gb > 0) {
    payload.bandwidth_limit_bytes = Math.round(gb * GIB);
  }
  const mbps = Number(policy.speedMbps || '0');
  if (Number.isNaN(mbps) || mbps < 0) {
    return { payload, error: 'Giới hạn tốc độ (Mbps) phải >= 0' };
  }
  if (mbps > 0) {
    payload.speed_limit_kbps = Math.round(mbps * 1000);
  }
  const ips = policy.whitelistText
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if ((policy.authMode === 'whitelist_only' || policy.authMode === 'whitelist_and_pass') && ips.length === 0) {
    return { payload, error: `Chế độ "${policy.authMode}" cần nhập ít nhất 1 IP/CIDR trong IP Whitelist` };
  }
  if (policy.authMode && policy.authMode !== 'userpass') {
    payload.auth_mode = policy.authMode;
  }
  if (ips.length > 0) {
    payload.ip_whitelist = ips;
  }
  return { payload };
}

export const CreatePolicyFields: React.FC<{
  value: CreatePolicyState;
  onChange: (next: CreatePolicyState) => void;
}> = ({ value, onChange }) => {
  const [fetchingIP, setFetchingIP] = useState(false);

  const addMyIP = async () => {
    setFetchingIP(true);
    try {
      const res = await apiFetch<{ ip: string }>('/api/v1/echo');
      const ip = (res.ip || '').trim();
      if (!ip) return;
      const list = value.whitelistText
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!list.includes(ip)) list.push(ip);
      onChange({ ...value, whitelistText: list.join('\n') });
    } catch {
      // ignore
    } finally {
      setFetchingIP(false);
    }
  };

  return (
    <details className="rounded-lg border border-slate-800 bg-slate-950/60">
      <summary className="cursor-pointer select-none px-3 py-2 text-xs font-medium text-emerald-300 flex items-center gap-1.5">
        <ShieldCheck className="h-3.5 w-3.5" /> Hạn sử dụng, Dung lượng, Tốc độ &amp; IP Whitelist (tùy chọn)
      </summary>
      <div className="border-t border-slate-800 p-3 space-y-2.5 text-xs">
        <div className="grid grid-cols-3 gap-2">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Hạn dùng (ngày, trống=∞)</label>
            <input
              type="number"
              min="1"
              placeholder="VD: 30"
              value={value.expiresDays}
              onChange={(e) => onChange({ ...value, expiresDays: e.target.value })}
              className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Dung lượng (GB, 0=∞)</label>
            <input
              type="number"
              min="0"
              step="0.5"
              value={value.bwLimitGB}
              onChange={(e) => onChange({ ...value, bwLimitGB: e.target.value })}
              className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Tốc độ (Mbps, 0=∞)</label>
            <input
              type="number"
              min="0"
              step="0.5"
              value={value.speedMbps}
              onChange={(e) => onChange({ ...value, speedMbps: e.target.value })}
              className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
            />
          </div>
        </div>
        <div>
          <div className="flex items-center justify-between mb-1">
            <label className="text-[11px] text-slate-400">Chế độ xác thực &amp; IP Whitelist</label>
            <button
              type="button"
              disabled={fetchingIP}
              onClick={() => void addMyIP()}
              className="text-[11px] text-emerald-300 hover:text-emerald-200 cursor-pointer"
            >
              {fetchingIP ? 'Đang lấy...' : '+ IP hiện tại của tôi'}
            </button>
          </div>
          <select
            value={value.authMode}
            onChange={(e) => onChange({ ...value, authMode: e.target.value })}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white mb-2"
          >
            <option value="userpass">User:Pass (mặc định)</option>
            <option value="whitelist_only">Chỉ IP Whitelist (không cần pass)</option>
            <option value="whitelist_and_pass">IP Whitelist VÀ User:Pass</option>
            <option value="whitelist_or_pass">IP Whitelist HOẶC User:Pass</option>
          </select>
          <textarea
            rows={2}
            placeholder="IP/CIDR cách nhau bằng dấu phẩy hoặc xuống dòng (vd: 203.0.113.10)"
            value={value.whitelistText}
            onChange={(e) => onChange({ ...value, whitelistText: e.target.value })}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 font-mono text-[11px] text-white"
          />
        </div>
      </div>
    </details>
  );
};
