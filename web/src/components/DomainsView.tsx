import React, { useEffect, useState } from 'react';
import { Globe, Plus, Trash2 } from 'lucide-react';
import { apiFetch } from '../api';
import { HubDomain } from '../types';

export const DomainsView: React.FC = () => {
  const [domains, setDomains] = useState<HubDomain[]>([]);
  const [zoneName, setZoneName] = useState('');
  const [zoneId, setZoneId] = useState('');
  const [cfToken, setCfToken] = useState('');
  const [autoDDNS, setAutoDDNS] = useState(true);
  const [msg, setMsg] = useState('');

  const load = async () => {
    const list = await apiFetch<HubDomain[]>('/api/v1/domains');
    setDomains(list);
  };

  useEffect(() => {
    void load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    try {
      await apiFetch('/api/v1/domains', {
        method: 'POST',
        body: { zone_name: zoneName, zone_id: zoneId, cf_token: cfToken, auto_ddns: autoDDNS },
      });
      setZoneName('');
      setZoneId('');
      setCfToken('');
      setMsg('Đã lưu Cloudflare Zone (API Token đã được mã hóa AES-256-GCM tại Hub)');
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Lưu thất bại');
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Xóa Zone này khỏi Hub?')) return;
    await apiFetch(`/api/v1/domains/${id}`, { method: 'DELETE' });
    await load();
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Tên miền & Cloudflare Auto-DDNS</h2>
        <p className="text-sm text-slate-400">
          API Token Cloudflare lưu tập trung duy nhất tại Hub (mã hóa AES-256-GCM). Bản ghi DNS A tạo dạng Gray Cloud (TTL 60s), chống hijack qua đối chiếu CF-Connecting-IP.
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-200">
          {msg}
        </div>
      )}

      <form onSubmit={handleSave} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex items-center gap-2 font-semibold text-white text-sm">
          <Plus className="h-4 w-4 text-emerald-400" /> Thêm / Cập nhật Cloudflare Zone
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            placeholder="Tên miền (vd: proxy.domain.com)"
            value={zoneName}
            onChange={(e) => setZoneName(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            required
          />
          <input
            type="text"
            placeholder="Cloudflare Zone ID"
            value={zoneId}
            onChange={(e) => setZoneId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            required
          />
          <input
            type="password"
            placeholder="Cloudflare API Token (Zone:DNS:Edit)"
            value={cfToken}
            onChange={(e) => setCfToken(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            required
          />
        </div>
        <div className="flex items-center justify-between">
          <label className="inline-flex items-center gap-2 text-sm text-slate-300">
            <input type="checkbox" checked={autoDDNS} onChange={(e) => setAutoDDNS(e.target.checked)} />
            Tự động cập nhật DNS A khi VPS đổi IPv4 (xác thực 2 lần liên tiếp)
          </label>
          <button
            type="submit"
            className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-sm font-semibold text-white cursor-pointer"
          >
            Lưu Zone
          </button>
        </div>
      </form>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-950/60 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Zone Name</th>
              <th className="px-4 py-3">Zone ID</th>
              <th className="px-4 py-3">API Token</th>
              <th className="px-4 py-3">Auto-DDNS</th>
              <th className="px-4 py-3 text-right">Xóa</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {domains.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                  Chưa cấu hình Cloudflare Zone nào.
                </td>
              </tr>
            ) : (
              domains.map((d) => (
                <tr key={d.id}>
                  <td className="px-4 py-3 font-medium text-white flex items-center gap-2">
                    <Globe className="h-4 w-4 text-emerald-400" /> {d.zone_name}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">{d.zone_id}</td>
                  <td className="px-4 py-3 text-xs text-emerald-400">{d.has_token ? 'Đã mã hóa AES-GCM' : 'Chưa có'}</td>
                  <td className="px-4 py-3 text-xs">{d.auto_ddns ? 'Bật' : 'Tắt'}</td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => void handleDelete(d.id)}
                      className="rounded border border-slate-700 p-1.5 text-rose-400 hover:bg-slate-800 cursor-pointer"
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
    </div>
  );
};
