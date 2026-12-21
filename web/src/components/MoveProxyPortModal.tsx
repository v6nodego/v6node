import { useState, type FormEvent } from 'react';
import { ArrowLeftRight } from 'lucide-react';
import { apiFetch } from '../api';
import type { HubMirrorProxy } from '../types';

export function MoveProxyPortButton({ proxy, online, onClick }: {
  proxy: HubMirrorProxy;
  online: boolean;
  onClick: () => void;
}) {
  if (!proxy.proxy_id) return null;
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={!online}
      title={online ? 'Đổi cổng' : 'Node đang offline'}
      aria-label="Đổi cổng"
      className="rounded border border-slate-700 bg-slate-900 p-1.5 text-sky-300 hover:bg-slate-800 disabled:opacity-40 cursor-pointer"
    >
      <ArrowLeftRight className="h-3.5 w-3.5" />
    </button>
  );
}

export function MoveProxyPortModal({ proxy, onClose, onMoved }: {
  proxy: HubMirrorProxy;
  onClose: () => void;
  onMoved: (port: number, syncPending: boolean) => void;
}) {
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [needsCheck, setNeedsCheck] = useState(false);
  const [error, setError] = useState('');
  const start = proxy.node_port_start;
  const end = start + proxy.node_max_proxies - 1;
  const port = Number(input);
  const valid = Number.isInteger(port) && port >= start && port <= end && port !== proxy.port;
  const root = `/api/v1/nodes/${encodeURIComponent(proxy.node_id)}`;

  async function checkCurrentPort() {
    try {
      const current = await apiFetch<{ port: number; sync_pending: boolean }>(
        `${root}/proxy-identities/${encodeURIComponent(proxy.proxy_id || '')}`
      );
      setNeedsCheck(false);
      if (current.port !== proxy.port) onMoved(current.port, current.sync_pending);
    } catch {
      setNeedsCheck(true);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!valid || busy || needsCheck) return;
    setBusy(true);
    setError('');
    try {
      const result = await apiFetch<{ proxy: { port: number }; sync_pending?: boolean }>(
        `${root}/proxies/${proxy.port}/move-port`,
        { method: 'POST', body: { new_port: port, proxy_id: proxy.proxy_id } },
      );
      onMoved(result.proxy.port, Boolean(result.sync_pending));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Chưa xác nhận được kết quả đổi cổng');
      await checkCurrentPort();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <form onSubmit={submit} role="dialog" aria-modal="true" aria-labelledby="move-proxy-port-title"
        className="w-full max-w-md space-y-4 rounded-2xl border border-slate-800 bg-slate-900 p-6">
        <h3 id="move-proxy-port-title" className="text-lg font-semibold text-white">Đổi cổng proxy</h3>
        <p className="text-sm text-slate-300">{proxy.node_name || proxy.node_id} · Cổng hiện tại {proxy.port}</p>
        <label className="block text-sm text-slate-300">
          Cổng mới ({start}–{end})
          <input autoFocus type="number" min={start} max={end} step={1} required value={input}
            disabled={busy || needsCheck} onChange={(event) => setInput(event.target.value)}
            className="mt-1 block w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white" />
        </label>
        <p className="text-xs text-amber-300">Các kết nối đang dùng cổng cũ sẽ bị ngắt. Client cần kết nối lại bằng cổng mới.</p>
        {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
        {needsCheck && <p className="text-sm text-slate-300">Kiểm tra lại cổng hiện tại trước khi gửi yêu cầu mới.</p>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} disabled={busy}
            className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 cursor-pointer">Đóng</button>
          {needsCheck ? (
            <button type="button" disabled={busy} onClick={async () => {
              setBusy(true);
              await checkCurrentPort();
              setBusy(false);
            }} className="rounded-lg bg-sky-700 px-4 py-2 text-sm text-white disabled:opacity-40 cursor-pointer">Kiểm tra lại</button>
          ) : (
            <button type="submit" disabled={!valid || busy}
              className="rounded-lg bg-sky-700 px-4 py-2 text-sm text-white disabled:opacity-40 cursor-pointer">
              {busy ? 'Đang xử lý…' : 'Đổi cổng'}
            </button>
          )}
        </div>
      </form>
    </div>
  );
}
