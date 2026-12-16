import React, { useEffect, useRef, useState } from 'react';
import { Terminal, Pause, Play, Copy, Trash2, X, Search, RefreshCw } from 'lucide-react';
import { apiFetch } from '../api';
import { LiveLogEntry, LiveLogsResponse } from '../types';
import { copyTextSafe } from '../proxyFormat';

interface LiveLogModalProps {
  title: string;
  subtitle?: string;
  endpoint: string; // e.g. `/api/v1/nodes/${id}/live-logs` or `/api/v1/hub/live-logs`
  onClose: () => void;
}

const MAX_RENDER_LINES = 1500;

export const LiveLogModal: React.FC<LiveLogModalProps> = ({
  title,
  subtitle,
  endpoint,
  onClose,
}) => {
  const [entries, setEntries] = useState<LiveLogEntry[]>([]);
  const [level, setLevel] = useState<'ALL' | 'INFO' | 'WARN' | 'ERROR'>('ALL');
  const [query, setQuery] = useState('');
  const [paused, setPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [dropped, setDropped] = useState(0);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(true);

  const nextSeqRef = useRef<number>(0);
  const boxRef = useRef<HTMLDivElement | null>(null);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  const fetchMore = async (reset = false) => {
    try {
      const params = new URLSearchParams();
      if (!reset && nextSeqRef.current > 0) {
        params.set('since_seq', String(nextSeqRef.current));
      }
      params.set('limit', '300');
      const res = await apiFetch<LiveLogsResponse>(`${endpoint}?${params.toString()}`);
      setError('');
      setDropped(res.dropped || 0);
      if (res.next_seq > nextSeqRef.current) {
        nextSeqRef.current = res.next_seq;
      }
      if (reset) {
        setEntries((res.entries || []).slice(-MAX_RENDER_LINES));
      } else if (res.entries && res.entries.length > 0) {
        setEntries((prev) => {
          const merged = [...prev, ...res.entries];
          return merged.length > MAX_RENDER_LINES ? merged.slice(-MAX_RENDER_LINES) : merged;
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Không thể đọc log trực tiếp');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    nextSeqRef.current = 0;
    setEntries([]);
    setLoading(true);
    void fetchMore(true);

    const timer = window.setInterval(() => {
      if (!pausedRef.current) {
        void fetchMore(false);
      }
    }, 2000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [endpoint]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const filtered = entries.filter((e) => {
    if (level !== 'ALL') {
      const lv = (e.level || 'INFO').toUpperCase();
      if (level === 'WARN' && lv !== 'WARN' && lv !== 'WARNING' && lv !== 'ERROR') return false;
      if (level === 'ERROR' && lv !== 'ERROR') return false;
      if (level === 'INFO' && lv !== 'INFO' && lv !== 'WARN' && lv !== 'WARNING' && lv !== 'ERROR') return false;
    }
    if (query.trim() !== '') {
      const q = query.trim().toLowerCase();
      return (e.line || e.msg || '').toLowerCase().includes(q);
    }
    return true;
  });

  useEffect(() => {
    if (autoScroll && !paused && boxRef.current) {
      boxRef.current.scrollTop = boxRef.current.scrollHeight;
    }
  }, [filtered.length, autoScroll, paused]);

  const handleCopy = async () => {
    const text = filtered.map((e) => e.line || `${e.time} [${e.level}] ${e.msg}`).join('\n');
    if (await copyTextSafe(text)) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  const levelColor = (lv: string) => {
    const u = (lv || '').toUpperCase();
    if (u === 'ERROR') return 'text-rose-400';
    if (u === 'WARN' || u === 'WARNING') return 'text-amber-300';
    if (u === 'DEBUG') return 'text-slate-500';
    return 'text-emerald-400';
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="flex h-[82vh] w-full max-w-5xl flex-col rounded-2xl border border-slate-700 bg-slate-950 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/90 px-4 py-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <Terminal className="h-5 w-5 text-emerald-400 shrink-0" />
            <div className="min-w-0">
              <h3 className="text-sm font-bold text-white truncate">{title}</h3>
              {subtitle && <p className="text-[11px] text-slate-400 truncate">{subtitle}</p>}
            </div>
            <span
              className={`ml-1 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                paused
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${paused ? 'bg-amber-400' : 'bg-emerald-400 animate-pulse'}`} />
              {paused ? 'Tạm dừng' : 'Trực tiếp (2s)'}
            </span>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setPaused((v) => !v)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-2.5 py-1.5 text-xs text-slate-200 cursor-pointer"
            >
              {paused ? <Play className="h-3.5 w-3.5 text-emerald-400" /> : <Pause className="h-3.5 w-3.5 text-amber-300" />}
              {paused ? 'Tiếp tục' : 'Tạm dừng'}
            </button>
            <button
              type="button"
              onClick={() => {
                nextSeqRef.current = 0;
                void fetchMore(true);
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-2.5 py-1.5 text-xs text-slate-200 cursor-pointer"
              title="Tải lại toàn bộ bộ đệm log"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-2.5 py-1.5 text-xs text-slate-200 cursor-pointer"
            >
              <Copy className="h-3.5 w-3.5" />
              {copied ? 'Đã copy!' : 'Copy'}
            </button>
            <button
              type="button"
              onClick={() => setEntries([])}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-2.5 py-1.5 text-xs text-slate-200 cursor-pointer"
              title="Xóa màn hình (không xóa bộ đệm trên Node)"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 p-1.5 text-slate-300 cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Filter bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 bg-slate-900/50 px-4 py-2">
          <div className="flex items-center gap-1">
            {(['ALL', 'INFO', 'WARN', 'ERROR'] as const).map((lv) => (
              <button
                key={lv}
                type="button"
                onClick={() => setLevel(lv)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-semibold cursor-pointer ${
                  level === lv
                    ? 'bg-emerald-600 text-white'
                    : 'bg-slate-800/80 text-slate-400 hover:text-white'
                }`}
              >
                {lv === 'ALL' ? 'Tất cả' : lv}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                placeholder="Lọc từ khóa (port, IP, lỗi...)"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="w-56 rounded-lg border border-slate-700 bg-slate-950 pl-8 pr-2.5 py-1 text-xs text-white placeholder-slate-500"
              />
            </div>
            <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-400 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={autoScroll}
                onChange={(e) => setAutoScroll(e.target.checked)}
                className="accent-emerald-500"
              />
              Tự cuộn cuối
            </label>
          </div>
        </div>

        {/* Log viewport */}
        {error && (
          <div className="border-b border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
        <div
          ref={boxRef}
          className="flex-1 overflow-y-auto bg-[#070b14] p-3 font-mono text-[11px] leading-relaxed text-slate-200 space-y-0.5"
        >
          {loading && entries.length === 0 ? (
            <div className="py-12 text-center text-slate-500">Đang tải nhật ký từ bộ đệm...</div>
          ) : filtered.length === 0 ? (
            <div className="py-12 text-center text-slate-500">Chưa có dòng log nào phù hợp bộ lọc.</div>
          ) : (
            filtered.map((e) => (
              <div key={e.seq} className="flex gap-2 hover:bg-slate-900/70 rounded px-1.5 py-0.5 break-all">
                <span className="shrink-0 text-slate-600 select-none">#{e.seq}</span>
                <span className={`shrink-0 font-bold w-11 ${levelColor(e.level)}`}>{(e.level || 'INFO').toUpperCase()}</span>
                <span className="text-slate-200 whitespace-pre-wrap">{e.line || e.msg}</span>
              </div>
            ))
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-800 bg-slate-900/80 px-4 py-2 text-[11px] text-slate-400">
          <span>
            Hiển thị <strong className="text-slate-200">{filtered.length}</strong> / {entries.length} dòng
            {dropped > 0 ? ` · đã xoay vòng ${dropped} dòng cũ` : ''}
          </span>
          <span className="text-slate-500">Tự động ẩn mật khẩu &amp; token (Zero-Secret Redaction)</span>
        </div>
      </div>
    </div>
  );
};
