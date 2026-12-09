import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Clock, Loader2, StopCircle, X, XCircle } from 'lucide-react';
import { apiFetch } from '../api';
import type { HubJob } from '../types';

interface Props {
  nodeId?: string;
  fleetOnly?: boolean;
  kindFilter?: string;
  refreshSignal: number;
  onProgress?: () => void;
  onNotify?: (type: 'ok' | 'err', text: string) => void;
}

const JOB_KIND_LABELS: Record<string, string> = {
  relay_create: 'Tạo Relay Proxy hàng loạt',
  relay_rotate: 'Xoay Relay Proxy hàng loạt',
  relay_delete: 'Xóa Relay Proxy hàng loạt',
  ipv6_bulk_create: 'Tạo IPv6 Proxy hàng loạt',
  ipv6_rotate: 'Xoay IPv6 Proxy hàng loạt',
  ipv6_delete: 'Xóa IPv6 Proxy hàng loạt',
  vpn_delete: 'Xóa VPN Proxy hàng loạt',
  egress_mode_batch: 'Đổi chế độ IP hàng loạt',
  fleet_allocate: 'Cấp phát Fleet hàng loạt',
  exit_rolling_update: 'Cập nhật cuốn chiếu Windows Exit',
};

const ACTIVE_STATUSES = new Set(['queued', 'running']);

export const JobProgressBanner: React.FC<Props> = ({
  nodeId,
  fleetOnly = false,
  kindFilter,
  refreshSignal,
  onProgress,
  onNotify,
}) => {
  const [jobs, setJobs] = useState<HubJob[]>([]);
  const [dismissedIds, setDismissedIds] = useState<Record<string, boolean>>({});
  const [cancellingIds, setCancellingIds] = useState<Record<string, boolean>>({});

  const seenActiveRef = useRef<Set<string>>(new Set());
  const prevProgressRef = useRef<Map<string, { done: number; status: string }>>(new Map());
  const onProgressRef = useRef(onProgress);
  onProgressRef.current = onProgress;

  const pollTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  const clearTimer = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  const fetchJobs = useCallback(async () => {
    clearTimer();
    try {
      const qs = new URLSearchParams({ limit: '10' });
      if (nodeId) qs.set('node_id', nodeId);
      let list = await apiFetch<HubJob[]>(`/api/v1/jobs?${qs.toString()}`);
      if (!mountedRef.current) return;
      if (fleetOnly) {
        list = list.filter((j) => j.kind === 'fleet_allocate');
      } else if (kindFilter) {
        list = list.filter((j) => j.kind === kindFilter);
      }

      let shouldTriggerProgress = false;
      const nowMs = Date.now();
      const visible: HubJob[] = [];

      for (const j of list) {
        const isActive = ACTIVE_STATUSES.has(j.status);
        if (isActive) {
          seenActiveRef.current.add(j.id);
        }
        const prev = prevProgressRef.current.get(j.id);
        if (prev) {
          if (j.done > prev.done || (ACTIVE_STATUSES.has(prev.status) && !isActive)) {
            shouldTriggerProgress = true;
          }
        }
        prevProgressRef.current.set(j.id, { done: j.done, status: j.status });

        if (isActive) {
          visible.push(j);
        } else {
          const finMs = j.finished_at ? Date.parse(j.finished_at) : Date.parse(j.updated_at);
          const recentlyFinished = !Number.isNaN(finMs) && nowMs - finMs < 3 * 60 * 1000;
          if (seenActiveRef.current.has(j.id) || recentlyFinished) {
            visible.push(j);
          }
        }
      }

      setJobs(visible);
      if (shouldTriggerProgress && onProgressRef.current) {
        onProgressRef.current();
      }

      const hasActive = visible.some((j) => ACTIVE_STATUSES.has(j.status));
      if (hasActive && mountedRef.current) {
        pollTimerRef.current = window.setTimeout(() => {
          void fetchJobs();
        }, 1500);
      }
    } catch {
      // Ignore transient poll errors silently
    }
  }, [nodeId, fleetOnly, kindFilter]);

  useEffect(() => {
    mountedRef.current = true;
    void fetchJobs();
    return () => {
      mountedRef.current = false;
      clearTimer();
    };
  }, [fetchJobs, refreshSignal]);

  const handleCancel = async (job: HubJob) => {
    setCancellingIds((prev) => ({ ...prev, [job.id]: true }));
    try {
      await apiFetch(`/api/v1/jobs/${job.id}/cancel`, { method: 'POST' });
      onNotify?.('ok', `Đã gửi yêu cầu dừng tác vụ ${JOB_KIND_LABELS[job.kind] || job.kind}`);
      await fetchJobs();
    } catch (err) {
      onNotify?.('err', err instanceof Error ? err.message : 'Không thể hủy tác vụ');
    } finally {
      setCancellingIds((prev) => ({ ...prev, [job.id]: false }));
    }
  };

  const displayed = jobs.filter((j) => ACTIVE_STATUSES.has(j.status) || !dismissedIds[j.id]);
  if (displayed.length === 0) return null;

  return (
    <div className="space-y-2.5">
      {displayed.map((j) => {
        const isActive = ACTIVE_STATUSES.has(j.status);
        const pct = j.total > 0 ? Math.min(100, Math.round((j.done / j.total) * 100)) : isActive ? 10 : 100;
        const title = JOB_KIND_LABELS[j.kind] || j.kind;

        let borderCls = 'border-sky-500/35 bg-sky-500/10';
        let barCls = 'bg-sky-400';
        let badgeCls = 'bg-sky-500/20 text-sky-300 border-sky-500/30';
        let statusText = 'Đang xử lý';
        let Icon = Loader2;
        let iconCls = 'h-4 w-4 text-sky-400 animate-spin';

        if (j.status === 'queued') {
          borderCls = 'border-indigo-500/35 bg-indigo-500/10';
          barCls = 'bg-indigo-400';
          badgeCls = 'bg-indigo-500/20 text-indigo-300 border-indigo-500/30';
          statusText = 'Trong hàng đợi';
          Icon = Clock;
          iconCls = 'h-4 w-4 text-indigo-400';
        } else if (j.status === 'completed') {
          borderCls = 'border-emerald-500/35 bg-emerald-500/10';
          barCls = 'bg-emerald-400';
          badgeCls = 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30';
          statusText = 'Hoàn tất';
          Icon = CheckCircle2;
          iconCls = 'h-4 w-4 text-emerald-400';
        } else if (j.status === 'partial') {
          borderCls = 'border-amber-500/40 bg-amber-500/10';
          barCls = 'bg-amber-400';
          badgeCls = 'bg-amber-500/20 text-amber-300 border-amber-500/30';
          statusText = 'Hoàn tất một phần';
          Icon = AlertTriangle;
          iconCls = 'h-4 w-4 text-amber-400';
        } else if (j.status === 'failed' || j.status === 'cancelled') {
          borderCls = 'border-rose-500/40 bg-rose-500/10';
          barCls = 'bg-rose-400';
          badgeCls = 'bg-rose-500/20 text-rose-300 border-rose-500/30';
          statusText = j.status === 'cancelled' ? 'Đã hủy' : 'Thất bại';
          Icon = XCircle;
          iconCls = 'h-4 w-4 text-rose-400';
        }

        return (
          <div key={j.id} className={`rounded-xl border p-3.5 space-y-2 ${borderCls}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <Icon className={iconCls} />
                <span className="text-xs font-semibold text-white truncate">{title}</span>
                <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium ${badgeCls}`}>
                  {statusText}
                </span>
                <span className="text-[11px] font-mono text-slate-300">
                  {j.done}/{j.total} ({pct}%)
                </span>
                {j.failed > 0 && (
                  <span className="text-[11px] font-mono text-amber-300">
                    · {j.succeeded} OK / {j.failed} lỗi
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                {isActive ? (
                  <button
                    type="button"
                    disabled={!!cancellingIds[j.id]}
                    onClick={() => void handleCancel(j)}
                    className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 hover:bg-rose-500/25 disabled:opacity-50 px-2.5 py-1 text-[11px] font-medium text-rose-200 cursor-pointer"
                  >
                    <StopCircle className="h-3.5 w-3.5" />
                    {cancellingIds[j.id] ? 'Đang dừng...' : 'Hủy tác vụ'}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => setDismissedIds((prev) => ({ ...prev, [j.id]: true }))}
                    title="Đóng thông báo"
                    className="rounded-md p-1 text-slate-400 hover:bg-slate-800/70 hover:text-white cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>

            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-900/80">
              <div
                className={`h-full rounded-full transition-all duration-300 ${barCls}`}
                style={{ width: `${Math.max(pct, isActive ? 4 : 0)}%` }}
              />
            </div>

            {(j.message || j.last_error) && (
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                {j.message && <span className="text-slate-300">{j.message}</span>}
                {j.last_error && (
                  <span className="text-rose-300 font-mono truncate max-w-full" title={j.last_error}>
                    Lỗi: {j.last_error}
                  </span>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};
