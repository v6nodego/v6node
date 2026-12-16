import React, { useEffect, useState } from 'react';
import { Key, Database, Save, Trash2, Copy, Terminal, Download, RefreshCw, Shield, Cloud, ChevronDown, ChevronRight } from 'lucide-react';
import { apiFetch } from '../api';
import { BackupStatusResponse, HubAPIKey } from '../types';
import { LiveLogModal } from './LiveLogModal';
import { formatBytesCompact } from './ProxyQuotaModal';

export const SettingsView: React.FC = () => {
  const [apiURL, setApiURL] = useState('');
  const [uiURL, setUiURL] = useState('');
  const [tgToken, setTgToken] = useState('');
  const [tgChat, setTgChat] = useState('');
  const [tgHasToken, setTgHasToken] = useState(false);
  const [autoUpdWinExit, setAutoUpdWinExit] = useState(false);
  const [autoUpdIdleOnly, setAutoUpdIdleOnly] = useState(true);
  const [hubVersion, setHubVersion] = useState('');

  // Password change
  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');

  // API Keys
  const [keys, setKeys] = useState<HubAPIKey[]>([]);
  const [keyName, setKeyName] = useState('');
  const [keyScopes, setKeyScopes] = useState<string[]>(['operator']);
  const [keyTags, setKeyTags] = useState('');
  const [createdSecret, setCreatedSecret] = useState('');

  // Auto-Backup (Plan 013)
  const [backupStatus, setBackupStatus] = useState<BackupStatusResponse | null>(null);
  const [bakEnabled, setBakEnabled] = useState(false);
  const [bakIntervalHrs, setBakIntervalHrs] = useState(24);
  const [bakRetention, setBakRetention] = useState(7);
  const [bakTelegram, setBakTelegram] = useState(false);
  const [bakEncryptExt, setBakEncryptExt] = useState(true);
  const [bakS3Open, setBakS3Open] = useState(false);
  const [bakS3Enabled, setBakS3Enabled] = useState(false);
  const [bakS3Endpoint, setBakS3Endpoint] = useState('');
  const [bakS3Bucket, setBakS3Bucket] = useState('');
  const [bakS3Region, setBakS3Region] = useState('auto');
  const [bakS3Prefix, setBakS3Prefix] = useState('');
  const [bakS3AccessKey, setBakS3AccessKey] = useState('');
  const [bakS3SecretKey, setBakS3SecretKey] = useState('');
  const [bakBusy, setBakBusy] = useState(false);

  // Hub Live Log Viewer
  const [showHubLogs, setShowHubLogs] = useState(false);

  const [msg, setMsg] = useState('');

  const load = async () => {
    const [st, ks, bak] = await Promise.all([
      apiFetch<{
        public_api_url: string;
        public_ui_url: string;
        telegram_chat_id: string;
        telegram_has_token: boolean;
        auto_update_windows_exit?: boolean;
        auto_update_idle_only?: boolean;
        hub_version?: string;
      }>('/api/v1/settings'),
      apiFetch<HubAPIKey[]>('/api/v1/api-keys'),
      apiFetch<BackupStatusResponse>('/api/v1/backups'),
    ]);
    setApiURL(st.public_api_url || '');
    setUiURL(st.public_ui_url || '');
    setTgChat(st.telegram_chat_id || '');
    setTgHasToken(st.telegram_has_token);
    setAutoUpdWinExit(!!st.auto_update_windows_exit);
    setAutoUpdIdleOnly(st.auto_update_idle_only !== false);
    setHubVersion(st.hub_version || '');
    setKeys(ks);
    setBackupStatus(bak);
    if (bak?.settings) {
      setBakEnabled(!!bak.settings.backup_enabled);
      setBakIntervalHrs(bak.settings.backup_interval_hours || 24);
      setBakRetention(bak.settings.backup_retention_count || 7);
      setBakTelegram(!!bak.settings.backup_send_telegram);
      setBakEncryptExt(bak.settings.backup_encrypt_external !== false);
      setBakS3Enabled(!!bak.settings.backup_s3_enabled);
      setBakS3Endpoint(bak.settings.backup_s3_endpoint || '');
      setBakS3Bucket(bak.settings.backup_s3_bucket || '');
      setBakS3Region(bak.settings.backup_s3_region || 'auto');
      setBakS3Prefix(bak.settings.backup_s3_prefix || '');
      if (bak.settings.backup_s3_enabled) {
        setBakS3Open(true);
      }
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    try {
      await apiFetch('/api/v1/settings', {
        method: 'PUT',
        body: {
          public_api_url: apiURL,
          public_ui_url: uiURL,
          telegram_bot_token: tgToken || undefined,
          telegram_chat_id: tgChat,
          auto_update_windows_exit: autoUpdWinExit,
          auto_update_idle_only: autoUpdIdleOnly,
        },
      });
      setTgToken('');
      setMsg('Đã lưu cấu hình Hub!');
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Lưu thất bại');
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/api/v1/auth/password', {
        method: 'POST',
        body: { current_password: curPass, new_password: newPass },
      });
      setCurPass('');
      setNewPass('');
      setMsg('Đổi mật khẩu admin thành công!');
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Đổi mật khẩu thất bại');
    }
  };

  const toggleScope = (sc: string) => {
    setKeyScopes((prev) => (prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc]));
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatedSecret('');
    try {
      const res = await apiFetch<{ secret: string }>('/api/v1/api-keys', {
        method: 'POST',
        body: {
          name: keyName,
          scopes: keyScopes,
          tags: keyTags.split(',').map((s) => s.trim()).filter(Boolean),
        },
      });
      setCreatedSecret(res.secret);
      setKeyName('');
      setKeyTags('');
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Tạo API key thất bại');
    }
  };

  const handleDeleteKey = async (id: string) => {
    if (!confirm('Thu hồi API Key này?')) return;
    await apiFetch(`/api/v1/api-keys/${id}`, { method: 'DELETE' });
    await load();
  };

  const handleBackup = async () => {
    setBakBusy(true);
    setMsg('');
    try {
      const res = await apiFetch<BackupStatusResponse>('/api/v1/backups/run', { method: 'POST' });
      setBackupStatus(res);
      if (res.last_status === 'partial') {
        setMsg(`Backup cục bộ đã lưu (${res.last_file}), nhưng đẩy ra ngoài có lỗi: ${res.last_error}`);
      } else {
        setMsg(`Đã tạo bản sao lưu ${res.last_file} (${formatBytesCompact(res.last_size)}) thành công!`);
      }
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Backup thất bại');
    } finally {
      setBakBusy(false);
    }
  };

  const handleSaveBackupSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setBakBusy(true);
    setMsg('');
    try {
      await apiFetch('/api/v1/settings', {
        method: 'PUT',
        body: {
          backup_enabled: bakEnabled,
          backup_interval_hours: Number(bakIntervalHrs) || 24,
          backup_retention_count: Number(bakRetention) || 7,
          backup_send_telegram: bakTelegram,
          backup_encrypt_external: bakEncryptExt,
          backup_s3_enabled: bakS3Enabled,
          backup_s3_endpoint: bakS3Endpoint,
          backup_s3_bucket: bakS3Bucket,
          backup_s3_region: bakS3Region,
          backup_s3_prefix: bakS3Prefix,
          backup_s3_access_key: bakS3AccessKey || undefined,
          backup_s3_secret_key: bakS3SecretKey || undefined,
        },
      });
      setBakS3AccessKey('');
      setBakS3SecretKey('');
      setMsg('Đã lưu cấu hình Auto-Backup định kỳ!');
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Lưu cấu hình Backup thất bại');
    } finally {
      setBakBusy(false);
    }
  };

  const handleDeleteBackup = async (filename: string) => {
    if (!confirm(`Xóa bản sao lưu ${filename}?`)) return;
    try {
      await apiFetch(`/api/v1/backups/${encodeURIComponent(filename)}`, { method: 'DELETE' });
      setMsg(`Đã xóa bản sao lưu ${filename}`);
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Xóa backup thất bại');
    }
  };

  const exampleBase = apiURL || 'https://api.domain.com';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-white">Cài đặt, Auto-Backup &amp; API Keys</h2>
          <p className="text-sm text-slate-400">Quản lý URL Cloudflare Tunnel, Telegram Bot, Sao lưu mã hóa định kỳ, Live Log Hub và Scoped API Keys</p>
        </div>
        <button
          type="button"
          onClick={() => setShowHubLogs(true)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3.5 py-2 text-xs font-medium text-emerald-300 cursor-pointer"
        >
          <Terminal className="h-4 w-4" /> Xem Log Hub (Live)
        </button>
      </div>

      {msg && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-200">
          {msg}
        </div>
      )}

      {/* Hub Settings + Telegram */}
      <form onSubmit={handleSaveSettings} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <h3 className="font-semibold text-white text-sm">Cấu hình chung & Telegram Bot (duy nhất tại Hub)</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Public API URL (Agent WSS + External API + Rotate Link)</label>
            <input
              type="text"
              placeholder="https://api.domain.com"
              value={apiURL}
              onChange={(e) => setApiURL(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Public Web UI URL (bật Cloudflare Access)</label>
            <input
              type="text"
              placeholder="https://hub.domain.com"
              value={uiURL}
              onChange={(e) => setUiURL(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">
              Telegram Bot Token {tgHasToken && <span className="text-emerald-400">(đã lưu mã hóa)</span>}
            </label>
            <input
              type="password"
              placeholder="Nhập mới để thay đổi..."
              value={tgToken}
              onChange={(e) => setTgToken(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Telegram Chat ID</label>
            <input
              type="text"
              placeholder="-100123456789"
              value={tgChat}
              onChange={(e) => setTgChat(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-amber-300">
              Tự động cập nhật Windows NAT Exit {hubVersion ? `(Hub v${hubVersion})` : ''}
            </span>
            <span className="text-[10px] text-slate-500">0-UAC · tải từ cache Hub qua tunnel · tự rollback</span>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={autoUpdWinExit}
              onChange={(e) => setAutoUpdWinExit(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 accent-emerald-500"
            />
            Bật tự động cập nhật cho các máy Windows NAT Exit khi có phiên bản mới trên Hub (kiểm tra mỗi 6 giờ kèm random jitter)
          </label>
          <label
            className={`flex items-center gap-2 text-xs pl-5 cursor-pointer ${
              autoUpdWinExit ? 'text-slate-300' : 'text-slate-500'
            }`}
          >
            <input
              type="checkbox"
              disabled={!autoUpdWinExit}
              checked={autoUpdIdleOnly}
              onChange={(e) => setAutoUpdIdleOnly(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 accent-emerald-500 disabled:opacity-40"
            />
            Chỉ tự cập nhật khi máy đang rảnh (0 kết nối proxy đang hoạt động — nếu bận sẽ tự hoãn 15 phút)
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2">
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Save className="h-4 w-4" /> Lưu cài đặt
          </button>
        </div>
      </form>

      {/* Scheduled Encrypted Auto-Backup (Plan 013) */}
      <form onSubmit={handleSaveBackupSettings} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Database className="h-4 w-4 text-sky-400" />
            <h3 className="font-semibold text-white text-sm">Sao lưu tự động định kỳ (Hot VACUUM INTO · Gzip · AES-256-GCM)</h3>
          </div>
          {backupStatus?.last_status && (
            <span
              className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium border ${
                backupStatus.last_status === 'ok'
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : backupStatus.last_status === 'partial'
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                  : 'bg-rose-500/15 border-rose-500/40 text-rose-300'
              }`}
            >
              Lần gần nhất: {backupStatus.last_status.toUpperCase()}
              {backupStatus.last_run_at ? ` · ${new Date(backupStatus.last_run_at).toLocaleString()}` : ''}
            </span>
          )}
        </div>

        {backupStatus?.last_error && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            Cảnh báo lần backup gần nhất: {backupStatus.last_error}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <label className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={bakEnabled}
              onChange={(e) => setBakEnabled(e.target.checked)}
              className="accent-emerald-500"
            />
            Bật lịch sao lưu tự động
          </label>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Chu kỳ sao lưu (giờ)</label>
            <input
              type="number"
              min={1}
              max={720}
              value={bakIntervalHrs}
              onChange={(e) => setBakIntervalHrs(Number(e.target.value))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Giữ tối đa trên ổ đĩa (bản)</label>
            <input
              type="number"
              min={1}
              max={100}
              value={bakRetention}
              onChange={(e) => setBakRetention(Number(e.target.value))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
            />
          </div>
        </div>

        <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3.5 text-xs">
          <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={bakEncryptExt}
              onChange={(e) => setBakEncryptExt(e.target.checked)}
              className="accent-emerald-500"
            />
            <Shield className="h-3.5 w-3.5 text-emerald-400" />
            Mã hóa AES-256-GCM (.db.gz.enc) trước khi gửi ra Telegram / S3 (khuyến nghị)
          </label>
          <p className="pl-6 text-[11px] text-slate-500">
            Giải mã khi khôi phục bằng lệnh: <code className="text-slate-300">v6node-hub decrypt-backup -in file.db.gz.enc -master-key /etc/v6node-hub/master.key</code>
          </p>
          <label className="flex items-center gap-2 text-slate-200 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={bakTelegram}
              onChange={(e) => setBakTelegram(e.target.checked)}
              className="accent-emerald-500"
            />
            Tự động gửi file backup tới Telegram Bot (tối đa 45 MiB · dùng Bot Token &amp; Chat ID cấu hình phía trên)
          </label>
        </div>

        {/* Collapsible S3 / Cloudflare R2 section */}
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 overflow-hidden">
          <button
            type="button"
            onClick={() => setBakS3Open((v) => !v)}
            className="flex w-full items-center justify-between px-3.5 py-2.5 text-xs font-medium text-slate-200 hover:bg-slate-900/70 cursor-pointer"
          >
            <span className="inline-flex items-center gap-2">
              {bakS3Open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
              <Cloud className="h-3.5 w-3.5 text-sky-400" />
              Đẩy bản sao lưu lên S3 / Cloudflare R2 / MinIO (AWS SigV4)
            </span>
            <span className={`text-[10px] ${bakS3Enabled ? 'text-emerald-400' : 'text-slate-500'}`}>
              {bakS3Enabled ? 'ĐANG BẬT' : 'Tùy chọn'}
            </span>
          </button>
          {bakS3Open && (
            <div className="border-t border-slate-800 p-3.5 space-y-3">
              <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={bakS3Enabled}
                  onChange={(e) => setBakS3Enabled(e.target.checked)}
                  className="accent-emerald-500"
                />
                Bật upload S3 / Cloudflare R2
              </label>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">S3 Endpoint (HTTPS)</label>
                  <input
                    type="text"
                    placeholder="https://<account>.r2.cloudflarestorage.com"
                    value={bakS3Endpoint}
                    onChange={(e) => setBakS3Endpoint(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Bucket</label>
                  <input
                    type="text"
                    placeholder="v6node-backups"
                    value={bakS3Bucket}
                    onChange={(e) => setBakS3Bucket(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Region (R2 dùng auto)</label>
                  <input
                    type="text"
                    placeholder="auto"
                    value={bakS3Region}
                    onChange={(e) => setBakS3Region(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Prefix thư mục (tùy chọn)</label>
                  <input
                    type="text"
                    placeholder="hub-prod/"
                    value={bakS3Prefix}
                    onChange={(e) => setBakS3Prefix(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Access Key ID {backupStatus?.settings.backup_s3_has_access_key && <span className="text-emerald-400">(đã lưu mã hóa)</span>}
                  </label>
                  <input
                    type="password"
                    placeholder="Nhập mới để thay đổi..."
                    value={bakS3AccessKey}
                    onChange={(e) => setBakS3AccessKey(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Secret Access Key {backupStatus?.settings.backup_s3_has_secret_key && <span className="text-emerald-400">(đã lưu mã hóa)</span>}
                  </label>
                  <input
                    type="password"
                    placeholder="Nhập mới để thay đổi..."
                    value={bakS3SecretKey}
                    onChange={(e) => setBakS3SecretKey(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                  />
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            disabled={bakBusy}
            onClick={() => void handleBackup()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 px-3.5 py-2 text-xs font-medium text-sky-300 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${bakBusy ? 'animate-spin' : ''}`} />
            {bakBusy ? 'Đang sao lưu...' : 'Backup ngay'}
          </button>
          <button
            type="submit"
            disabled={bakBusy}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50 cursor-pointer"
          >
            <Save className="h-4 w-4" /> Lưu cấu hình Backup
          </button>
        </div>

        {/* Local Backup Archive List */}
        {backupStatus && backupStatus.files && backupStatus.files.length > 0 && (
          <div className="pt-2 border-t border-slate-800">
            <div className="text-xs font-medium text-slate-300 mb-2">
              Các bản sao lưu cục bộ ({backupStatus.files.length})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-1.5">Tên file</th>
                    <th className="py-1.5">Kích thước</th>
                    <th className="py-1.5">Thời gian</th>
                    <th className="py-1.5 text-right">Thao tác</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {backupStatus.files.map((f) => (
                    <tr key={f.filename}>
                      <td className="py-2 font-mono text-slate-200">{f.filename}</td>
                      <td className="py-2 text-slate-400">{formatBytesCompact(f.size_bytes)}</td>
                      <td className="py-2 text-slate-400">{new Date(f.created_at).toLocaleString()}</td>
                      <td className="py-2 text-right space-x-1.5">
                        <a
                          href={`/api/v1/backups/${encodeURIComponent(f.filename)}`}
                          download={f.filename}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 hover:bg-slate-800 px-2 py-1 text-[11px] text-sky-300"
                        >
                          <Download className="h-3 w-3" /> Tải
                        </a>
                        <button
                          type="button"
                          onClick={() => void handleDeleteBackup(f.filename)}
                          className="inline-flex items-center rounded border border-slate-700 bg-slate-950 hover:bg-slate-800 p-1 text-rose-400 cursor-pointer"
                          title="Xóa file backup"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </form>

      {/* Change Admin Password */}
      <form onSubmit={handleChangePassword} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h3 className="font-semibold text-white text-sm">Đổi mật khẩu quản trị</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="password"
            placeholder="Mật khẩu hiện tại"
            value={curPass}
            onChange={(e) => setCurPass(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            required
          />
          <input
            type="password"
            placeholder="Mật khẩu mới (tối thiểu 8 ký tự)"
            value={newPass}
            onChange={(e) => setNewPass(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            required
          />
          <button
            type="submit"
            className="rounded-lg bg-slate-800 hover:bg-slate-700 px-4 py-2 text-sm font-medium text-white cursor-pointer"
          >
            Cập nhật mật khẩu
          </button>
        </div>
      </form>

      {/* Scoped API Keys */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex items-center gap-2 font-semibold text-white text-sm">
          <Key className="h-4 w-4 text-emerald-400" /> Scoped API Keys (SHA-256)
        </div>
        <form onSubmit={handleCreateKey} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input
              type="text"
              placeholder="Tên API Key (vd: billing-bot)"
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              required
            />
            <input
              type="text"
              placeholder="Giới hạn Node Tags (tùy chọn, vd: sg,prod)"
              value={keyTags}
              onChange={(e) => setKeyTags(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-4 text-xs text-slate-300">
              {['readonly', 'operator', 'admin', 'secrets:read'].map((sc) => (
                <label key={sc} className="inline-flex items-center gap-1.5">
                  <input type="checkbox" checked={keyScopes.includes(sc)} onChange={() => toggleScope(sc)} />
                  <span className="font-mono">{sc}</span>
                </label>
              ))}
            </div>
            <button
              type="submit"
              className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
            >
              Tạo API Key
            </button>
          </div>
        </form>

        {createdSecret && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-1.5">
            <div className="text-xs font-semibold text-amber-300">Lưu lại API Key ngay (chỉ hiển thị 1 lần duy nhất):</div>
            <div className="flex items-center gap-2">
              <code className="flex-1 rounded bg-slate-950 px-3 py-1.5 text-xs text-emerald-300 break-all">{createdSecret}</code>
              <button
                onClick={() => void navigator.clipboard.writeText(createdSecret)}
                className="rounded border border-slate-700 p-1.5 text-slate-200 cursor-pointer"
              >
                <Copy className="h-4 w-4" />
              </button>
            </div>
          </div>
        )}

        <table className="w-full text-left text-xs">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2">Tên</th>
              <th className="py-2">Prefix</th>
              <th className="py-2">Scopes</th>
              <th className="py-2">Tags</th>
              <th className="py-2 text-right">Thu hồi</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {keys.map((k) => (
              <tr key={k.id}>
                <td className="py-2.5 text-white font-medium">{k.name}</td>
                <td className="py-2.5 font-mono text-slate-400">{k.prefix}…</td>
                <td className="py-2.5 font-mono text-sky-300">{k.scopes.join(', ')}</td>
                <td className="py-2.5 text-slate-400">{k.tags?.length ? k.tags.join(', ') : 'Tất cả'}</td>
                <td className="py-2.5 text-right">
                  <button
                    onClick={() => void handleDeleteKey(k.id)}
                    className="rounded border border-slate-700 p-1 text-rose-400 hover:bg-slate-800 cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* REST API & curl Cheat Sheet */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <div className="flex items-center gap-2 font-semibold text-white text-sm">
          <Terminal className="h-4 w-4 text-sky-400" /> Tài liệu REST API & Ví dụ curl
        </div>
        <pre className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs text-slate-200 overflow-x-auto leading-relaxed">
{`# 1. Cấp phát tự động 5 proxy trên các VPS gắn tag "sg" (yêu cầu scope operator)
curl -X POST ${exampleBase}/api/v1/fleet/allocate \\
  -H "Authorization: Bearer v6k_YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"count":5,"tags":["sg"],"protocol":"mixed","username_prefix":"cust","random_password":true}'

# 2. Xoay IPv6 tức thì (<5ms) cho 1 hoặc nhiều port trên node
curl -X POST ${exampleBase}/api/v1/nodes/<NODE_ID>/proxies/rotate \\
  -H "Authorization: Bearer v6k_YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"ports":[60001,60002],"force":false}'

# 3. Export danh sách proxy theo Subdomain FQDN (yêu cầu scope secrets:read)
curl -H "Authorization: Bearer v6k_YOUR_KEY" \\
  "${exampleBase}/api/v1/fleet/export?host_mode=fqdn&format=user:pass@host:port"

# 4. Quick Rotate Link (không cần API key, có cooldown 15s, chống bot preview)
curl -X POST ${exampleBase}/api/v1/r/<128_BIT_TOKEN>`}
        </pre>
      </div>
      {showHubLogs && (
        <LiveLogModal
          title="Nhật ký Central Hub (Live)"
          subtitle="Bộ đệm vòng bộ nhớ (1000 dòng gần nhất · tự động che secret/token)"
          endpoint="/api/v1/hub/live-logs"
          onClose={() => setShowHubLogs(false)}
        />
      )}
    </div>
  );
};
