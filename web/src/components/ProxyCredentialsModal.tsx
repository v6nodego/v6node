import React, { useEffect, useState } from 'react';
import { KeyRound, Eye, EyeOff, RefreshCw, X, Check, Circle } from 'lucide-react';
import { apiFetch } from '../api';
import {
  MIN_PROXY_PASSWORD_LEN,
  checkProxyPassword,
  generateStrongPassword,
  validateProxyUsername,
} from '../proxyCredentials';
import { HubMirrorProxy } from '../types';

interface Props {
  proxy: HubMirrorProxy;
  ownerNodeId: string;
  onClose: () => void;
  onSaved: (text: string) => void;
}

export const ProxyCredentialsModal: React.FC<Props> = ({
  proxy,
  ownerNodeId,
  onClose,
  onSaved,
}) => {
  const [username, setUsername] = useState(proxy.username || '');
  const [password, setPassword] = useState(proxy.password || '');
  const [showPass, setShowPass] = useState(true);
  const [saving, setSaving] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !saving) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose, saving]);

  const userErr = validateProxyUsername(username);
  const passCheck = checkProxyPassword(password);
  const canSubmit = !saving && !userErr && passCheck.ok;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (userErr) {
      setErrMsg(userErr);
      return;
    }
    if (!passCheck.ok) {
      setErrMsg(passCheck.error || 'Mật khẩu không hợp lệ');
      return;
    }
    setSaving(true);
    setErrMsg('');
    try {
      await apiFetch(`/api/v1/nodes/${ownerNodeId}/proxies/${proxy.port}`, {
        method: 'PATCH',
        body: {
          username: username.trim(),
          password,
        },
      });
      onSaved(`Đã đổi tài khoản & mật khẩu cho port ${proxy.port}!`);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Đổi tài khoản thất bại');
    } finally {
      setSaving(false);
    }
  };

  const RuleRow: React.FC<{ ok: boolean; label: string }> = ({ ok, label }) => (
    <div className={`flex items-center gap-1.5 text-[11px] ${ok ? 'text-emerald-300' : 'text-slate-400'}`}>
      {ok ? (
        <Check className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
      ) : (
        <Circle className="h-3 w-3 text-slate-600 shrink-0" />
      )}
      <span>{label}</span>
    </div>
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget && !saving) onClose();
      }}
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <div className="mt-0.5 rounded-xl bg-sky-500/15 border border-sky-500/30 p-2 text-sky-300">
              <KeyRound className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">
                Đổi tài khoản Proxy · Port {proxy.port}
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Cập nhật trực tiếp không gián đoạn IP / Geo / tunnel hiện tại và giữ nguyên Quick Rotate Link.
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={saving}
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Tên đăng nhập (Username)
            </label>
            <input
              type="text"
              autoFocus
              value={username}
              onChange={(e) => {
                setUsername(e.target.value);
                setErrMsg('');
              }}
              placeholder="vd: khach01"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white focus:border-sky-500 focus:outline-none"
            />
            {userErr && username.length > 0 && (
              <div className="mt-1 text-[11px] text-rose-400">{userErr}</div>
            )}
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-xs font-medium text-slate-300">
                Mật khẩu mới (Password)
              </label>
              <button
                type="button"
                onClick={() => {
                  setPassword(generateStrongPassword(12));
                  setShowPass(true);
                  setErrMsg('');
                }}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-300 hover:text-sky-200 cursor-pointer"
              >
                <RefreshCw className="h-3 w-3" />
                Tạo mật khẩu mạnh
              </button>
            </div>
            <div className="relative">
              <input
                type={showPass ? 'text' : 'password'}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setErrMsg('');
                }}
                placeholder={`Tối thiểu ${MIN_PROXY_PASSWORD_LEN} ký tự (Hoa, thường, số)`}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-3 pr-10 py-2 font-mono text-sm text-white focus:border-sky-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPass((v) => !v)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                title={showPass ? 'Ẩn mật khẩu' : 'Hiện mật khẩu'}
              >
                {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>

            <div className="mt-2.5 rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 grid grid-cols-1 sm:grid-cols-2 gap-1.5">
              <RuleRow ok={passCheck.minLen} label={`Tối thiểu ${MIN_PROXY_PASSWORD_LEN} ký tự`} />
              <RuleRow ok={passCheck.hasUpper} label="Có chữ viết hoa (A-Z)" />
              <RuleRow ok={passCheck.hasLower} label="Có chữ viết thường (a-z)" />
              <RuleRow ok={passCheck.hasDigit} label="Có chữ số (0-9)" />
              <RuleRow ok={passCheck.noSpace} label="Không khoảng trắng" />
            </div>
          </div>

          {errMsg && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {errMsg}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={saving}
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Hủy
            </button>
            <button
              type="submit"
              disabled={!canSubmit}
              className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer disabled:cursor-not-allowed"
            >
              {saving ? 'Đang lưu...' : 'Lưu tài khoản'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
