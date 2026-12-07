import React from 'react';
import { CheckCircle2, AlertCircle, X } from 'lucide-react';

interface ToastProps {
  message: { type: 'ok' | 'err'; text: string } | null;
  onClose: () => void;
}

export const Toast: React.FC<ToastProps> = ({ message, onClose }) => {
  if (!message) return null;
  const isOk = message.type === 'ok';
  return (
    <div className="fixed bottom-5 right-5 z-50 max-w-md animate-[fadeIn_120ms_ease-out]">
      <div
        className={`flex items-start gap-2.5 rounded-xl border px-4 py-3 text-sm shadow-2xl backdrop-blur-md ${
          isOk
            ? 'border-emerald-500/50 bg-slate-900/95 text-emerald-200'
            : 'border-rose-500/50 bg-slate-900/95 text-rose-200'
        }`}
      >
        {isOk ? (
          <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
        ) : (
          <AlertCircle className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
        )}
        <span className="break-all leading-snug">{message.text}</span>
        <button
          onClick={onClose}
          className="ml-1 text-slate-400 hover:text-white shrink-0 cursor-pointer"
          aria-label="Đóng"
        >
          <X className="h-4 w-4" />
        </button>
      </div>
    </div>
  );
};
