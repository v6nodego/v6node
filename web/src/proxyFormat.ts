import { HubMirrorProxy } from './types';

export type ProxyCopyFormat =
  | 'host:port:user:pass'
  | 'user:pass@host:port'
  | 'url'
  | 'host:port';

export type ProxyHostMode = 'ipv4' | 'fqdn';

const FORMAT_KEY = 'v6node_copy_format';
const HOST_KEY = 'v6node_copy_host_mode';

export const COPY_FORMAT_OPTIONS: { value: ProxyCopyFormat; label: string; domainLabel: string }[] = [
  { value: 'host:port:user:pass', label: 'ip:port:user:pass', domainLabel: 'domain:port:user:pass' },
  { value: 'user:pass@host:port', label: 'user:pass@ip:port', domainLabel: 'user:pass@domain:port' },
  { value: 'url', label: 'proto://user:pass@ip:port', domainLabel: 'proto://user:pass@domain:port' },
  { value: 'host:port', label: 'ip:port', domainLabel: 'domain:port' },
];

export function copyFormatDisplayLabel(format: ProxyCopyFormat, hostMode: ProxyHostMode): string {
  const opt = COPY_FORMAT_OPTIONS.find((o) => o.value === format);
  if (!opt) return format;
  return hostMode === 'fqdn' ? opt.domainLabel : opt.label;
}

export function loadCopyFormat(): ProxyCopyFormat {
  try {
    const v = localStorage.getItem(FORMAT_KEY) as ProxyCopyFormat | null;
    if (v && COPY_FORMAT_OPTIONS.some((o) => o.value === v)) return v;
  } catch {
    // ignore
  }
  return 'host:port:user:pass';
}

export function saveCopyFormat(fmt: ProxyCopyFormat) {
  try {
    localStorage.setItem(FORMAT_KEY, fmt);
  } catch {
    // ignore
  }
}

export function loadCopyHostMode(): ProxyHostMode {
  try {
    const v = localStorage.getItem(HOST_KEY);
    if (v === 'ipv4' || v === 'fqdn') return v;
  } catch {
    // ignore
  }
  return 'ipv4';
}

export function saveCopyHostMode(mode: ProxyHostMode) {
  try {
    localStorage.setItem(HOST_KEY, mode);
  } catch {
    // ignore
  }
}

export function formatProxyLine(
  p: HubMirrorProxy,
  format: ProxyCopyFormat,
  hostMode: ProxyHostMode,
  fallbackHost = ''
): string {
  const host =
    hostMode === 'fqdn'
      ? p.node_fqdn || p.node_ipv4 || fallbackHost
      : p.node_ipv4 || p.node_fqdn || fallbackHost;

  const user = p.username || '';
  const pass = p.password || '';
  const scheme = p.protocol === 'http' ? 'http' : 'socks5';
  if (p.auth_mode === 'whitelist_only') {
    if (format === 'url') {
      return `${scheme}://${host}:${p.port}`;
    }
    return `${host}:${p.port}`;
  }

  switch (format) {
    case 'host:port:user:pass':
      return `${host}:${p.port}:${user}:${pass}`;
    case 'user:pass@host:port':
      return `${user}:${pass}@${host}:${p.port}`;
    case 'url':
      return `${scheme}://${user}:${pass}@${host}:${p.port}`;
    case 'host:port':
      return `${host}:${p.port}`;
    default:
      return `${host}:${p.port}:${user}:${pass}`;
  }
}

export async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fallback below
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}
