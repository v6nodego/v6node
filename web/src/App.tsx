import React, { useCallback, useEffect, useState } from 'react';
import { LayoutDashboard, Network, Globe, Settings, LogOut, Shield, ShieldCheck } from 'lucide-react';
import { apiFetch, setCSRFToken } from './api';
import { LoginView } from './components/LoginView';
import { DashboardView } from './components/DashboardView';
import { NodeDetailView } from './components/NodeDetailView';
import { FleetProxiesView } from './components/FleetProxiesView';
import { VPNAccountsView } from './components/VPNAccountsView';
import { DomainsView } from './components/DomainsView';
import { SettingsView } from './components/SettingsView';

type Tab = 'dashboard' | 'node' | 'fleet' | 'vpn' | 'domains' | 'settings';

interface RouteState {
  tab: Tab;
  nodeId: string | null;
  canonicalPath: string;
}

function parseRoute(pathname: string): RouteState {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/' || clean === '/dashboard') {
    return { tab: 'dashboard', nodeId: null, canonicalPath: '/' };
  }
  if (clean.startsWith('/nodes/')) {
    const rawId = clean.slice('/nodes/'.length);
    const slashIdx = rawId.indexOf('/');
    const seg = slashIdx >= 0 ? rawId.slice(0, slashIdx) : rawId;
    if (seg) {
      let decoded = seg;
      try {
        decoded = decodeURIComponent(seg);
      } catch {
        // keep raw segment
      }
      return { tab: 'node', nodeId: decoded, canonicalPath: `/nodes/${encodeURIComponent(decoded)}` };
    }
  }
  if (clean === '/proxies' || clean === '/fleet') {
    return { tab: 'fleet', nodeId: null, canonicalPath: '/proxies' };
  }
  if (clean === '/vpn') {
    return { tab: 'vpn', nodeId: null, canonicalPath: '/vpn' };
  }
  if (clean === '/domains') {
    return { tab: 'domains', nodeId: null, canonicalPath: '/domains' };
  }
  if (clean === '/settings') {
    return { tab: 'settings', nodeId: null, canonicalPath: '/settings' };
  }
  return { tab: 'dashboard', nodeId: null, canonicalPath: '/' };
}

const TAB_TITLES: Record<Tab, string> = {
  dashboard: 'v6node — Tổng quan Fleet',
  node: 'v6node — Chi tiết Node',
  fleet: 'v6node — Tất cả Proxy',
  vpn: 'v6node — Tài khoản VPN',
  domains: 'v6node — Tên miền & DDNS',
  settings: 'v6node — Cài đặt & API Keys',
};

export function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [username, setUsername] = useState<string | null>(null);
  const [route, setRoute] = useState<RouteState>(() => parseRoute(window.location.pathname));

  const navigate = useCallback((path: string, replace = false) => {
    const next = parseRoute(path);
    const curClean = window.location.pathname.replace(/\/+$/, '') || '/';
    if (curClean !== next.canonicalPath) {
      if (replace) {
        window.history.replaceState(null, '', next.canonicalPath);
      } else {
        window.history.pushState(null, '', next.canonicalPath);
      }
    }
    setRoute(next);
  }, []);

  useEffect(() => {
    // Normalize unknown or alias URLs cleanly without losing history
    const curClean = window.location.pathname.replace(/\/+$/, '') || '/';
    if (curClean !== route.canonicalPath) {
      window.history.replaceState(null, '', route.canonicalPath);
    }
    document.title = TAB_TITLES[route.tab];
  }, [route]);

  useEffect(() => {
    const onPopState = () => {
      setRoute(parseRoute(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    apiFetch<{ username: string; csrf_token: string }>('/api/v1/auth/me')
      .then((res) => {
        setCSRFToken(res.csrf_token || '');
        setUsername(res.username);
      })
      .catch(() => {
        setUsername(null);
      })
      .finally(() => setAuthChecked(true));
  }, []);

  const handleLogout = async () => {
    try {
      await apiFetch('/api/v1/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    setCSRFToken('');
    setUsername(null);
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-400 text-sm">
        Đang khởi tạo v6node Hub...
      </div>
    );
  }

  if (!username) {
    return <LoginView onLoggedIn={(u) => setUsername(u)} />;
  }

  const navItems: { id: Tab; path: string; label: string; icon: React.ReactNode }[] = [
    { id: 'dashboard', path: '/', label: 'Tổng quan Fleet', icon: <LayoutDashboard className="h-4 w-4" /> },
    { id: 'fleet', path: '/proxies', label: 'Tất cả Proxy', icon: <Network className="h-4 w-4" /> },
    { id: 'vpn', path: '/vpn', label: 'Tài khoản VPN', icon: <ShieldCheck className="h-4 w-4" /> },
    { id: 'domains', path: '/domains', label: 'Tên miền & DDNS', icon: <Globe className="h-4 w-4" /> },
    { id: 'settings', path: '/settings', label: 'Cài đặt & API Keys', icon: <Settings className="h-4 w-4" /> },
  ];

  const handleNavClick = (e: React.MouseEvent<HTMLAnchorElement>, path: string) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
      return; // allow native middle-click / Ctrl+click to open in new tab
    }
    e.preventDefault();
    navigate(path);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col md:flex-row">
      {/* Sidebar */}
      <aside className="w-full md:w-64 border-b md:border-b-0 md:border-r border-slate-800/80 bg-slate-900/50 flex flex-col">
        <a
          href="/"
          onClick={(e) => handleNavClick(e, '/')}
          className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3 hover:bg-slate-800/30 transition"
        >
          <div className="h-9 w-9 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 flex items-center justify-center">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="font-bold text-white tracking-tight">v6node Hub</div>
            <div className="text-[11px] text-slate-400">IPv6 & VPN Control Plane</div>
          </div>
        </a>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const active = route.tab === item.id || (route.tab === 'node' && item.id === 'dashboard');
            return (
              <a
                key={item.id}
                href={item.path}
                onClick={(e) => handleNavClick(e, item.path)}
                className={`w-full flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition cursor-pointer ${
                  active
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                {item.icon}
                {item.label}
              </a>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 flex items-center justify-between text-xs">
          <span className="text-slate-400 truncate">Admin: <strong className="text-slate-200">{username}</strong></span>
          <button
            onClick={() => void handleLogout()}
            title="Đăng xuất"
            className="rounded-lg border border-slate-700 p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-5 md:p-8 max-w-7xl w-full mx-auto">
        {route.tab === 'dashboard' && (
          <DashboardView
            onSelectNode={(id) => navigate(`/nodes/${encodeURIComponent(id)}`)}
          />
        )}
        {route.tab === 'node' && route.nodeId && (
          <NodeDetailView
            key={route.nodeId}
            nodeId={route.nodeId}
            onBack={() => navigate('/')}
          />
        )}
        {route.tab === 'fleet' && <FleetProxiesView />}
        {route.tab === 'vpn' && <VPNAccountsView />}
        {route.tab === 'domains' && <DomainsView />}
        {route.tab === 'settings' && <SettingsView />}
      </main>
    </div>
  );
}

export default App;
