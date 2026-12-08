import React, { useEffect, useState } from 'react';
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

export function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [username, setUsername] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('dashboard');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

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

  const navItems: { id: Tab; label: string; icon: React.ReactNode }[] = [
    { id: 'dashboard', label: 'Tổng quan Fleet', icon: <LayoutDashboard className="h-4 w-4" /> },
    { id: 'fleet', label: 'Tất cả Proxy', icon: <Network className="h-4 w-4" /> },
    { id: 'vpn', label: 'Tài khoản VPN', icon: <ShieldCheck className="h-4 w-4" /> },
    { id: 'domains', label: 'Tên miền & DDNS', icon: <Globe className="h-4 w-4" /> },
    { id: 'settings', label: 'Cài đặt & API Keys', icon: <Settings className="h-4 w-4" /> },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col md:flex-row">
      {/* Sidebar */}
      <aside className="w-full md:w-64 border-b md:border-b-0 md:border-r border-slate-800/80 bg-slate-900/50 flex flex-col">
        <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="h-9 w-9 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 flex items-center justify-center">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="font-bold text-white tracking-tight">v6node Hub</div>
            <div className="text-[11px] text-slate-400">IPv6 & VPN Control Plane</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const active = tab === item.id || (tab === 'node' && item.id === 'dashboard');
            return (
              <button
                key={item.id}
                onClick={() => {
                  setTab(item.id);
                  if (item.id !== 'node') setSelectedNodeId(null);
                }}
                className={`w-full flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition cursor-pointer ${
                  active
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                {item.icon}
                {item.label}
              </button>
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
        {tab === 'dashboard' && (
          <DashboardView
            onSelectNode={(id) => {
              setSelectedNodeId(id);
              setTab('node');
            }}
          />
        )}
        {tab === 'node' && selectedNodeId && (
          <NodeDetailView
            nodeId={selectedNodeId}
            onBack={() => {
              setSelectedNodeId(null);
              setTab('dashboard');
            }}
          />
        )}
        {tab === 'fleet' && <FleetProxiesView />}
        {tab === 'vpn' && <VPNAccountsView />}
        {tab === 'domains' && <DomainsView />}
        {tab === 'settings' && <SettingsView />}
      </main>
    </div>
  );
}

export default App;
