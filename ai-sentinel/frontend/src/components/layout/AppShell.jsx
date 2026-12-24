import React, { useCallback, useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  BarChart3,
  Bell,
  CheckCheck,
  ChevronRight,
  Cpu,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { useToast } from '../../hooks/useToast';
import { useTheme } from '../../contexts/ThemeContext';
import { useWebSocket } from '../../hooks/useWebSocket';
import { api } from '../../services/api';
import { GlobalSearchModal } from '../ui/GlobalSearchModal';
import { MonitorStatusBadge, SeverityBadge } from '../ui/Badges';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/monitoring', label: 'Live Monitoring', icon: Radio },
  { to: '/detection', label: 'Threat Detection', icon: ShieldAlert },
  { to: '/threats', label: 'Threat Intelligence', icon: Activity },
  { to: '/network-analytics', label: 'Network Analytics', icon: BarChart3 },
  { to: '/model-analytics', label: 'AI Models', icon: Cpu },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

const ROUTE_META = {
  '/': 'Overview',
  '/monitoring': 'Live Monitoring',
  '/detection': 'Threat Detection',
  '/threats': 'Threat Intelligence',
  '/network-analytics': 'Network Analytics',
  '/model-analytics': 'AI Models',
  '/reports': 'Reports',
  '/settings': 'Settings',
};

function LiveClock() {
  const [now, setNow] = useState(new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(t);
  }, []);
  return (
    <div className="hidden xl:flex flex-col items-end leading-tight font-mono text-[10px] text-ink-muted tabular-nums">
      <span className="text-ink-secondary font-medium">
        {now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
      </span>
      <span>{now.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' })}</span>
    </div>
  );
}

export function AppShell() {
  const { user, logout } = useAuth();
  const { showToast } = useToast();
  const { isDark, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [monitorStatus, setMonitorStatus] = useState('inactive');
  const [openThreats, setOpenThreats] = useState(0);
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);

  const loadHeaderState = useCallback(async () => {
    try {
      const [mon, stats, notifRes] = await Promise.all([
        api.getMonitoringStatus(),
        api.getDashboardStats('all'),
        api.getNotifications(false),
      ]);
      setMonitorStatus(mon.status || 'inactive');
      setOpenThreats(stats.open_threats || 0);
      setNotifications(notifRes.items || []);
      setUnreadCount(notifRes.unread_count || 0);
    } catch {
      // silent refresh failure
    }
  }, []);

  const handleWsEvent = useCallback(
    (msg) => {
      if (!msg?.type) return;
      if (msg.type === 'monitoring_status' && msg.data?.status) {
        setMonitorStatus(msg.data.status);
      } else if (msg.type === 'connected' && msg.data?.monitoring_status?.status) {
        setMonitorStatus(msg.data.monitoring_status.status);
      } else if (msg.type === 'notification' && msg.data) {
        setNotifications((prev) => [msg.data, ...prev].slice(0, 30));
        setUnreadCount((c) => c + 1);
        showToast(msg.data.title, msg.data.severity === 'Critical' || msg.data.severity === 'High' ? 'warning' : 'info');
      } else if (msg.type === 'threat_detected') {
        setOpenThreats((c) => c + 1);
      }
      // Re-dispatch so active pages can subscribe cleanly without duplicate sockets
      window.dispatchEvent(new CustomEvent('sentinel:ws', { detail: msg }));
    },
    [showToast]
  );

  const { connected: wsConnected } = useWebSocket(handleWsEvent);

  useEffect(() => {
    loadHeaderState();
  }, [loadHeaderState, location.pathname]);

  useEffect(() => {
    const onKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const handleMarkAllRead = async () => {
    try {
      await api.markAllNotificationsRead();
      setNotifications((prev) => prev.map((n) => ({ ...n, is_read: true })));
      setUnreadCount(0);
    } catch (err) {
      showToast(err.message || 'Unable to mark notifications read.', 'error');
    }
  };

  const handleLogout = async () => {
    await logout();
    showToast('Signed out of AI Sentinel.', 'info');
    navigate('/login');
  };

  const pageLabel = ROUTE_META[location.pathname] || 'Overview';

  const renderSidebarBody = (isMobile = false) => {
    const isCollapsed = !isMobile && collapsed;
    return (
      <div className="flex flex-col h-full bg-surface/95 backdrop-blur-xl border-r border-line select-none">
        <div
          className={`flex items-center h-16 border-b border-line ${
            isCollapsed ? 'justify-center px-2' : 'justify-between px-4'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-9 h-9 rounded-xl bg-cyber-cyan/12 border border-cyber-cyan/35 flex items-center justify-center text-cyber-cyan shrink-0">
              <Shield className="w-4 h-4" />
            </div>
            {!isCollapsed && (
              <div className="min-w-0 leading-tight">
                <div className="font-semibold text-sm tracking-wide text-ink-primary truncate">
                  AI SENTINEL
                </div>
                <div className="text-[10px] font-mono uppercase tracking-[0.18em] text-cyber-cyan">
                  Real-Time Defense
                </div>
              </div>
            )}
          </div>
          {isMobile && (
            <button type="button" onClick={() => setMobileOpen(false)} className="p-1.5 text-ink-muted hover:text-ink-primary">
              <X className="w-5 h-5" />
            </button>
          )}
        </div>

        <nav className="flex-1 px-2.5 py-4 space-y-1 overflow-y-auto overflow-x-hidden">
          {!isCollapsed && (
            <div className="px-3 pb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-ink-muted">
              Operations
            </div>
          )}
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setMobileOpen(false)}
              className="relative group block"
              title={isCollapsed ? label : undefined}
            >
              {({ isActive }) => (
                <div
                  className={`relative flex items-center gap-3 rounded-xl transition-colors duration-150 ${
                    isCollapsed ? 'justify-center p-2.5' : 'px-3 py-2.5'
                  } ${
                    isActive
                      ? 'text-ink-primary'
                      : 'text-ink-secondary hover:text-ink-primary hover:bg-surface-hover'
                  }`}
                >
                  {isActive && (
                    <motion.div
                      layoutId={isMobile ? 'mobNav' : 'deskNav'}
                      transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                      className="absolute inset-0 rounded-xl bg-cyber-cyan/10 border border-cyber-cyan/25"
                    />
                  )}
                  <Icon
                    className={`relative z-10 w-[18px] h-[18px] shrink-0 ${
                      isActive ? 'text-cyber-cyan' : 'text-ink-muted group-hover:text-ink-primary'
                    }`}
                  />
                  {!isCollapsed && (
                    <span className="relative z-10 flex-1 text-[13.5px] font-medium truncate">
                      {label}
                    </span>
                  )}
                  {!isCollapsed && to === '/threats' && openThreats > 0 && (
                    <span className="relative z-10 px-1.5 py-0.5 text-[10px] font-mono rounded-full bg-rose-500/15 text-rose-400 border border-rose-500/30">
                      {openThreats > 99 ? '99+' : openThreats}
                    </span>
                  )}
                </div>
              )}
            </NavLink>
          ))}
        </nav>

        {!isMobile && (
          <div className="px-2.5 pb-2">
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              className={`w-full flex items-center gap-2.5 rounded-xl px-3 py-2 text-xs text-ink-muted hover:text-ink-primary hover:bg-surface-hover transition-colors ${
                isCollapsed ? 'justify-center' : ''
              }`}
            >
              {isCollapsed ? <PanelLeftOpen className="w-4 h-4" /> : <><PanelLeftClose className="w-4 h-4" /><span>Collapse</span></>}
            </button>
          </div>
        )}

        <div className={`p-3 border-t border-line flex items-center gap-2.5 ${isCollapsed ? 'justify-center flex-col' : ''}`}>
          <div className="w-8 h-8 rounded-xl bg-gradient-to-br from-cyber-cyan/30 to-cyber-violet/30 border border-cyber-cyan/30 flex items-center justify-center text-xs font-semibold text-ink-primary uppercase shrink-0">
            {(user?.username || 'A')[0]}
          </div>
          {!isCollapsed && (
            <div className="flex-1 min-w-0 leading-tight">
              <div className="text-xs font-medium text-ink-primary truncate">{user?.full_name || user?.username}</div>
              <div className="text-[11px] text-ink-muted font-mono truncate">{user?.role}</div>
            </div>
          )}
          <button
            type="button"
            onClick={handleLogout}
            title="Sign out"
            className="p-1.5 rounded-lg text-ink-muted hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className="min-h-screen flex bg-midnight sentinel-grid-bg text-ink-primary">
      <motion.aside
        animate={{ width: collapsed ? 76 : 256 }}
        transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
        className="hidden lg:block fixed inset-y-0 left-0 z-30 shrink-0"
      >
        {renderSidebarBody(false)}
      </motion.aside>

      <AnimatePresence>
        {mobileOpen && (
          <div className="lg:hidden fixed inset-0 z-50 flex">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setMobileOpen(false)}
              className="fixed inset-0 bg-black/65 backdrop-blur-sm"
            />
            <motion.div
              initial={{ x: -270 }}
              animate={{ x: 0 }}
              exit={{ x: -270 }}
              transition={{ duration: 0.25 }}
              className="relative z-10 w-64 h-full"
            >
              {renderSidebarBody(true)}
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      <div className={`flex-1 flex flex-col min-w-0 transition-[padding] duration-200 ${collapsed ? 'lg:pl-[76px]' : 'lg:pl-[256px]'}`}>
        <header className="sticky top-0 z-20 h-16 glass-panel border-t-0 border-x-0 rounded-none px-4 sm:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button type="button" onClick={() => setMobileOpen(true)} className="lg:hidden p-2 rounded-xl text-ink-secondary hover:bg-surface-hover">
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="hidden sm:inline text-ink-muted font-medium">AI Sentinel</span>
              <ChevronRight className="hidden sm:inline w-3.5 h-3.5 text-ink-muted shrink-0" />
              <span className="font-semibold text-ink-primary truncate">{pageLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-2.5">
            <button
              type="button"
              onClick={() => setSearchOpen(true)}
              className="hidden md:flex items-center gap-2 px-3 py-1.5 rounded-xl bg-surface-elevated/70 border border-line hover:border-line-strong text-xs text-ink-muted hover:text-ink-primary transition-colors w-48"
            >
              <Search className="w-3.5 h-3.5 shrink-0" />
              <span className="flex-1 text-left">Search...</span>
              <kbd className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-midnight/60 border border-line">⌘K</kbd>
            </button>

            <span
              title={wsConnected ? 'WebSocket connected' : 'WebSocket disconnected (reconnecting)'}
              className={`hidden sm:inline-flex items-center gap-1 px-2 py-1 rounded-full text-[10px] font-mono border ${
                wsConnected
                  ? 'bg-cyber-cyan/10 text-cyber-cyan border-cyber-cyan/25'
                  : 'bg-surface-elevated text-ink-muted border-line'
              }`}
            >
              {wsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
              WS
            </span>

            <button type="button" onClick={() => navigate('/monitoring')} className="hidden md:inline-flex">
              <MonitorStatusBadge status={monitorStatus} />
            </button>

            <LiveClock />

            <button
              type="button"
              onClick={toggleTheme}
              title={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
              className="p-2 rounded-xl bg-surface-elevated/70 border border-line hover:border-line-strong text-ink-secondary hover:text-cyber-cyan transition-colors"
            >
              {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            {/* Real Notifications Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                className="relative p-2 rounded-xl bg-surface-elevated/70 border border-line hover:border-line-strong text-ink-secondary hover:text-cyber-cyan transition-colors"
              >
                <Bell className="w-4 h-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-rose-500 text-white text-[10px] font-bold flex items-center justify-center">
                    {unreadCount > 9 ? '9+' : unreadCount}
                  </span>
                )}
              </button>

              <AnimatePresence>
                {notifOpen && (
                  <>
                    <div className="fixed inset-0 z-30" onClick={() => setNotifOpen(false)} />
                    <motion.div
                      initial={{ opacity: 0, y: 8, scale: 0.96 }}
                      animate={{ opacity: 1, y: 0, scale: 1 }}
                      exit={{ opacity: 0, y: 6, scale: 0.96 }}
                      className="absolute right-0 mt-2 w-80 sm:w-96 z-40 glass-panel rounded-2xl border-line-strong shadow-2xl overflow-hidden"
                    >
                      <div className="px-4 py-3 border-b border-line flex items-center justify-between">
                        <span className="text-xs font-semibold text-ink-primary">Notifications</span>
                        {unreadCount > 0 && (
                          <button
                            type="button"
                            onClick={handleMarkAllRead}
                            className="inline-flex items-center gap-1 text-[11px] text-cyber-cyan hover:underline"
                          >
                            <CheckCheck className="w-3.5 h-3.5" /> Mark all read
                          </button>
                        )}
                      </div>
                      <div className="max-h-80 overflow-y-auto divide-y divide-line/60">
                        {notifications.length === 0 ? (
                          <div className="p-6 text-center text-xs text-ink-muted">
                            No notifications generated yet.
                          </div>
                        ) : (
                          notifications.map((n) => (
                            <button
                              key={n.id}
                              type="button"
                              onClick={async () => {
                                if (!n.is_read) {
                                  try {
                                    await api.markNotificationRead(n.id);
                                    setNotifications((prev) =>
                                      prev.map((x) => (x.id === n.id ? { ...x, is_read: true } : x))
                                    );
                                    setUnreadCount((c) => Math.max(0, c - 1));
                                  } catch {
                                    // ignore
                                  }
                                }
                                if (n.related_threat_id) {
                                  setNotifOpen(false);
                                  navigate(`/threats?highlight=${n.related_threat_id}`);
                                }
                              }}
                              className={`w-full text-left px-4 py-3 text-xs space-y-1 hover:bg-surface-hover transition-colors ${!n.is_read ? 'bg-cyber-cyan/[0.04]' : ''}`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-ink-primary truncate">{n.title}</span>
                                <SeverityBadge value={n.severity} />
                              </div>
                              <p className="text-ink-secondary leading-snug">{n.message}</p>
                              <div className="text-[10px] font-mono text-ink-muted">
                                {new Date(n.created_at).toLocaleString()}
                                {n.email_sent && ' · Email sent'}
                                {n.related_threat_id && ' · Open alert →'}
                              </div>
                            </button>
                          ))
                        )}
                      </div>
                    </motion.div>
                  </>
                )}
              </AnimatePresence>
            </div>

            <button
              type="button"
              onClick={() => navigate('/settings')}
              className="w-8 h-8 rounded-xl bg-gradient-to-br from-cyber-cyan/30 to-cyber-violet/30 border border-cyber-cyan/35 flex items-center justify-center text-xs font-semibold text-ink-primary uppercase"
            >
              {(user?.username || 'A')[0]}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-7 max-w-[1640px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      <GlobalSearchModal open={searchOpen} onClose={() => setSearchOpen(false)} />
    </div>
  );
}
