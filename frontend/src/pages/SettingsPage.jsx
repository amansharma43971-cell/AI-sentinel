import React, { useCallback, useEffect, useState } from 'react';
import {
  Bell,
  CheckCircle2,
  Cpu,
  Database,
  History,
  KeyRound,
  Loader2,
  LogOut,
  Mail,
  Radio,
  Save,
  Shield,
  Trash2,
  Unlock,
  User,
  Users,
} from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { PageTransition } from '../animations/motion';
import { DashboardSkeleton, ErrorBanner } from '../components/ui/Feedback';

function PasswordChecklist({ password }) {
  const checks = [
    ['8+ characters', password.length >= 8],
    ['Uppercase (A-Z)', /[A-Z]/.test(password)],
    ['Lowercase (a-z)', /[a-z]/.test(password)],
    ['Number (0-9)', /\d/.test(password)],
    ['Special character', /[^A-Za-z0-9]/.test(password)],
  ];
  return (
    <div className="flex flex-wrap gap-2 pt-1">
      {checks.map(([label, ok]) => (
        <span
          key={label}
          className={`inline-flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded-full border ${
            ok
              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
              : 'bg-surface-elevated text-ink-muted border-line'
          }`}
        >
          <CheckCircle2 className="w-3 h-3" />
          {label}
        </span>
      ))}
    </div>
  );
}

export function SettingsPage() {
  const { isAdmin, refreshUser, logout } = useAuth();
  const { showToast } = useToast();

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [pwSaving, setPwSaving] = useState(false);
  const [error, setError] = useState('');

  const [profile, setProfile] = useState({ username: '', full_name: '', email: '', role: '' });
  const [monitoring, setMonitoring] = useState({ default_interface: '', flow_timeout_seconds: 5.0, retention_days: 30 });
  const [alerts, setAlerts] = useState({
    auto_alert_enabled: true,
    anomaly_alert_enabled: true,
    min_alert_severity: 'Low',
    email_alerts_enabled: false,
    alert_email_recipient: '',
    smtp_configured: false,
  });
  const [modelInfo, setModelInfo] = useState(null);

  const [sessions, setSessions] = useState([]);
  const [usersList, setUsersList] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [dbStatus, setDbStatus] = useState(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [newUser, setNewUser] = useState({ username: '', email: '', full_name: '', password: '', role: 'analyst' });
  const [creatingUser, setCreatingUser] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [res, sessRes] = await Promise.all([api.getSettings(), api.getSessions()]);
      setProfile(res.profile);
      setMonitoring(res.monitoring);
      setAlerts(res.alerts);
      setModelInfo(res.model);
      setSessions(sessRes.items || []);

      if (res.profile?.role === 'admin') {
        const [uRes, aRes, dRes] = await Promise.all([
          api.getUsers(),
          api.getAuditLogs(30),
          api.getDbStatus(),
        ]);
        setUsersList(uRes.items || []);
        setAuditLogs(aRes.items || []);
        setDbStatus(dRes);
      }
    } catch (err) {
      setError(err.message || 'Failed to load settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const body = isAdmin
        ? {
            full_name: profile.full_name,
            email: profile.email,
            default_interface: monitoring.default_interface,
            flow_timeout_seconds: Number(monitoring.flow_timeout_seconds),
            retention_days: Number(monitoring.retention_days),
            auto_alert_enabled: alerts.auto_alert_enabled,
            anomaly_alert_enabled: alerts.anomaly_alert_enabled,
            min_alert_severity: alerts.min_alert_severity,
            email_alerts_enabled: alerts.email_alerts_enabled,
            alert_email_recipient: alerts.alert_email_recipient,
          }
        : {
            full_name: profile.full_name,
            email: profile.email,
          };
      const res = await api.updateSettings(body);
      await refreshUser();
      showToast(res.message || 'Settings saved.', 'success');
    } catch (err) {
      showToast(err.message || 'Save failed.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      showToast('Passwords do not match.', 'error');
      return;
    }
    setPwSaving(true);
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      showToast(res.message, 'success', 5000);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      const s = await api.getSessions();
      setSessions(s.items || []);
    } catch (err) {
      showToast(err.message || 'Password update failed.', 'error');
    } finally {
      setPwSaving(false);
    }
  };

  const handleRevokeSession = async (id, isCurrent) => {
    try {
      await api.revokeSession(id);
      showToast(`Session #${id} revoked.`, 'info');
      if (isCurrent) {
        await logout();
        return;
      }
      setSessions((prev) => prev.filter((s) => s.id !== id));
    } catch (err) {
      showToast(err.message || 'Could not revoke session.', 'error');
    }
  };

  const handleLogoutAll = async () => {
    try {
      const res = await api.logoutAll();
      showToast(res.message, 'info');
      await logout();
    } catch (err) {
      showToast(err.message || 'Failed to revoke sessions.', 'error');
    }
  };

  const handleAdminCreateUser = async (e) => {
    e.preventDefault();
    setCreatingUser(true);
    try {
      const created = await api.createUserAdmin(newUser);
      setUsersList((prev) => [...prev, created]);
      setNewUser({ username: '', email: '', full_name: '', password: '', role: 'analyst' });
      showToast(`Created account '${created.username}' (${created.role}).`, 'success');
      const aRes = await api.getAuditLogs(30);
      setAuditLogs(aRes.items || []);
    } catch (err) {
      showToast(err.message || 'Failed to create user.', 'error');
    } finally {
      setCreatingUser(false);
    }
  };

  const handleAdminUpdateUser = async (u, patch) => {
    try {
      const updated = await api.updateUserAdmin(u.id, patch);
      setUsersList((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
      showToast(`Updated account '${updated.username}'.`, 'success');
      const aRes = await api.getAuditLogs(30);
      setAuditLogs(aRes.items || []);
    } catch (err) {
      showToast(err.message || 'Failed to update user.', 'error');
    }
  };

  if (loading) return <PageTransition><DashboardSkeleton /></PageTransition>;

  return (
    <PageTransition className="space-y-6 max-w-6xl">
      <div>
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
          Settings &amp; Security
        </h1>
        <p className="text-sm text-ink-secondary mt-1">
          Argon2id authentication, persistent DB sessions, RBAC user management, audit logs &amp; schema diagnostics.
        </p>
      </div>

      <ErrorBanner message={error} onRetry={loadAll} />

      {/* Profile & Configuration */}
      <form onSubmit={handleSave} className="space-y-5">
        <div className="glass-panel rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary border-b border-line pb-3">
            <User className="w-4 h-4 text-cyber-cyan" /> Profile
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div>
              <label className="block text-ink-muted mb-1">Username / Role</label>
              <input value={`${profile.username} (${profile.role})`} disabled className="soc-input opacity-70 font-mono" />
            </div>
            <div>
              <label className="block text-ink-muted mb-1">Full Name</label>
              <input value={profile.full_name} onChange={(e) => setProfile((p) => ({ ...p, full_name: e.target.value }))} className="soc-input" />
            </div>
            <div>
              <label className="block text-ink-muted mb-1">Email</label>
              <input type="email" value={profile.email} onChange={(e) => setProfile((p) => ({ ...p, email: e.target.value }))} className="soc-input" />
            </div>
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-2 text-sm font-semibold text-ink-primary border-b border-line pb-3">
            <span className="flex items-center gap-2"><Radio className="w-4 h-4 text-cyber-cyan" /> Capture &amp; Alert Preferences</span>
            {!isAdmin && <span className="text-[11px] font-normal text-ink-muted">Administrator role required to edit</span>}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div>
              <label className="block text-ink-muted mb-1">Default Interface</label>
              <input disabled={!isAdmin} value={monitoring.default_interface} placeholder="en0 / eth0" onChange={(e) => setMonitoring((m) => ({ ...m, default_interface: e.target.value }))} className="soc-input font-mono disabled:opacity-60" />
            </div>
            <div>
              <label className="block text-ink-muted mb-1">Capture Window (s)</label>
              <input disabled={!isAdmin} type="number" step="1" min="1" max="30" value={monitoring.flow_timeout_seconds} onChange={(e) => setMonitoring((m) => ({ ...m, flow_timeout_seconds: e.target.value }))} className="soc-input font-mono disabled:opacity-60" />
            </div>
            <div>
              <label className="block text-ink-muted mb-1">Retention (days)</label>
              <input disabled={!isAdmin} type="number" min="1" max="365" value={monitoring.retention_days} onChange={(e) => setMonitoring((m) => ({ ...m, retention_days: e.target.value }))} className="soc-input font-mono disabled:opacity-60" />
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs pt-2">
            <label className={`flex items-center justify-between gap-3 p-3.5 rounded-xl bg-midnight/60 border border-line ${isAdmin ? 'cursor-pointer' : 'opacity-65 cursor-not-allowed'}`}>
              <div>
                <div className="font-medium text-ink-primary">Alert on Classified Threats</div>
                <div className="text-ink-muted">Emit alerts for non-benign ML predictions</div>
              </div>
              <input disabled={!isAdmin} type="checkbox" checked={alerts.auto_alert_enabled} onChange={(e) => setAlerts((a) => ({ ...a, auto_alert_enabled: e.target.checked }))} className="w-4 h-4 accent-cyber-cyan" />
            </label>
            <label className={`flex items-center justify-between gap-3 p-3.5 rounded-xl bg-midnight/60 border border-line ${isAdmin ? 'cursor-pointer' : 'opacity-65 cursor-not-allowed'}`}>
              <div>
                <div className="font-medium text-ink-primary">Alert on Anomalies (IF)</div>
                <div className="text-ink-muted">Flag statistical anomalies separately</div>
              </div>
              <input disabled={!isAdmin} type="checkbox" checked={alerts.anomaly_alert_enabled} onChange={(e) => setAlerts((a) => ({ ...a, anomaly_alert_enabled: e.target.checked }))} className="w-4 h-4 accent-cyber-cyan" />
            </label>
            <div className="p-3.5 rounded-xl bg-midnight/60 border border-line">
              <label className="block text-ink-primary font-medium mb-1">Minimum Severity</label>
              <select disabled={!isAdmin} value={alerts.min_alert_severity} onChange={(e) => setAlerts((a) => ({ ...a, min_alert_severity: e.target.value }))} className="soc-input py-1.5 text-xs disabled:opacity-60">
                <option value="Low">Low</option>
                <option value="Medium">Medium</option>
                <option value="High">High</option>
                <option value="Critical">Critical</option>
              </select>
            </div>
            <div className="p-3.5 rounded-xl bg-midnight/60 border border-line space-y-2">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 font-medium text-ink-primary">
                  <Mail className="w-3.5 h-3.5 text-cyber-cyan" /> SMTP Email Alerts
                </span>
                <span className={`font-mono text-[10px] px-2 py-0.5 rounded-full border ${alerts.smtp_configured ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10' : 'text-amber-300 border-amber-500/30 bg-amber-500/10'}`}>
                  {alerts.smtp_configured ? 'Configured' : 'Not Configured'}
                </span>
              </div>
              <input disabled={!isAdmin} type="email" value={alerts.alert_email_recipient} onChange={(e) => setAlerts((a) => ({ ...a, alert_email_recipient: e.target.value }))} className="soc-input py-1.5 text-xs disabled:opacity-60" />
              <label className={`inline-flex items-center gap-2 text-ink-muted ${isAdmin && alerts.smtp_configured ? 'cursor-pointer' : 'opacity-65 cursor-not-allowed'}`}>
                <input disabled={!isAdmin || !alerts.smtp_configured} type="checkbox" checked={alerts.email_alerts_enabled} onChange={(e) => setAlerts((a) => ({ ...a, email_alerts_enabled: e.target.checked }))} className="accent-cyber-cyan" />
                Enable SMTP delivery
              </label>
            </div>
          </div>
          <div className="flex justify-end">
            <button type="submit" disabled={saving} className="btn-primary text-xs">
              {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />} Save Settings
            </button>
          </div>
        </div>
      </form>

      {/* Password Change with Strength Meter */}
      <form onSubmit={handleChangePassword} className="glass-panel rounded-2xl p-6 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary border-b border-line pb-3">
          <KeyRound className="w-4 h-4 text-cyber-cyan" /> Change Password (Argon2id)
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <input type="password" required placeholder="Current password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} className="soc-input" />
          <input type="password" required minLength={8} placeholder="New password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className="soc-input" />
          <input type="password" required minLength={8} placeholder="Confirm new password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} className="soc-input" />
        </div>
        <PasswordChecklist password={newPassword} />
        <div className="flex justify-end">
          <button type="submit" disabled={pwSaving} className="btn-blue text-xs">
            {pwSaving ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />} Update Password
          </button>
        </div>
      </form>

      {/* Active Persistent Sessions */}
      <div className="glass-panel rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary">
            <Shield className="w-4 h-4 text-cyber-cyan" /> Active Sessions ({sessions.length})
          </div>
          <button type="button" onClick={handleLogoutAll} className="btn-ghost text-xs text-rose-400 border-rose-500/30 hover:bg-rose-500/10 py-1.5 px-3">
            <LogOut className="w-3.5 h-3.5" /> Log Out All Devices
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs min-w-[600px]">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                <th className="pb-2 pr-3">Session</th>
                <th className="pb-2 pr-3">IP Address</th>
                <th className="pb-2 pr-3">User Agent</th>
                <th className="pb-2 pr-3">Last Active</th>
                <th className="pb-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td className="py-2.5 pr-3 font-mono text-cyber-cyan">
                    #{s.id}
                    {s.is_current && (
                      <span className="ml-2 text-[9px] px-1.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                        CURRENT
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-ink-primary">{s.ip_address || 'unknown'}</td>
                  <td className="py-2.5 pr-3 text-ink-muted truncate max-w-[260px]">{s.user_agent || 'Browser / API'}</td>
                  <td className="py-2.5 pr-3 font-mono text-ink-secondary">{new Date(s.last_seen_at).toLocaleString()}</td>
                  <td className="py-2.5 text-right">
                    <button type="button" onClick={() => handleRevokeSession(s.id, s.is_current)} className="btn-ghost py-1 px-2 text-xs text-rose-400">
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Admin RBAC Users Management */}
      {isAdmin && (
        <div className="glass-panel rounded-2xl p-6 space-y-4 overflow-x-auto">
          <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary border-b border-line pb-3">
            <Users className="w-4 h-4 text-cyber-cyan" /> User Accounts &amp; RBAC ({usersList.length})
          </div>
          <form onSubmit={handleAdminCreateUser} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 items-end p-3.5 rounded-xl bg-midnight/60 border border-line text-xs">
            <input required minLength={3} placeholder="Username" value={newUser.username} onChange={(e) => setNewUser((p) => ({ ...p, username: e.target.value }))} className="soc-input py-1.5 text-xs" />
            <input required type="email" placeholder="Email" value={newUser.email} onChange={(e) => setNewUser((p) => ({ ...p, email: e.target.value }))} className="soc-input py-1.5 text-xs" />
            <input placeholder="Full name" value={newUser.full_name} onChange={(e) => setNewUser((p) => ({ ...p, full_name: e.target.value }))} className="soc-input py-1.5 text-xs" />
            <input required type="password" minLength={8} placeholder="Strong password" value={newUser.password} onChange={(e) => setNewUser((p) => ({ ...p, password: e.target.value }))} className="soc-input py-1.5 text-xs" />
            <select value={newUser.role} onChange={(e) => setNewUser((p) => ({ ...p, role: e.target.value }))} className="soc-input py-1.5 text-xs">
              <option value="analyst">Analyst</option>
              <option value="admin">Admin</option>
            </select>
            <button type="submit" disabled={creatingUser} className="btn-primary py-1.5 text-xs">
              {creatingUser ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : 'Create User'}
            </button>
          </form>
          <table className="w-full text-left text-xs min-w-[680px]">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                <th className="pb-2 pr-3">Username</th>
                <th className="pb-2 pr-3">Email</th>
                <th className="pb-2 pr-3">Role</th>
                <th className="pb-2 pr-3">Status</th>
                <th className="pb-2 pr-3">Failures</th>
                <th className="pb-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {usersList.map((u) => {
                const locked = u.locked_until && new Date(u.locked_until) > new Date();
                return (
                  <tr key={u.id}>
                    <td className="py-2.5 pr-3 font-mono text-ink-primary">{u.username}</td>
                    <td className="py-2.5 pr-3 text-ink-secondary">{u.email}</td>
                    <td className="py-2.5 pr-3 font-mono text-cyber-cyan uppercase text-[11px]">{u.role}</td>
                    <td className="py-2.5 pr-3">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] border ${locked ? 'bg-amber-500/12 text-amber-300 border-amber-500/30' : u.is_active ? 'bg-emerald-500/12 text-emerald-400 border-emerald-500/30' : 'bg-rose-500/12 text-rose-400 border-rose-500/30'}`}>
                        {locked ? 'Locked' : u.is_active ? 'Active' : 'Disabled'}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-ink-muted">{u.failed_login_attempts}</td>
                    <td className="py-2.5 text-right space-x-1.5">
                      {locked && (
                        <button type="button" onClick={() => handleAdminUpdateUser(u, { unlock: true })} className="btn-ghost py-1 px-2 text-[11px] text-amber-300">
                          <Unlock className="w-3 h-3" /> Unlock
                        </button>
                      )}
                      {u.username !== profile.username && (
                        <>
                          <button type="button" onClick={() => handleAdminUpdateUser(u, { role: u.role === 'admin' ? 'analyst' : 'admin' })} className="btn-ghost py-1 px-2 text-[11px]">
                            Make {u.role === 'admin' ? 'Analyst' : 'Admin'}
                          </button>
                          <button type="button" onClick={() => handleAdminUpdateUser(u, { is_active: !u.is_active })} className="btn-ghost py-1 px-2 text-[11px]">
                            {u.is_active ? 'Disable' : 'Enable'}
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Admin Database Diagnostics & Migrations */}
      {isAdmin && dbStatus && (
        <div className="glass-panel rounded-2xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary">
              <Database className="w-4 h-4 text-cyber-cyan" /> Database Engine &amp; Migrations
            </div>
            <div className="flex items-center gap-3">
              <span className="font-mono text-[11px] text-ink-muted">
                {dbStatus.dialect.toUpperCase()} · {dbStatus.table_count} tables
                {dbStatus.database_size_kb !== null && ` · ${dbStatus.database_size_kb} KB`}
              </span>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const res = await api.pruneDatabase();
                    showToast(
                      `Pruned (>${res.retention_days}d): ${res.deleted_packets} pkts, ${res.deleted_flows} flows, ${res.deleted_notifications} notifs, ${res.deleted_audit_logs} audits.`,
                      'info'
                    );
                    const updatedDb = await api.getDbStatus();
                    setDbStatus(updatedDb);
                  } catch (err) {
                    showToast(err.message || 'Prune failed.', 'error');
                  }
                }}
                className="btn-ghost py-1 px-2.5 text-[11px]"
              >
                <Trash2 className="w-3 h-3" /> Prune Expired
              </button>
            </div>
          </div>
          <div className="text-xs text-ink-secondary">
            Password Hashing: <strong className="font-mono text-emerald-400">{dbStatus.password_hash_algorithm}</strong>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2.5 text-xs">
            {dbStatus.tables.map((t) => (
              <div key={t.table} className="flex items-center justify-between px-3 py-2 rounded-xl bg-midnight/60 border border-line">
                <span className="font-mono text-ink-secondary truncate">{t.table}</span>
                <span className="font-mono text-cyber-cyan font-semibold">{t.row_count}</span>
              </div>
            ))}
          </div>
          <div className="space-y-1.5 pt-2 border-t border-line">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Applied Migrations</div>
            {dbStatus.migrations.map((m) => (
              <div key={m.version} className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-ink-secondary">
                <span><span className="text-emerald-400">✓</span> {m.version} — {m.description}</span>
                <span className="text-ink-muted">{new Date(m.applied_at).toLocaleString()}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Admin Auth Audit Log */}
      {isAdmin && (
        <div className="glass-panel rounded-2xl p-6 space-y-3 overflow-x-auto">
          <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary border-b border-line pb-3">
            <History className="w-4 h-4 text-cyber-cyan" /> Authentication Audit Log (Latest {auditLogs.length})
          </div>
          <table className="w-full text-left text-xs min-w-[660px]">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                <th className="pb-2 pr-3">Time</th>
                <th className="pb-2 pr-3">Event</th>
                <th className="pb-2 pr-3">User</th>
                <th className="pb-2 pr-3">IP</th>
                <th className="pb-2 pr-3">Result</th>
                <th className="pb-2">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {auditLogs.map((a) => (
                <tr key={a.id}>
                  <td className="py-2 pr-3 font-mono text-ink-muted">{new Date(a.created_at).toLocaleString()}</td>
                  <td className="py-2 pr-3 font-mono text-cyber-cyan">{a.event_type}</td>
                  <td className="py-2 pr-3 font-mono text-ink-primary">{a.username}</td>
                  <td className="py-2 pr-3 font-mono text-ink-muted">{a.ip_address || '-'}</td>
                  <td className="py-2 pr-3">
                    <span className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${a.success ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10' : 'text-rose-400 border-rose-500/30 bg-rose-500/10'}`}>
                      {a.success ? 'OK' : 'FAIL'}
                    </span>
                  </td>
                  <td className="py-2 text-ink-secondary">{a.detail || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {modelInfo && (
        <div className="glass-panel rounded-2xl p-5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-ink-primary font-semibold">
            <Cpu className="w-4 h-4 text-cyber-cyan" /> Active ML Model
          </div>
          <span className="font-mono text-ink-secondary">
            {modelInfo.status === 'trained' ? `v${modelInfo.version} (${modelInfo.dataset_name})` : 'Model not trained'}
          </span>
        </div>
      )}
    </PageTransition>
  );
}
