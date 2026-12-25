import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  Activity,
  Cpu,
  Network,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { PageTransition, staggerContainer } from '../animations/motion';
import { StatCard } from '../components/ui/StatCard';
import { ClassBadge, MonitorStatusBadge, SeverityBadge, StatusBadge } from '../components/ui/Badges';
import { DashboardSkeleton, EmptyState, ErrorBanner } from '../components/ui/Feedback';

const DONUT_COLORS = ['#00D9FF', '#3B82F6', '#8B5CF6', '#F59E0B', '#F97316', '#F43F5E'];

const TOOLTIP_STYLE = {
  backgroundColor: 'rgba(13, 19, 32, 0.96)',
  border: '1px solid rgba(148, 163, 184, 0.22)',
  borderRadius: '12px',
  color: '#F1F5F9',
  fontSize: '12px',
};

export function DashboardPage() {
  const navigate = useNavigate();
  const [windowRange, setWindowRange] = useState('24h');
  const [stats, setStats] = useState(null);
  const [traffic, setTraffic] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(
    async (silent = false) => {
      if (silent) setRefreshing(true);
      else setLoading(true);
      setError('');
      try {
        const [s, t] = await Promise.all([
          api.getDashboardStats(windowRange),
          api.getDashboardTraffic(windowRange),
        ]);
        setStats(s);
        setTraffic(t.points || []);
      } catch (err) {
        setError(err.message || 'Unable to load dashboard telemetry.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [windowRange]
  );

  useEffect(() => {
    load(false);
  }, [load]);

  // Real-time refresh only when real backend WS events arrive
  useEffect(() => {
    const onWs = (e) => {
      const type = e.detail?.type;
      if (['network_flow', 'threat_detected', 'monitoring_status', 'model_updated'].includes(type)) {
        load(true);
      }
    };
    window.addEventListener('sentinel:ws', onWs);
    return () => window.removeEventListener('sentinel:ws', onWs);
  }, [load]);

  if (loading && !stats) {
    return (
      <PageTransition>
        <DashboardSkeleton />
      </PageTransition>
    );
  }

  return (
    <PageTransition className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 flex-wrap">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
              Security Overview
            </h1>
            <MonitorStatusBadge status={stats?.monitoring_status || 'inactive'} />
          </div>
          <p className="text-sm text-ink-secondary mt-1">
            All metrics reflect real database records and genuine model evaluations only.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1 bg-surface p-1 rounded-xl border border-line">
            {['1h', '24h', '7d', '30d'].map((w) => (
              <button
                key={w}
                type="button"
                onClick={() => setWindowRange(w)}
                className={`px-3 py-1 rounded-lg text-xs font-mono transition-colors ${
                  windowRange === w
                    ? 'text-cyber-cyan bg-cyber-cyan/12 border border-cyber-cyan/30'
                    : 'text-ink-muted hover:text-ink-primary border border-transparent'
                }`}
              >
                {w}
              </button>
            ))}
          </div>
          <button type="button" onClick={() => load(true)} disabled={refreshing} className="btn-ghost text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      <ErrorBanner message={error} onRetry={() => load(false)} />

      {/* Honest Model Status Notice when Untrained */}
      {stats?.model_status !== 'trained' && (
        <div className="rounded-2xl border border-amber-500/30 bg-amber-500/8 p-4 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-200">
          <div className="flex items-center gap-2.5">
            <Cpu className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong className="text-amber-300">Model not trained.</strong> Upload a real labeled dataset
              (e.g., CIC-IDS2017 CSV) on the AI Models page to enable classification and anomaly detection.
            </span>
          </div>
          <button type="button" onClick={() => navigate('/model-analytics')} className="btn-ghost text-xs py-1.5 px-3">
            Go to AI Models
          </button>
        </div>
      )}

      {/* KPI Cards */}
      <motion.div
        variants={staggerContainer}
        initial="initial"
        animate="animate"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4"
      >
        <StatCard
          title="Observed Network Flows"
          numericValue={stats?.total_observed_flows ?? 0}
          subtitle={`${stats?.total_packet_metadata ?? 0} packet metadata rows`}
          icon={Network}
          accent="blue"
        />
        <StatCard
          title="Normal Classified Flows"
          numericValue={stats?.normal_classified_flows ?? 0}
          subtitle={
            stats?.unclassified_flows
              ? `${stats.unclassified_flows} unclassified`
              : stats?.model_status === 'trained'
              ? 'Benign predictions'
              : 'Model not trained'
          }
          icon={ShieldCheck}
          accent="emerald"
        />
        <StatCard
          title="Suspicious / High-Risk"
          numericValue={stats?.suspicious_classified_flows ?? 0}
          subtitle={`${stats?.high_risk_events ?? 0} high/critical · ${stats?.anomaly_count ?? 0} anomalies`}
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          title="Active Monitoring Sessions"
          numericValue={stats?.active_monitoring_sessions ?? 0}
          subtitle={
            stats?.model_status === 'trained' && stats.model_accuracy !== null
              ? `Model v${stats.model_version} · ${(stats.model_accuracy * 100).toFixed(1)}% eval acc`
              : 'Model not trained'
          }
          icon={Radio}
          accent={stats?.monitoring_status === 'active' ? 'emerald' : 'cyan'}
        />
      </motion.div>

      {/* Charts */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="glass-panel rounded-2xl p-5 xl:col-span-8">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-ink-primary">Traffic Volume ({windowRange})</h2>
            <p className="text-xs text-ink-muted mt-0.5">Normal vs. suspicious vs. unclassified observed flows</p>
          </div>
          <div className="h-72 w-full">
            {traffic.length === 0 ? (
              <EmptyState
                icon={Activity}
                title="No network events available"
                description={
                  stats?.monitoring_status === 'active'
                    ? 'Monitoring is active; awaiting captured packets to aggregate into flows.'
                    : 'Monitoring inactive. Start authorized packet capture or upload a real CICFlowMeter CSV.'
                }
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={traffic} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                  <XAxis dataKey="label" stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                  <Area type="monotone" dataKey="normal" name="Normal" stroke="#00D9FF" fill="#00D9FF" fillOpacity={0.18} strokeWidth={2} />
                  <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#F43F5E" fill="#F43F5E" fillOpacity={0.18} strokeWidth={2} />
                  <Area type="monotone" dataKey="unclassified" name="Unclassified" stroke="#8B5CF6" fill="#8B5CF6" fillOpacity={0.14} strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-5 xl:col-span-4">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-ink-primary">Threat Category Distribution</h2>
            <p className="text-xs text-ink-muted mt-0.5">From flagged database records</p>
          </div>
          <div className="h-72 w-full">
            {(stats?.threat_categories || []).length === 0 ? (
              <EmptyState
                title="No threats detected in the selected period"
                description={
                  stats?.monitoring_status !== 'active'
                    ? 'Note: Monitoring is currently inactive.'
                    : 'No flows have been flagged as potential threats.'
                }
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={stats.threat_categories}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="48%"
                    innerRadius={56}
                    outerRadius={88}
                    paddingAngle={3}
                  >
                    {stats.threat_categories.map((entry, idx) => (
                      <Cell key={entry.name} fill={DONUT_COLORS[idx % DONUT_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Protocol + Latest Events */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="glass-panel rounded-2xl p-5 xl:col-span-4">
          <h2 className="text-sm font-semibold text-ink-primary mb-1">Protocol Distribution</h2>
          <p className="text-xs text-ink-muted mb-4">Observed transport protocols</p>
          <div className="h-60 w-full">
            {(stats?.protocol_distribution || []).length === 0 ? (
              <EmptyState title="No network events available" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.protocol_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                  <XAxis dataKey="protocol" stroke="#94A3B8" fontSize={12} tickLine={false} axisLine={false} />
                  <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="count" name="Flows" fill="#3B82F6" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-5 xl:col-span-8">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-ink-primary">Latest Potential Threat Events</h2>
              <p className="text-xs text-ink-muted mt-0.5">Predictions are analytical indicators, not confirmed attacks</p>
            </div>
            <button type="button" onClick={() => navigate('/threats')} className="text-xs text-cyber-cyan hover:underline">
              View All
            </button>
          </div>

          {(stats?.latest_events || []).length === 0 ? (
            <EmptyState
              title="No threats detected in the selected period"
              description={
                stats?.total_observed_flows === 0
                  ? 'No network events available yet. Start authorized monitoring or analyze a CSV dataset.'
                  : 'Observed flows did not trigger threat or anomaly alerts.'
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs min-w-[600px]">
                <thead>
                  <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                    <th className="pb-2 pr-3">ID</th>
                    <th className="pb-2 pr-3">Prediction</th>
                    <th className="pb-2 pr-3">Source → Dest</th>
                    <th className="pb-2 pr-3">Severity</th>
                    <th className="pb-2 pr-3">Status</th>
                    <th className="pb-2 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {stats.latest_events.map((ev) => (
                    <tr key={ev.id} onClick={() => navigate(`/threats?highlight=${ev.id}`)} className="hover:bg-surface-hover cursor-pointer">
                      <td className="py-2.5 pr-3 font-mono text-cyber-cyan">{ev.threat_code}</td>
                      <td className="py-2.5 pr-3"><ClassBadge value={ev.predicted_category} /></td>
                      <td className="py-2.5 pr-3 font-mono text-ink-secondary">{ev.src_ip} → {ev.dst_ip}</td>
                      <td className="py-2.5 pr-3"><SeverityBadge value={ev.severity} /></td>
                      <td className="py-2.5 pr-3"><StatusBadge value={ev.status} /></td>
                      <td className="py-2.5 text-right font-mono text-ink-muted">{new Date(ev.detected_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </PageTransition>
  );
}
