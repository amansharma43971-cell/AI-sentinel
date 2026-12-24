import React, { useEffect, useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import { Activity, Globe, Network, RefreshCw, ShieldAlert } from 'lucide-react';
import {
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
import { DashboardSkeleton, EmptyState, ErrorBanner } from '../components/ui/Feedback';

const PIE_COLORS = ['#00D9FF', '#3B82F6', '#8B5CF6', '#F59E0B', '#10B981'];

const TOOLTIP_STYLE = {
  backgroundColor: 'rgba(13, 19, 32, 0.96)',
  border: '1px solid rgba(148, 163, 184, 0.22)',
  borderRadius: '12px',
  color: '#F1F5F9',
  fontSize: '12px',
};

export function NetworkAnalyticsPage() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.getMonitoringEvents(200);
      setEvents(res.events || []);
    } catch (err) {
      setError(err.message || 'Unable to load network analytics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const analytics = useMemo(() => {
    const protoMap = {};
    const srcMap = {};
    const portMap = {};
    let totalBytesPerS = 0;
    let totalPktsPerS = 0;
    let flaggedCount = 0;

    events.forEach((ev) => {
      const flagged =
        (ev.predicted_category && ev.predicted_category !== 'Benign') || ev.is_anomaly === true;
      if (flagged) flaggedCount += 1;

      const proto = ev.protocol || 'OTHER';
      if (!protoMap[proto]) protoMap[proto] = { name: proto, value: 0, normal: 0, flagged: 0 };
      protoMap[proto].value += 1;
      if (flagged) protoMap[proto].flagged += 1;
      else protoMap[proto].normal += 1;

      if (!srcMap[ev.src_ip]) srcMap[ev.src_ip] = { ip: ev.src_ip, flows: 0, flagged: 0 };
      srcMap[ev.src_ip].flows += 1;
      if (flagged) srcMap[ev.src_ip].flagged += 1;

      const pk = String(ev.dst_port || 0);
      if (!portMap[pk]) portMap[pk] = { port: pk, count: 0, flagged: 0 };
      portMap[pk].count += 1;
      if (flagged) portMap[pk].flagged += 1;

      totalBytesPerS += Number(ev.flow_bytes_per_s || 0);
      totalPktsPerS += Number(ev.flow_packets_per_s || 0);
    });

    const n = events.length || 1;
    return {
      total: events.length,
      flaggedCount,
      uniqueSources: Object.keys(srcMap).length,
      avgBytesPerS: events.length ? totalBytesPerS / n : 0,
      avgPktsPerS: events.length ? totalPktsPerS / n : 0,
      protocols: Object.values(protoMap),
      topSources: Object.values(srcMap).sort((a, b) => b.flows - a.flows).slice(0, 8),
      topPorts: Object.values(portMap).sort((a, b) => b.count - a.count).slice(0, 8),
    };
  }, [events]);

  if (loading) {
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
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
            Network Analytics
          </h1>
          <p className="text-sm text-ink-secondary mt-1">
            Real protocol distribution, top talkers, port exposure, and throughput from stored flows.
          </p>
        </div>
        <button type="button" onClick={load} className="btn-ghost text-xs">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <ErrorBanner message={error} onRetry={load} />

      <motion.div variants={staggerContainer} initial="initial" animate="animate" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard title="Observed Flows" numericValue={analytics.total} subtitle="Latest 200 DB records max" icon={Network} accent="blue" />
        <StatCard title="Unique Source IPs" numericValue={analytics.uniqueSources} subtitle="Observed endpoints" icon={Globe} accent="cyan" />
        <StatCard title="Avg Throughput" numericValue={Math.round(analytics.avgBytesPerS / 1024)} suffix=" KB/s" subtitle={`${Math.round(analytics.avgPktsPerS).toLocaleString()} avg pkts/s`} icon={Activity} accent="violet" />
        <StatCard title="Flagged Flows" numericValue={analytics.flaggedCount} subtitle="ML prediction or anomaly" icon={ShieldAlert} accent="rose" />
      </motion.div>

      {analytics.total === 0 ? (
        <div className="glass-panel rounded-2xl">
          <EmptyState
            icon={Network}
            title="No network events available"
            description="Capture authorized live traffic or upload a real CICFlowMeter CSV to inspect protocol mix, top talkers, and throughput."
          />
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            <div className="glass-panel rounded-2xl p-5 xl:col-span-4">
              <h2 className="text-sm font-semibold text-ink-primary mb-4">Protocol Mix</h2>
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={analytics.protocols} dataKey="value" nameKey="name" cx="50%" cy="48%" innerRadius={58} outerRadius={90} paddingAngle={3}>
                      {analytics.protocols.map((p, i) => <Cell key={p.name} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
                    </Pie>
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="glass-panel rounded-2xl p-5 xl:col-span-8">
              <h2 className="text-sm font-semibold text-ink-primary mb-4">Flagged vs. Normal by Protocol</h2>
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={analytics.protocols}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={12} tickLine={false} axisLine={false} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend wrapperStyle={{ fontSize: '12px' }} />
                    <Bar dataKey="normal" name="Normal / Unclassified" fill="#00D9FF" radius={[6, 6, 0, 0]} />
                    <Bar dataKey="flagged" name="Flagged" fill="#F43F5E" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
            <div className="glass-panel rounded-2xl p-5">
              <h2 className="text-sm font-semibold text-ink-primary mb-3">Top Source Endpoints</h2>
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                    <th className="pb-2 pr-3">Source IP</th>
                    <th className="pb-2 pr-3 text-right">Flows</th>
                    <th className="pb-2 text-right">Flagged</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {analytics.topSources.map((s) => (
                    <tr key={s.ip}>
                      <td className="py-2.5 pr-3 font-mono text-ink-primary">{s.ip}</td>
                      <td className="py-2.5 pr-3 text-right font-mono text-cyber-cyan">{s.flows}</td>
                      <td className="py-2.5 text-right font-mono text-rose-400">{s.flagged}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="glass-panel rounded-2xl p-5">
              <h2 className="text-sm font-semibold text-ink-primary mb-3">Most Observed Destination Ports</h2>
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                    <th className="pb-2 pr-3">Dst Port</th>
                    <th className="pb-2 pr-3 text-right">Flows</th>
                    <th className="pb-2 text-right">Flagged</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {analytics.topPorts.map((p) => (
                    <tr key={p.port}>
                      <td className="py-2.5 pr-3 font-mono text-ink-primary">:{p.port}</td>
                      <td className="py-2.5 pr-3 text-right font-mono text-cyber-blue">{p.count}</td>
                      <td className="py-2.5 text-right font-mono text-amber-400">{p.flagged}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </PageTransition>
  );
}
