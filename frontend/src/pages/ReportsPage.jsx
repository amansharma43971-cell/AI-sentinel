import React, { useCallback, useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Download,
  FileSpreadsheet,
  FileText,
  Loader2,
  ShieldAlert,
  Trash2,
  TrendingUp,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { PageTransition, staggerContainer } from '../animations/motion';
import { StatCard } from '../components/ui/StatCard';
import { DashboardSkeleton, EmptyState, ErrorBanner } from '../components/ui/Feedback';

const TOOLTIP_STYLE = {
  backgroundColor: 'rgba(13, 19, 32, 0.96)',
  border: '1px solid rgba(148, 163, 184, 0.22)',
  borderRadius: '12px',
  color: '#F1F5F9',
  fontSize: '12px',
};

export function ReportsPage() {
  const { isAdmin } = useAuth();
  const { showToast } = useToast();
  const [period, setPeriod] = useState('weekly');
  const [summary, setSummary] = useState(null);
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [s, h] = await Promise.all([api.getReportSummary(period), api.listReports()]);
      setSummary(s);
      setHistory(h.items || []);
    } catch (err) {
      setError(err.message || 'Failed to load reports.');
    } finally {
      setLoading(false);
    }
  }, [period]);

  useEffect(() => {
    load();
  }, [load]);

  const handleExport = async (fmt) => {
    setExporting(fmt);
    try {
      const name = await api.exportReport(fmt, period);
      showToast(`Generated and saved ${name}`, 'success');
      const h = await api.listReports();
      setHistory(h.items || []);
    } catch (err) {
      showToast(err.message || 'Export failed.', 'error');
    } finally {
      setExporting('');
    }
  };

  const handleDownloadSaved = async (r) => {
    try {
      const name = await api.downloadSavedReport(r.id, r.filename);
      showToast(`Downloaded ${name}`, 'success');
    } catch (err) {
      showToast(err.message || 'Failed to download saved report.', 'error');
    }
  };

  const handleDeleteSaved = async (r) => {
    try {
      await api.deleteReport(r.id);
      setHistory((prev) => prev.filter((item) => item.id !== r.id));
      showToast(`Deleted report ${r.report_code}.`, 'info');
    } catch (err) {
      showToast(err.message || 'Failed to delete report.', 'error');
    }
  };

  return (
    <PageTransition className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
            Reports
          </h1>
          <p className="text-sm text-ink-secondary mt-1">
            Generate daily, weekly, and monthly reports from real database records with saved history.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={Boolean(exporting)} onClick={() => handleExport('csv')} className="btn-ghost text-xs">
            {exporting === 'csv' ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileSpreadsheet className="w-4 h-4 text-emerald-400" />}
            Generate CSV
          </button>
          <button type="button" disabled={Boolean(exporting)} onClick={() => handleExport('pdf')} className="btn-primary text-xs">
            {exporting === 'pdf' ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
            Generate PDF
          </button>
        </div>
      </div>

      <div className="inline-flex items-center gap-1 bg-surface border border-line p-1 rounded-xl">
        {[
          ['daily', 'Daily (24h)'],
          ['weekly', 'Weekly (7d)'],
          ['monthly', 'Monthly (30d)'],
          ['all', 'All History'],
        ].map(([k, label]) => (
          <button
            key={k}
            type="button"
            onClick={() => setPeriod(k)}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
              period === k
                ? 'bg-cyber-cyan/12 text-cyber-cyan border border-cyber-cyan/30'
                : 'text-ink-muted hover:text-ink-primary border border-transparent'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      <ErrorBanner message={error} onRetry={load} />

      {loading ? (
        <DashboardSkeleton />
      ) : summary ? (
        <>
          <div className="text-xs text-ink-muted font-mono">
            Data Source: <span className="text-ink-primary">{summary.data_source}</span>
            {' · '}
            Model: <span className="text-cyber-cyan">{summary.model_version ? `v${summary.model_version}` : 'Model not trained'}</span>
          </div>

          <motion.div variants={staggerContainer} initial="initial" animate="animate" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <StatCard title="Observed Flows" numericValue={summary.total_flows} subtitle={summary.period_label} icon={FileText} accent="blue" />
            <StatCard title="Potential Threats" numericValue={summary.total_threats} subtitle={`${summary.status_counts.Open} open`} icon={ShieldAlert} accent="amber" />
            <StatCard title="Critical & High" numericValue={summary.severity_counts.Critical + summary.severity_counts.High} subtitle={`${summary.severity_counts.Critical} critical`} icon={TrendingUp} accent="rose" />
            <StatCard title="IF Anomalies" numericValue={summary.anomalies_detected} subtitle={`${summary.unclassified_flows} unclassified flows`} icon={FileText} accent="cyan" />
          </motion.div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
            <div className="glass-panel rounded-2xl p-5">
              <h2 className="text-sm font-semibold text-ink-primary mb-3">Threat Category Summary</h2>
              <div className="h-60 w-full">
                {(summary.category_counts || []).length === 0 ? (
                  <EmptyState title="No threats detected in the selected period" />
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={summary.category_counts}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                      <XAxis dataKey="category" stroke="#94A3B8" fontSize={11} tickLine={false} axisLine={false} />
                      <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                      <Bar dataKey="count" name="Alerts" fill="#00D9FF" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </div>

            <div className="glass-panel rounded-2xl p-5">
              <h2 className="text-sm font-semibold text-ink-primary mb-3">Top Alert Source IPs</h2>
              {(summary.top_source_ips || []).length === 0 ? (
                <EmptyState title="No alert source IPs in period" />
              ) : (
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                      <th className="pb-2 pr-3">Source IP</th>
                      <th className="pb-2 text-right">Alerts</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/60">
                    {summary.top_source_ips.map((r) => (
                      <tr key={r.ip}>
                        <td className="py-2.5 pr-3 font-mono text-ink-primary">{r.ip}</td>
                        <td className="py-2.5 text-right font-mono text-cyber-cyan font-semibold">{r.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      ) : null}

      <div className="glass-panel rounded-2xl p-5 overflow-x-auto">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h2 className="text-sm font-semibold text-ink-primary">Generated Reports Archive</h2>
          {!isAdmin && (
            <span className="text-[11px] text-ink-muted">Administrator role required to delete archived reports.</span>
          )}
        </div>
        {history.length === 0 ? (
          <EmptyState
            icon={FileText}
            title="No reports generated"
            description="Generate a daily, weekly, or monthly CSV/PDF report above to archive and download it."
          />
        ) : (
          <table className="w-full text-left text-xs min-w-[700px]">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                <th className="pb-2 pr-3">Code</th>
                <th className="pb-2 pr-3">Period</th>
                <th className="pb-2 pr-3">Format</th>
                <th className="pb-2 pr-3">Data Source</th>
                <th className="pb-2 pr-3">Flows / Threats</th>
                <th className="pb-2 pr-3">Created</th>
                <th className="pb-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {history.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 pr-3 font-mono text-cyber-cyan">{r.report_code}</td>
                  <td className="py-2.5 pr-3 capitalize text-ink-primary">{r.period}</td>
                  <td className="py-2.5 pr-3 font-mono uppercase text-ink-secondary">{r.format}</td>
                  <td className="py-2.5 pr-3 text-ink-muted">{r.data_source}</td>
                  <td className="py-2.5 pr-3 font-mono text-ink-secondary">{r.total_flows} / {r.total_threats}</td>
                  <td className="py-2.5 pr-3 font-mono text-ink-muted">{new Date(r.created_at).toLocaleString()}</td>
                  <td className="py-2.5 text-right space-x-1.5">
                    <button type="button" onClick={() => handleDownloadSaved(r)} className="btn-ghost py-1 px-2 text-xs" title="Download">
                      <Download className="w-3.5 h-3.5" />
                    </button>
                    {isAdmin && (
                      <button type="button" onClick={() => handleDeleteSaved(r)} className="btn-ghost py-1 px-2 text-xs text-rose-400" title="Delete report">
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </PageTransition>
  );
}
