import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ChevronLeft, ChevronRight, Download, Eye, Filter, Search } from 'lucide-react';
import { api } from '../services/api';
import { useToast } from '../hooks/useToast';
import { PageTransition } from '../animations/motion';
import { AnomalyBadge, ClassBadge, SeverityBadge, StatusBadge } from '../components/ui/Badges';
import { EmptyState, ErrorBanner, TableSkeleton } from '../components/ui/Feedback';
import { ThreatDrawer } from '../components/threats/ThreatDrawer';

export function ThreatsPage() {
  const { showToast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [data, setData] = useState({ total: 0, page: 1, page_size: 15, items: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [severity, setSeverity] = useState('All');
  const [statusFilter, setStatusFilter] = useState('All');
  const [category, setCategory] = useState('All');
  const [search, setSearch] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [page, setPage] = useState(1);

  const [selected, setSelected] = useState(null);
  const [updating, setUpdating] = useState(false);

  const fetchThreats = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.getThreats({
        severity,
        status: statusFilter,
        category,
        search,
        date_from: dateFrom,
        date_to: dateTo,
        page,
        page_size: 15,
      });
      setData(res);
    } catch (err) {
      setError(err.message || 'Failed to load threats.');
    } finally {
      setLoading(false);
    }
  }, [severity, statusFilter, category, search, dateFrom, dateTo, page]);

  useEffect(() => {
    const t = setTimeout(fetchThreats, 160);
    return () => clearTimeout(t);
  }, [fetchThreats]);

  useEffect(() => {
    const highlightId = searchParams.get('highlight');
    if (highlightId) {
      api
        .getThreatById(highlightId)
        .then((th) => setSelected(th))
        .catch(() => {})
        .finally(() => {
          searchParams.delete('highlight');
          setSearchParams(searchParams, { replace: true });
        });
    }
  }, [searchParams, setSearchParams]);

  useEffect(() => {
    const onWs = (e) => {
      if (e.detail?.type === 'threat_detected') fetchThreats();
    };
    window.addEventListener('sentinel:ws', onWs);
    return () => window.removeEventListener('sentinel:ws', onWs);
  }, [fetchThreats]);

  const handleUpdateStatus = async (newStatus, note) => {
    if (!selected) return;
    setUpdating(true);
    try {
      const updated = await api.updateThreatStatus(selected.id, newStatus, note);
      setSelected(updated);
      setData((prev) => ({
        ...prev,
        items: prev.items.map((item) => (item.id === updated.id ? updated : item)),
      }));
      showToast(`Alert ${updated.threat_code} marked as ${newStatus}.`, 'success');
    } catch (err) {
      showToast(err.message || 'Update failed.', 'error');
    } finally {
      setUpdating(false);
    }
  };

  const handleAddNote = async (content) => {
    if (!selected) return;
    setUpdating(true);
    try {
      await api.addThreatNote(selected.id, content);
      const refreshed = await api.getThreatById(selected.id);
      setSelected(refreshed);
      showToast('Investigation note saved.', 'success');
    } catch (err) {
      showToast(err.message || 'Failed to add note.', 'error');
    } finally {
      setUpdating(false);
    }
  };

  const handleExportCsv = async () => {
    try {
      const name = await api.exportReport('csv', 'all');
      showToast(`Exported ${name}`, 'success');
    } catch (err) {
      showToast(err.message || 'Export failed.', 'error');
    }
  };

  const totalPages = Math.max(1, Math.ceil((data.total || 0) / 15));

  return (
    <PageTransition className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
            Threat Investigation
          </h1>
          <p className="text-sm text-ink-secondary mt-1">
            Review potential ML-flagged alerts and maintain an auditable investigation log.
          </p>
        </div>
        <button type="button" onClick={handleExportCsv} className="btn-ghost text-xs">
          <Download className="w-3.5 h-3.5" />
          Export CSV
        </button>
      </div>

      <ErrorBanner message={error} onRetry={fetchThreats} />

      <div className="glass-panel rounded-2xl p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-3 items-end">
        <div className="lg:col-span-2">
          <label className="block text-[11px] font-medium text-ink-muted mb-1">Search IP / ID / Category</label>
          <div className="relative">
            <Search className="w-4 h-4 text-ink-muted absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
              placeholder="Search threat records..."
              className="soc-input pl-9 py-2 text-xs"
            />
          </div>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-ink-muted mb-1">Category</label>
          <select value={category} onChange={(e) => { setPage(1); setCategory(e.target.value); }} className="soc-input py-2 text-xs">
            <option value="All">All</option>
            <option value="DoS">DoS</option>
            <option value="DDoS">DDoS</option>
            <option value="Brute Force">Brute Force</option>
            <option value="Port Scan">Port Scan</option>
            <option value="Botnet">Botnet</option>
            <option value="Other Suspicious">Other Suspicious</option>
            <option value="Benign">Benign (Anomaly)</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-ink-muted mb-1">Severity</label>
          <select value={severity} onChange={(e) => { setPage(1); setSeverity(e.target.value); }} className="soc-input py-2 text-xs">
            <option value="All">All</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-ink-muted mb-1">Status</label>
          <select value={statusFilter} onChange={(e) => { setPage(1); setStatusFilter(e.target.value); }} className="soc-input py-2 text-xs">
            <option value="All">All</option>
            <option value="Open">Open</option>
            <option value="Investigating">Investigating</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-ink-muted mb-1">From</label>
          <input type="date" value={dateFrom} onChange={(e) => { setPage(1); setDateFrom(e.target.value); }} className="soc-input py-2 text-xs" />
        </div>
        <div>
          <label className="block text-[11px] font-medium text-ink-muted mb-1">To</label>
          <input type="date" value={dateTo} onChange={(e) => { setPage(1); setDateTo(e.target.value); }} className="soc-input py-2 text-xs" />
        </div>
      </div>

      <div className="glass-panel rounded-2xl p-5">
        <div className="flex items-center gap-2 text-xs text-ink-muted mb-4">
          <Filter className="w-3.5 h-3.5 text-cyber-cyan" />
          <span><strong className="font-mono text-ink-primary">{data.total}</strong> recorded alerts</span>
        </div>

        {loading ? (
          <TableSkeleton rows={6} />
        ) : data.items.length === 0 ? (
          <EmptyState
            title="No threats detected in the selected period"
            description="Only genuine alerts generated by a trained ML model on real captured or uploaded flows appear here."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs min-w-[860px]">
              <thead>
                <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                  <th className="pb-2.5 pr-3">Threat ID</th>
                  <th className="pb-2.5 pr-3">Prediction</th>
                  <th className="pb-2.5 pr-3">Source → Dest</th>
                  <th className="pb-2.5 pr-3">Model</th>
                  <th className="pb-2.5 pr-3">Conf.</th>
                  <th className="pb-2.5 pr-3">Anomaly</th>
                  <th className="pb-2.5 pr-3">Severity</th>
                  <th className="pb-2.5 pr-3">Status</th>
                  <th className="pb-2.5 pr-3">Detected</th>
                  <th className="pb-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {data.items.map((t) => (
                  <tr key={t.id} onClick={() => setSelected(t)} className="hover:bg-surface-hover cursor-pointer">
                    <td className="py-3 pr-3 font-mono text-cyber-cyan">{t.threat_code}</td>
                    <td className="py-3 pr-3"><ClassBadge value={t.predicted_category} /></td>
                    <td className="py-3 pr-3 font-mono text-ink-primary">{t.src_ip} → {t.dst_ip}:{t.dst_port}</td>
                    <td className="py-3 pr-3 font-mono text-ink-muted">v{t.model_version}</td>
                    <td className="py-3 pr-3 font-mono text-ink-secondary">
                      {t.prediction_confidence !== null ? `${(t.prediction_confidence * 100).toFixed(1)}%` : 'N/A'}
                    </td>
                    <td className="py-3 pr-3"><AnomalyBadge isAnomaly={t.is_anomaly} /></td>
                    <td className="py-3 pr-3"><SeverityBadge value={t.severity} /></td>
                    <td className="py-3 pr-3"><StatusBadge value={t.status} /></td>
                    <td className="py-3 pr-3 font-mono text-ink-muted whitespace-nowrap">
                      {t.detected_at ? new Date(t.detected_at).toLocaleString() : '-'}
                    </td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={(e) => { e.stopPropagation(); setSelected(t); }}
                        className="btn-ghost py-1 px-2.5 text-xs"
                      >
                        <Eye className="w-3.5 h-3.5" /> Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="mt-4 pt-3 border-t border-line flex items-center justify-between text-xs text-ink-muted">
          <span>Page <strong className="font-mono text-ink-primary">{page}</strong> / {totalPages}</span>
          <div className="flex gap-1.5">
            <button type="button" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))} className="btn-ghost py-1 px-2 text-xs">
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))} className="btn-ghost py-1 px-2 text-xs">
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      <ThreatDrawer
        threat={selected}
        onClose={() => setSelected(null)}
        onUpdateStatus={handleUpdateStatus}
        onAddNote={handleAddNote}
        updating={updating}
      />
    </PageTransition>
  );
}
