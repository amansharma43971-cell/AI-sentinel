import React, { useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  Award,
  BarChart3,
  CheckCircle2,
  Cpu,
  Database,
  Loader2,
  ShieldCheck,
  Target,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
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

export function ModelAnalyticsPage() {
  const { isAdmin } = useAuth();
  const { showToast } = useToast();
  const fileRef = useRef(null);

  const [state, setState] = useState({ status: 'loading', metrics: null, message: '' });
  const [datasets, setDatasets] = useState([]);
  const [history, setHistory] = useState([]);
  const [job, setJob] = useState({ status: 'idle' });
  const [error, setError] = useState('');

  const loadAll = async () => {
    setError('');
    try {
      const [m, d, h, t] = await Promise.all([
        api.getModelMetrics(),
        api.getDatasets(),
        api.getModelHistory(),
        api.getTrainingStatus(),
      ]);
      setState(m);
      setDatasets(d.items || []);
      setHistory(h.items || []);
      setJob(t);
    } catch (err) {
      setError(err.message || 'Unable to fetch model status.');
    }
  };

  useEffect(() => {
    loadAll();
    const onWs = (e) => {
      const { type, data } = e.detail || {};
      if (type === 'model_training_status' && data) {
        setJob(data);
        if (data.status === 'completed') {
          showToast(`Training completed: model v${data.version} is active.`, 'success', 6000);
          loadAll();
        } else if (data.status === 'failed') {
          showToast(`Training failed: ${data.error}`, 'error', 7000);
        }
      } else if (type === 'model_updated') {
        loadAll();
      }
    };
    window.addEventListener('sentinel:ws', onWs);
    return () => window.removeEventListener('sentinel:ws', onWs);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const training = job.status === 'running';

  const handleUploadAndTrain = async (file) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.csv')) {
      showToast('Upload a labeled .csv dataset (e.g., CIC-IDS2017).', 'error');
      return;
    }
    try {
      const up = await api.uploadCsv(file);
      if (!up.has_label_column) {
        showToast('Training requires a label column (e.g., Label, attack_cat, class).', 'error', 6000);
        return;
      }
      const res = await api.trainModel({ batch_id: up.batch_id });
      setJob(res.job);
      showToast(res.message, 'info', 5000);
    } catch (err) {
      showToast(err.message || 'Training failed to start.', 'error', 7000);
    }
  };

  const handleTrainFromDisk = async (filename) => {
    try {
      const res = await api.trainModel({ dataset_filename: filename });
      setJob(res.job);
      showToast(res.message, 'info', 5000);
    } catch (err) {
      showToast(err.message || 'Training failed to start.', 'error', 7000);
    }
  };

  const handleActivate = async (h) => {
    try {
      const res = await api.activateModel(h.id);
      showToast(res.message, 'success');
      await loadAll();
    } catch (err) {
      showToast(err.message || 'Could not switch model version.', 'error');
    }
  };

  const handleDeleteModel = async (h) => {
    try {
      const res = await api.deleteModel(h.id);
      showToast(res.message, 'info');
      await loadAll();
    } catch (err) {
      showToast(err.message || 'Could not delete model version.', 'error');
    }
  };

  if (state.status === 'loading') {
    return (
      <PageTransition>
        <DashboardSkeleton />
      </PageTransition>
    );
  }

  const metrics = state.metrics;

  return (
    <PageTransition className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
            AI Models &amp; Training
          </h1>
          <p className="text-sm text-ink-secondary mt-1">
            Train strictly on real labeled datasets (CIC-IDS2017 compatible). Zero synthetic metrics.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <input
            ref={fileRef}
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => handleUploadAndTrain(e.target.files?.[0])}
          />
          <button
            type="button"
            disabled={!isAdmin || training}
            title={!isAdmin ? 'Administrator role required to train models.' : undefined}
            onClick={() => fileRef.current?.click()}
            className="btn-primary text-xs"
          >
            {training ? <Loader2 className="w-4 h-4 animate-spin" /> : <UploadCloud className="w-4 h-4" />}
            {training ? 'Training Pipeline...' : 'Upload Labeled CSV & Train'}
          </button>
        </div>
      </div>

      {!isAdmin && (
        <div className="rounded-2xl border border-line bg-surface-elevated/70 px-4 py-3 text-xs text-ink-secondary">
          Read-only view: administrator role is required to train, activate, or delete ML models.
        </div>
      )}

      <ErrorBanner message={error} onRetry={loadAll} />

      {/* Datasets detected on disk */}
      <div className="glass-panel rounded-2xl p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary">
          <Database className="w-4 h-4 text-cyber-cyan" />
          Datasets in <code className="font-mono text-xs text-cyber-cyan">backend/datasets/</code>
        </div>
        {datasets.length === 0 ? (
          <p className="text-xs text-ink-muted">
            Dataset unavailable. Place a real CIC-IDS2017 CSV file into <code className="font-mono">backend/datasets/</code> or click &ldquo;Upload Labeled CSV &amp; Train&rdquo; above.
          </p>
        ) : (
          <div className="space-y-2">
            {datasets.map((d) => (
              <div key={d.filename} className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl bg-midnight/60 border border-line text-xs">
                <div>
                  <span className="font-mono text-ink-primary font-medium">{d.filename}</span>
                  <span className="ml-2 text-ink-muted font-mono">{d.size_mb} MB</span>
                </div>
                <button
                  type="button"
                  disabled={!isAdmin || training}
                  title={!isAdmin ? 'Administrator role required to train models.' : undefined}
                  onClick={() => handleTrainFromDisk(d.filename)}
                  className="btn-blue text-xs py-1.5 px-3"
                >
                  <Cpu className="w-3.5 h-3.5" /> Train on Dataset
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {!metrics ? (
        <div className="glass-panel rounded-2xl">
          <EmptyState
            icon={Cpu}
            title="Model not trained"
            description="No trained ML model exists in the registry yet. Upload a real labeled cybersecurity CSV (e.g., CIC-IDS2017) to train Random Forest + Isolation Forest and view real held-out evaluation metrics."
          />
        </div>
      ) : (
        <>
          <div className="glass-panel rounded-2xl p-4 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 font-mono text-ink-primary">
              <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px]">ACTIVE</span>
              <span className="text-cyber-cyan font-semibold">Model v{metrics.version}</span>
              <span className="text-ink-muted">· {metrics.dataset_name}</span>
            </div>
            <div className="font-mono text-ink-secondary">
              Trained: {metrics.trained_at ? new Date(metrics.trained_at).toLocaleString() : 'N/A'}
            </div>
          </div>

          <div className="rounded-2xl border border-cyber-cyan/25 bg-cyber-cyan/6 p-4 flex items-start gap-3 text-xs">
            <AlertTriangle className="w-5 h-5 text-cyber-cyan shrink-0 mt-0.5" />
            <p className="text-ink-secondary leading-relaxed">{metrics.evaluation_note}</p>
          </div>

          <motion.div variants={staggerContainer} initial="initial" animate="animate" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <StatCard title="Accuracy" value={String(metrics.accuracy)} subtitle={`${(metrics.accuracy * 100).toFixed(3)}% · ${metrics.test_samples} test rows`} icon={Award} accent="blue" />
            <StatCard title="Precision (Macro)" value={String(metrics.precision_macro)} subtitle={`Weighted: ${metrics.precision_weighted}`} icon={Target} accent="cyan" />
            <StatCard title="Recall (Macro)" value={String(metrics.recall_macro)} subtitle={`Weighted: ${metrics.recall_weighted}`} icon={ShieldCheck} accent="emerald" />
            <StatCard title="F1-Score (Macro)" value={String(metrics.f1_macro)} subtitle={`Weighted: ${metrics.f1_weighted}`} icon={BarChart3} accent="violet" />
          </motion.div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="glass-panel rounded-2xl p-5">
              <div className="text-xs uppercase tracking-wider text-ink-muted">Isolation Forest — Attacks Flagged (Unsupervised)</div>
              <div className="text-2xl font-mono font-semibold text-cyber-cyan mt-1">
                {metrics.anomaly_flagged_rate_attacks !== null ? `${metrics.anomaly_flagged_rate_attacks} (${(metrics.anomaly_flagged_rate_attacks * 100).toFixed(3)}%)` : 'N/A'}
              </div>
              <p className="text-xs text-ink-muted mt-1">Kept strictly separate from supervised classification labels</p>
            </div>
            <div className="glass-panel rounded-2xl p-5">
              <div className="text-xs uppercase tracking-wider text-ink-muted">Isolation Forest — Benign Flagged Rate (FPR)</div>
              <div className="text-2xl font-mono font-semibold text-emerald-400 mt-1">
                {metrics.anomaly_flagged_rate_benign !== null ? `${metrics.anomaly_flagged_rate_benign} (${(metrics.anomaly_flagged_rate_benign * 100).toFixed(3)}%)` : 'N/A'}
              </div>
              <p className="text-xs text-ink-muted mt-1">Calibration: <code className="font-mono">{metrics.calibration_method}</code></p>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
            <div className="glass-panel rounded-2xl p-5 overflow-x-auto">
              <h2 className="text-sm font-semibold text-ink-primary mb-3">Confusion Matrix (v{metrics.version})</h2>
              <table className="w-full text-center text-xs border-separate border-spacing-1">
                <thead>
                  <tr>
                    <th className="p-2 text-left text-[10px] text-ink-muted">Actual \ Pred</th>
                    {metrics.classes.map((c) => <th key={c} className="p-2 text-[11px] text-ink-secondary">{c}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {metrics.confusion_matrix.map((row, r) => {
                    const max = Math.max(1, ...metrics.confusion_matrix.flat());
                    return (
                      <tr key={metrics.classes[r]}>
                        <td className="p-2 text-left font-medium text-ink-primary">{metrics.classes[r]}</td>
                        {row.map((v, c) => (
                          <td
                            key={`${r}-${c}`}
                            className="p-2 font-mono font-semibold rounded-lg"
                            style={{
                              backgroundColor: v === 0 ? 'rgba(17,25,43,0.5)' : r === c ? `rgba(0,217,255,${0.2 + (v / max) * 0.6})` : `rgba(244,63,94,${0.2 + (v / max) * 0.6})`,
                              color: v > 0 ? '#F8FAFC' : '#475569',
                            }}
                          >
                            {v}
                          </td>
                        ))}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="glass-panel rounded-2xl p-5">
              <h2 className="text-sm font-semibold text-ink-primary mb-3">Top Feature Importances</h2>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={(metrics.feature_importances || []).slice(0, 9)} layout="vertical" margin={{ left: 26, right: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" horizontal={false} />
                    <XAxis type="number" stroke="#64748B" fontSize={11} />
                    <YAxis type="category" dataKey="feature" stroke="#94A3B8" fontSize={10} width={140} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="importance" fill="#3B82F6" radius={[0, 6, 6, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="glass-panel rounded-2xl p-5 overflow-x-auto">
            <h2 className="text-sm font-semibold text-ink-primary mb-3">Per-Class Classification Report</h2>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                  <th className="pb-2 pr-3">Class</th>
                  <th className="pb-2 pr-3">Precision</th>
                  <th className="pb-2 pr-3">Recall</th>
                  <th className="pb-2 pr-3">F1-Score</th>
                  <th className="pb-2 text-right">Support</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {metrics.classes.map((cls) => {
                  const row = metrics.classification_report?.[cls] || {};
                  return (
                    <tr key={cls}>
                      <td className="py-2 pr-3 font-medium text-ink-primary">{cls}</td>
                      <td className="py-2 pr-3 font-mono text-cyber-cyan">{row.precision !== undefined ? row.precision.toFixed(5) : 'N/A'}</td>
                      <td className="py-2 pr-3 font-mono text-emerald-400">{row.recall !== undefined ? row.recall.toFixed(5) : 'N/A'}</td>
                      <td className="py-2 pr-3 font-mono text-ink-primary">{row['f1-score'] !== undefined ? row['f1-score'].toFixed(5) : 'N/A'}</td>
                      <td className="py-2 text-right font-mono text-ink-muted">{row.support ?? 0}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <p className="text-[11px] text-ink-muted mt-3">{metrics.notes}</p>
          </div>
        </>
      )}

      {history.length > 0 && (
        <div className="glass-panel rounded-2xl p-5 overflow-x-auto">
          <h2 className="text-sm font-semibold text-ink-primary mb-3">Model Registry History</h2>
          <table className="w-full text-left text-xs min-w-[600px]">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                <th className="pb-2 pr-3">Version</th>
                <th className="pb-2 pr-3">Dataset</th>
                <th className="pb-2 pr-3">Calibration</th>
                <th className="pb-2 pr-3">Accuracy</th>
                <th className="pb-2 pr-3">Trained At</th>
                {isAdmin && <th className="pb-2 text-right">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {history.map((h) => (
                <tr key={h.id}>
                  <td className="py-2 pr-3 font-mono text-cyber-cyan">
                    v{h.version}
                    {h.is_active && <span className="ml-2 text-[9px] px-1.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">ACTIVE</span>}
                  </td>
                  <td className="py-2 pr-3 font-mono text-ink-secondary">{h.dataset_name}</td>
                  <td className="py-2 pr-3 font-mono text-ink-muted">{h.calibration_method}</td>
                  <td className="py-2 pr-3 font-mono text-ink-primary">{h.accuracy !== null ? `${(h.accuracy * 100).toFixed(2)}%` : 'N/A'}</td>
                  <td className="py-2 pr-3 font-mono text-ink-muted">{new Date(h.trained_at).toLocaleString()}</td>
                  {isAdmin && (
                    <td className="py-2 text-right space-x-1.5">
                      {!h.is_active && (
                        <>
                          <button type="button" onClick={() => handleActivate(h)} className="btn-ghost py-1 px-2 text-[11px] text-emerald-400" title="Activate version">
                            <CheckCircle2 className="w-3.5 h-3.5" /> Activate
                          </button>
                          <button type="button" onClick={() => handleDeleteModel(h)} className="btn-ghost py-1 px-2 text-[11px] text-rose-400" title="Delete version">
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </PageTransition>
  );
}
