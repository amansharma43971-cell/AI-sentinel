import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  CheckCircle2,
  Cpu,
  History,
  Loader2,
  Play,
  ShieldAlert,
  UploadCloud,
} from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { PageTransition } from '../animations/motion';
import { AnomalyBadge, ClassBadge, SeverityBadge } from '../components/ui/Badges';
import { EmptyState } from '../components/ui/Feedback';

export function DetectionPage() {
  const { isAdmin } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const fileRef = useRef(null);

  const [modelStatus, setModelStatus] = useState('loading');
  const [modelMetrics, setModelMetrics] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadMeta, setUploadMeta] = useState(null);
  const [predicting, setPredicting] = useState(false);
  const [training, setTraining] = useState(false);
  const [result, setResult] = useState(null);
  const [featured, setFeatured] = useState(null);
  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(true);

  const loadHistory = async () => {
    setHistoryLoading(true);
    try {
      const res = await api.getDetectionHistory(40);
      setHistory(res.items || []);
    } catch {
      setHistory([]);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    api
      .getModelMetrics()
      .then((res) => {
        setModelStatus(res.status);
        setModelMetrics(res.metrics || null);
      })
      .catch(() => {
        setModelStatus('untrained');
        setModelMetrics(null);
      });
    loadHistory();
  }, []);

  const handleFile = async (file) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.csv')) {
      showToast('Only .csv files are permitted.', 'error');
      return;
    }
    setUploading(true);
    setResult(null);
    setFeatured(null);
    try {
      const meta = await api.uploadCsv(file);
      setUploadMeta(meta);
      showToast(meta.message, 'success');
    } catch (err) {
      setUploadMeta(null);
      showToast(err.message || 'CSV validation failed.', 'error');
    } finally {
      setUploading(false);
    }
  };

  const handlePredict = async () => {
    if (!uploadMeta?.batch_id) return;
    setPredicting(true);
    try {
      const res = await api.predictBatch(uploadMeta.batch_id, true);
      setResult(res);
      const highlight =
        res.predictions.find((p) => p.predicted_category !== 'Benign') || res.predictions[0] || null;
      setFeatured(highlight);
      showToast(`Analyzed ${res.total_predicted} real CSV flows.`, 'success');
      loadHistory();
    } catch (err) {
      showToast(err.message || 'Prediction failed.', 'error', 6000);
    } finally {
      setPredicting(false);
    }
  };

  const handleTrainFromUpload = async () => {
    if (!uploadMeta?.batch_id) return;
    setTraining(true);
    try {
      const res = await api.trainModel({ batch_id: uploadMeta.batch_id });
      showToast(res.message, 'info', 6000);
      navigate('/model-analytics');
    } catch (err) {
      showToast(err.message || 'Model training failed.', 'error', 7000);
    } finally {
      setTraining(false);
    }
  };

  return (
    <PageTransition className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
          Threat Detection
        </h1>
        <p className="text-sm text-ink-secondary mt-1">
          Upload real CIC-IDS2017 / CICFlowMeter CSV files for validated training or ML inference.
        </p>
      </div>

      {modelStatus === 'untrained' && (
        <div className="rounded-2xl border border-amber-500/30 bg-amber-500/8 p-4 flex items-center gap-3 text-xs text-amber-200">
          <Cpu className="w-4 h-4 text-amber-400 shrink-0" />
          <span>
            <strong className="text-amber-300">Model not trained.</strong> Upload a real labeled CSV
            (containing a <code className="font-mono">Label</code> column) below to train your first model version.
          </span>
        </div>
      )}

      {modelStatus === 'trained' && modelMetrics?.classification_report && (
        (() => {
          const report = modelMetrics.classification_report;
          const botP = report.Botnet?.precision;
          const otherP = report['Other Suspicious']?.precision;
          if (botP === undefined && otherP === undefined) return null;
          return (
            <div className="rounded-2xl border border-amber-500/30 bg-amber-500/8 p-4 flex items-start gap-3 text-xs text-amber-200">
              <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                <strong className="text-amber-300">Active model v{modelMetrics.version} precision notice:</strong>{' '}
                In held-out test results (<code>metadata.json</code>),{' '}
                {botP !== undefined && (
                  <><strong>Botnet</strong> precision is <code className="font-mono">{botP.toFixed(5)}</code> ({(botP * 100).toFixed(2)}%)</>
                )}
                {botP !== undefined && otherP !== undefined && ' and '}
                {otherP !== undefined && (
                  <><strong>Other Suspicious</strong> precision is <code className="font-mono">{otherP.toFixed(5)}</code> ({(otherP * 100).toFixed(2)}%)</>
                )}
                . Verify these predictions manually before escalating.
              </span>
            </div>
          );
        })()
      )}

      {/* Upload dropzone */}
      <div className="glass-panel rounded-2xl p-6 space-y-5">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            handleFile(e.dataTransfer.files?.[0]);
          }}
          onClick={() => fileRef.current?.click()}
          className={`border-2 border-dashed rounded-2xl p-10 text-center cursor-pointer transition-all ${
            dragActive ? 'border-cyber-cyan bg-cyber-cyan/10' : 'border-line-strong hover:border-cyber-cyan/60 bg-midnight/50'
          }`}
        >
          <input ref={fileRef} type="file" accept=".csv" className="hidden" onChange={(e) => handleFile(e.target.files?.[0])} />
          <div className="flex flex-col items-center gap-3">
            <div className="w-12 h-12 rounded-2xl bg-cyber-cyan/10 border border-cyber-cyan/30 flex items-center justify-center text-cyber-cyan">
              {uploading ? <Loader2 className="w-6 h-6 animate-spin" /> : <UploadCloud className="w-6 h-6" />}
            </div>
            <div>
              <p className="text-sm font-medium text-ink-primary">
                Drop a real CIC-IDS2017 or CICFlowMeter CSV here
              </p>
              <p className="text-xs text-ink-muted mt-1">
                Strict validation · SHA-256 checksum recorded · Max 100 MB · Never executes uploaded files
              </p>
            </div>
          </div>
        </div>

        {uploadMeta && (
          <div className="rounded-2xl border border-line bg-midnight/60 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <div className="text-sm font-semibold text-ink-primary">
                    {uploadMeta.filename} · <span className="font-mono text-cyber-cyan">{uploadMeta.batch_id}</span>
                  </div>
                  <p className="text-xs text-ink-muted mt-0.5">{uploadMeta.message}</p>
                  <p className="text-[10px] font-mono text-ink-muted mt-1">
                    SHA-256: {uploadMeta.file_sha256.slice(0, 24)}…
                  </p>
                  <div className="flex flex-wrap gap-2 mt-2 text-[11px] font-mono">
                    <span className="px-2 py-0.5 rounded-full bg-surface-elevated border border-line text-ink-secondary">
                      Rows: <strong className="text-ink-primary">{uploadMeta.total_rows}</strong>
                    </span>
                    <span className="px-2 py-0.5 rounded-full bg-surface-elevated border border-line text-ink-secondary">
                      Matched Columns: <strong className="text-cyber-cyan">{uploadMeta.columns_detected?.length ?? 0}</strong>
                    </span>
                    <span className="px-2 py-0.5 rounded-full bg-surface-elevated border border-line text-ink-secondary">
                      Missing Values: <strong className={uploadMeta.missing_values_count > 0 ? 'text-amber-300' : 'text-emerald-400'}>{uploadMeta.missing_values_count ?? 0}</strong>
                    </span>
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                {uploadMeta.has_label_column && (
                  <button
                    type="button"
                    onClick={handleTrainFromUpload}
                    disabled={!isAdmin || training}
                    title={!isAdmin ? 'Administrator role required to train models.' : undefined}
                    className="btn-blue text-xs"
                  >
                    {training ? <Loader2 className="w-4 h-4 animate-spin" /> : <Cpu className="w-4 h-4" />}
                    {training ? 'Training Model...' : 'Train New Model'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={handlePredict}
                  disabled={predicting || modelStatus !== 'trained'}
                  title={modelStatus !== 'trained' ? 'Train a model first' : 'Run inference'}
                  className="btn-primary text-xs"
                >
                  {predicting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                  Run AI Analysis
                </button>
              </div>
            </div>

            {!isAdmin && uploadMeta.has_label_column && (
              <p className="text-[11px] text-ink-muted">
                Administrator role required to train a new model from this CSV. Analysts can still run AI analysis when a model is trained.
              </p>
            )}

            {uploadMeta.preview_rows?.length > 0 && (
              <div className="overflow-x-auto pt-3 border-t border-line">
                <table className="w-full text-left text-[11px] font-mono min-w-[600px]">
                  <thead>
                    <tr className="text-ink-muted border-b border-line">
                      {Object.keys(uploadMeta.preview_rows[0]).map((c) => (
                        <th key={c} className="pb-1.5 pr-4 font-medium">{c}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/50">
                    {uploadMeta.preview_rows.map((r, i) => (
                      <tr key={i}>
                        {Object.values(r).map((v, j) => (
                          <td key={j} className="py-1.5 pr-4 text-ink-secondary">{String(v)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Featured prediction card */}
      <AnimatePresence>
        {featured && (
          <motion.div
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="glass-panel rounded-2xl p-6 border-cyber-cyan/30 space-y-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="w-5 h-5 text-cyber-cyan" />
                <div>
                  <div className="text-[10px] font-mono uppercase tracking-[0.18em] text-cyber-cyan">
                    ML Prediction Result — Not Confirmed Attack
                  </div>
                  <h3 className="text-base font-semibold text-ink-primary">
                    {featured.predicted_category} (Model v{featured.model_version})
                  </h3>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <SeverityBadge value={featured.risk_level} />
                <AnomalyBadge isAnomaly={featured.is_anomaly} />
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Confidence ({result?.calibration_method})</div>
                <div className="font-mono text-base font-semibold text-cyber-cyan mt-0.5">
                  {featured.prediction_confidence !== null && featured.prediction_confidence !== undefined
                    ? `${(featured.prediction_confidence * 100).toFixed(1)}%`
                    : 'N/A'}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Anomaly Score (IF)</div>
                <div className="font-mono text-base font-semibold text-ink-primary mt-0.5">
                  {featured.anomaly_score !== null && featured.anomaly_score !== undefined
                    ? featured.anomaly_score.toFixed(4)
                    : 'N/A'}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Source IP</div>
                <div className="font-mono text-ink-primary mt-1">{featured.src_ip}</div>
              </div>
              <div className="p-3 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Destination</div>
                <div className="font-mono text-ink-primary mt-1">{featured.dst_ip}:{featured.dst_port}</div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Prediction Timestamp</div>
                <div className="font-mono text-ink-primary mt-1">
                  {featured.timestamp ? new Date(featured.timestamp).toLocaleString() : 'N/A'}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-cyber-cyan/8 border border-cyber-cyan/25">
                <div className="text-cyber-cyan font-medium">Recommended Action</div>
                <div className="text-ink-primary/90 mt-1 leading-relaxed">
                  {featured.recommended_action || 'Review flow metadata and correlate with host logs before taking action.'}
                </div>
              </div>
            </div>

            <p className="text-[11px] text-amber-200/90 bg-amber-500/8 border border-amber-500/25 rounded-xl px-3.5 py-2">
              {result?.disclaimer || 'Classifications represent statistical ML predictions, not confirmed attacks.'}
            </p>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Results table */}
      {result ? (
        <div className="glass-panel rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-ink-primary">
              Inference Results ({result.total_predicted} flows · {result.anomaly_count} IF anomalies · Model v{result.model_version})
            </h3>
            <div className="flex flex-wrap gap-2 text-xs font-mono">
              {Object.entries(result.class_summary).map(([cls, cnt]) => (
                <span key={cls} className="px-2 py-0.5 rounded-full bg-surface-elevated border border-line text-ink-secondary">
                  {cls}: <strong className="text-cyber-cyan">{cnt}</strong>
                </span>
              ))}
            </div>
          </div>
          <p className="text-[11px] text-ink-muted">{result.disclaimer}</p>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs min-w-[700px]">
              <thead>
                <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                  <th className="pb-2 pr-3">#</th>
                  <th className="pb-2 pr-3">Flow</th>
                  <th className="pb-2 pr-3">Prediction</th>
                  <th className="pb-2 pr-3">Confidence</th>
                  <th className="pb-2 pr-3">IF Anomaly</th>
                  <th className="pb-2 pr-3">Risk</th>
                  <th className="pb-2">Recommended Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {result.predictions.slice(0, 100).map((row) => (
                  <tr key={row.row_index} onClick={() => setFeatured(row)} className="hover:bg-surface-hover cursor-pointer">
                    <td className="py-2 pr-3 font-mono text-ink-muted">{row.row_index + 1}</td>
                    <td className="py-2 pr-3 font-mono text-ink-primary">{row.src_ip} → {row.dst_ip}:{row.dst_port}</td>
                    <td className="py-2 pr-3"><ClassBadge value={row.predicted_category} /></td>
                    <td className="py-2 pr-3 font-mono text-ink-secondary">{(row.prediction_confidence * 100).toFixed(1)}%</td>
                    <td className="py-2 pr-3"><AnomalyBadge isAnomaly={row.is_anomaly} /></td>
                    <td className="py-2 pr-3"><SeverityBadge value={row.risk_level} /></td>
                    <td className="py-2 text-ink-secondary max-w-[260px] truncate" title={row.recommended_action}>{row.recommended_action || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : !uploadMeta ? (
        <div className="glass-panel rounded-2xl">
          <EmptyState
            icon={UploadCloud}
            title="Dataset unavailable"
            description="Upload a real CSV file compatible with CICFlowMeter / CIC-IDS2017 to train a model or run threat classification."
          />
        </div>
      ) : null}

      {/* Persisted Detection History from GET /api/detection/history */}
      <div className="glass-panel rounded-2xl p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary">
          <History className="w-4 h-4 text-cyber-cyan" />
          Detection History ({history.length})
        </div>
        {historyLoading ? (
          <p className="text-xs text-ink-muted py-4">Loading detection history...</p>
        ) : history.length === 0 ? (
          <EmptyState
            icon={History}
            title="No CSV detections recorded yet"
            description="Predictions saved from uploaded CSV batches will appear here from the database."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs min-w-[740px]">
              <thead>
                <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                  <th className="pb-2 pr-3">Batch</th>
                  <th className="pb-2 pr-3">Model</th>
                  <th className="pb-2 pr-3">Flow</th>
                  <th className="pb-2 pr-3">Prediction</th>
                  <th className="pb-2 pr-3">Conf.</th>
                  <th className="pb-2 pr-3">IF Anomaly</th>
                  <th className="pb-2 pr-3">Risk</th>
                  <th className="pb-2 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {history.map((row) => (
                  <tr key={row.id} className="hover:bg-surface-hover">
                    <td className="py-2 pr-3 font-mono text-cyber-cyan">{row.batch_id || '-'}</td>
                    <td className="py-2 pr-3 font-mono text-ink-muted">{row.model_version ? `v${row.model_version}` : '-'}</td>
                    <td className="py-2 pr-3 font-mono text-ink-primary">{row.src_ip} → {row.dst_ip}:{row.dst_port}</td>
                    <td className="py-2 pr-3"><ClassBadge value={row.predicted_category} /></td>
                    <td className="py-2 pr-3 font-mono text-ink-secondary">
                      {row.prediction_confidence !== null && row.prediction_confidence !== undefined
                        ? `${(row.prediction_confidence * 100).toFixed(1)}%`
                        : 'N/A'}
                    </td>
                    <td className="py-2 pr-3"><AnomalyBadge isAnomaly={row.is_anomaly} /></td>
                    <td className="py-2 pr-3"><SeverityBadge value={row.risk_level} /></td>
                    <td className="py-2 text-right font-mono text-ink-muted">{new Date(row.timestamp).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </PageTransition>
  );
}
