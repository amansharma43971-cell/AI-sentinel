import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { CheckCircle2, Clock, Loader2, MessageSquarePlus, ShieldAlert, X } from 'lucide-react';
import { AnomalyBadge, ClassBadge, SeverityBadge, StatusBadge } from '../ui/Badges';

export function ThreatDrawer({ threat, onClose, onUpdateStatus, onAddNote, updating }) {
  const [noteText, setNoteText] = useState('');

  useEffect(() => {
    setNoteText('');
  }, [threat?.id]);

  useEffect(() => {
    if (!threat) return;
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [threat, onClose]);

  const handleNoteSubmit = async () => {
    if (!noteText.trim() || !onAddNote) return;
    await onAddNote(noteText.trim());
    setNoteText('');
  };

  return (
    <AnimatePresence>
      {threat && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 bg-black/65 backdrop-blur-sm"
          />
          <motion.div
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ type: 'spring', stiffness: 360, damping: 36 }}
            className="relative z-10 w-full max-w-lg bg-surface border-l border-line-strong h-full overflow-y-auto p-6 flex flex-col gap-5 shadow-2xl"
          >
            <div className="flex items-start justify-between gap-3 border-b border-line pb-4">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-cyber-cyan/10 border border-cyber-cyan/25 text-cyber-cyan">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="text-base font-semibold font-mono text-ink-primary">
                    {threat.threat_code}
                  </h2>
                  <p className="text-[11px] text-ink-muted">
                    Flow #{threat.flow_id ?? 'N/A'} · Model v{threat.model_version}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="p-1.5 rounded-lg text-ink-muted hover:text-ink-primary hover:bg-surface-hover"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex flex-wrap gap-2">
              <ClassBadge value={threat.predicted_category} />
              <SeverityBadge value={threat.severity} />
              <StatusBadge value={threat.status} />
              <AnomalyBadge isAnomaly={threat.is_anomaly} />
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Source Endpoint</div>
                <div className="font-mono text-ink-primary mt-1">
                  {threat.src_ip}:{threat.src_port}
                </div>
              </div>
              <div className="p-3.5 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Destination Endpoint</div>
                <div className="font-mono text-ink-primary mt-1">
                  {threat.dst_ip}:{threat.dst_port}
                </div>
              </div>
              <div className="p-3.5 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Protocol / Signal</div>
                <div className="font-mono text-cyber-cyan mt-1">
                  {threat.protocol} · <span className="text-ink-secondary">{threat.detection_type}</span>
                </div>
              </div>
              <div className="p-3.5 rounded-xl bg-midnight/60 border border-line">
                <div className="text-ink-muted">Confidence / IF Score</div>
                <div className="font-mono text-ink-primary mt-1">
                  {threat.prediction_confidence !== null && threat.prediction_confidence !== undefined
                    ? `${(threat.prediction_confidence * 100).toFixed(1)}%`
                    : 'N/A'}{' '}
                  · {threat.anomaly_score !== null && threat.anomaly_score !== undefined ? threat.anomaly_score.toFixed(4) : 'N/A'}
                </div>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-amber-500/8 border border-amber-500/25 text-xs text-amber-200/90 leading-relaxed">
              This alert is a probabilistic ML prediction or statistical anomaly signal — not proof of a confirmed attack. Analyst verification is required.
            </div>

            <div className="space-y-3 text-xs">
              <div className="p-4 rounded-xl bg-midnight/60 border border-line">
                <div className="font-semibold text-ink-primary mb-1">Summary</div>
                <p className="text-ink-secondary leading-relaxed">{threat.description}</p>
              </div>
              <div className="p-4 rounded-xl bg-cyber-cyan/8 border border-cyber-cyan/25">
                <div className="font-semibold text-cyber-cyan mb-1">Recommended Investigation</div>
                <p className="text-ink-primary/90 leading-relaxed">{threat.recommendation}</p>
              </div>
            </div>

            {/* Add note */}
            <div className="space-y-2">
              <label className="block text-xs font-medium text-ink-secondary">
                Add Investigation Note
              </label>
              <textarea
                rows={3}
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                placeholder="Document findings, verification outcome, or escalation notes..."
                className="soc-input text-xs resize-none"
              />
              {onAddNote && (
                <button
                  type="button"
                  disabled={updating || !noteText.trim()}
                  onClick={handleNoteSubmit}
                  className="btn-ghost text-xs py-1.5 px-3"
                >
                  <MessageSquarePlus className="w-3.5 h-3.5" />
                  Save Note
                </button>
              )}
            </div>

            {/* Investigation Audit Trail */}
            <div className="space-y-2">
              <div className="text-xs font-semibold text-ink-primary">
                Investigation History ({(threat.notes || []).length})
              </div>
              {(threat.notes || []).length === 0 ? (
                <p className="text-xs text-ink-muted">No investigation notes recorded yet.</p>
              ) : (
                <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                  {threat.notes.map((n) => (
                    <div key={n.id} className="p-3 rounded-xl bg-midnight/60 border border-line text-xs">
                      <div className="flex items-center justify-between gap-2 text-[10px] text-ink-muted mb-1">
                        <span className="font-mono text-cyber-cyan">{n.author_username}</span>
                        <span className="font-mono">{new Date(n.created_at).toLocaleString()}</span>
                      </div>
                      {n.status_change && (
                        <div className="text-[10px] font-mono text-amber-300 mb-1">
                          {n.status_change}
                        </div>
                      )}
                      <p className="text-ink-secondary leading-relaxed">{n.content}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="mt-auto flex flex-wrap gap-2.5 pt-4 border-t border-line">
              <button
                type="button"
                disabled={updating}
                onClick={() => onUpdateStatus('Investigating', noteText.trim() || undefined)}
                className="btn-ghost flex-1 text-xs border-amber-500/35 text-amber-300 hover:bg-amber-500/10"
              >
                {updating ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Clock className="w-3.5 h-3.5" />}
                Mark Investigating
              </button>
              <button
                type="button"
                disabled={updating}
                onClick={() => onUpdateStatus('Resolved', noteText.trim() || undefined)}
                className="btn-primary flex-1 text-xs !bg-emerald-500 hover:!bg-emerald-400 !text-emerald-950"
              >
                {updating ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
                Resolve Threat
              </button>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
