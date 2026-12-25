import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  BarChart3,
  Cpu,
  FileText,
  LayoutDashboard,
  Radio,
  Search,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from '../../services/api';
import { SeverityBadge } from './Badges';

const PAGES = [
  { label: 'Overview', path: '/', icon: LayoutDashboard, desc: 'Security posture & KPIs' },
  { label: 'Live Monitoring', path: '/monitoring', icon: Radio, desc: 'Authorized capture & network topology' },
  { label: 'Threat Detection', path: '/detection', icon: ShieldAlert, desc: 'CSV upload & single-flow inference' },
  { label: 'Threat Intelligence', path: '/threats', icon: Activity, desc: 'Alert queue & investigation drawer' },
  { label: 'Network Analytics', path: '/network-analytics', icon: BarChart3, desc: 'Protocol mix, talkers & traffic rates' },
  { label: 'AI Models', path: '/model-analytics', icon: Cpu, desc: 'RF/IF metrics & confusion matrix' },
  { label: 'Reports', path: '/reports', icon: FileText, desc: 'Daily/weekly CSV & PDF exports' },
  { label: 'Settings', path: '/settings', icon: Settings, desc: 'Profile, alerts & sensor config' },
];

export function GlobalSearchModal({ open, onClose }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [threatMatches, setThreatMatches] = useState([]);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setThreatMatches([]);
      return;
    }
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open || query.trim().length < 2) {
      setThreatMatches([]);
      return;
    }
    const timer = setTimeout(() => {
      api
        .getThreats({ search: query.trim(), page: 1, page_size: 5 })
        .then((res) => setThreatMatches(res.items || []))
        .catch(() => setThreatMatches([]));
    }, 180);
    return () => clearTimeout(timer);
  }, [query, open]);

  const filteredPages = PAGES.filter(
    (p) =>
      !query.trim() ||
      p.label.toLowerCase().includes(query.toLowerCase()) ||
      p.desc.toLowerCase().includes(query.toLowerCase())
  );

  const go = (path) => {
    navigate(path);
    onClose();
  };

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 bg-black/65 backdrop-blur-sm"
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: -12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -8 }}
            transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
            className="relative z-10 w-full max-w-xl glass-panel rounded-2xl overflow-hidden shadow-2xl border-line-strong"
          >
            <div className="flex items-center gap-3 px-4 py-3.5 border-b border-line">
              <Search className="w-4 h-4 text-cyber-cyan shrink-0" />
              <input
                autoFocus
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Jump to page or search threat IP / ID (e.g., DDoS, 198.51)..."
                className="w-full bg-transparent text-sm text-ink-primary placeholder:text-ink-muted focus:outline-none"
              />
              <button
                type="button"
                onClick={onClose}
                className="p-1 rounded-lg text-ink-muted hover:text-ink-primary"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="max-h-[380px] overflow-y-auto p-2 space-y-2">
              {threatMatches.length > 0 && (
                <div>
                  <div className="px-3 py-1.5 text-[10px] font-semibold uppercase tracking-widest text-ink-muted">
                    Threat Alerts
                  </div>
                  {threatMatches.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => go(`/threats?highlight=${t.id}`)}
                      className="w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-xl hover:bg-surface-hover text-left transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-mono text-cyber-cyan">
                          {t.threat_code} · <span className="text-ink-primary">{t.predicted_category || t.category}</span>
                        </div>
                        <div className="text-[11px] text-ink-muted font-mono truncate">
                          {t.src_ip} → {t.dst_ip}
                        </div>
                      </div>
                      <SeverityBadge value={t.severity} />
                    </button>
                  ))}
                </div>
              )}

              <div>
                <div className="px-3 py-1.5 text-[10px] font-semibold uppercase tracking-widest text-ink-muted">
                  Navigation
                </div>
                {filteredPages.map(({ label, path, icon: Icon, desc }) => (
                  <button
                    key={path}
                    type="button"
                    onClick={() => go(path)}
                    className="w-full flex items-center gap-3 px-3 py-2.5 rounded-xl hover:bg-surface-hover text-left transition-colors group"
                  >
                    <div className="p-2 rounded-lg bg-surface-elevated border border-line text-ink-secondary group-hover:text-cyber-cyan group-hover:border-cyber-cyan/30 transition-colors">
                      <Icon className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-sm font-medium text-ink-primary">{label}</div>
                      <div className="text-[11px] text-ink-muted">{desc}</div>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
