import React from 'react';

const SEVERITY_MAP = {
  Critical: 'bg-rose-500/12 text-rose-400 border-rose-500/30',
  High: 'bg-orange-500/12 text-orange-400 border-orange-500/30',
  Medium: 'bg-amber-500/12 text-amber-400 border-amber-500/30',
  Low: 'bg-emerald-500/12 text-emerald-400 border-emerald-500/30',
  Info: 'bg-cyber-cyan/12 text-cyber-cyan border-cyber-cyan/25',
  Unknown: 'bg-surface-elevated text-ink-muted border-line',
};

const SEVERITY_DOT = {
  Critical: 'bg-rose-400',
  High: 'bg-orange-400',
  Medium: 'bg-amber-400',
  Low: 'bg-emerald-400',
  Info: 'bg-cyber-cyan',
  Unknown: 'bg-ink-muted',
};

const STATUS_MAP = {
  Open: 'bg-rose-500/12 text-rose-300 border-rose-500/25',
  Investigating: 'bg-amber-500/12 text-amber-300 border-amber-500/25',
  Resolved: 'bg-emerald-500/12 text-emerald-300 border-emerald-500/25',
};

const CLASS_MAP = {
  Benign: 'bg-emerald-500/12 text-emerald-400 border-emerald-500/25',
  DoS: 'bg-orange-500/12 text-orange-400 border-orange-500/25',
  DDoS: 'bg-rose-500/12 text-rose-400 border-rose-500/25',
  'Brute Force': 'bg-amber-500/12 text-amber-400 border-amber-500/25',
  'Port Scan': 'bg-cyber-cyan/12 text-cyber-cyan border-cyber-cyan/25',
  Botnet: 'bg-cyber-violet/15 text-violet-300 border-cyber-violet/30',
  'Anomalous Behavior': 'bg-cyber-cyan/12 text-cyber-cyan border-cyber-cyan/30',
  'Other Suspicious': 'bg-slate-500/15 text-ink-secondary border-line-strong',
};

export function SeverityBadge({ value = 'Unknown' }) {
  const cls = SEVERITY_MAP[value] || SEVERITY_MAP.Unknown;
  const dot = SEVERITY_DOT[value] || SEVERITY_DOT.Unknown;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${cls}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${dot}`} />
      {value}
    </span>
  );
}

export function StatusBadge({ value }) {
  const cls = STATUS_MAP[value] || STATUS_MAP.Open;
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${cls}`}>
      {value}
    </span>
  );
}

export function ClassBadge({ value }) {
  if (!value) {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium bg-surface-elevated text-ink-muted border border-line">
        Unclassified
      </span>
    );
  }
  const cls = CLASS_MAP[value] || CLASS_MAP['Other Suspicious'];
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-[11px] font-medium border ${cls}`}>
      {value}
    </span>
  );
}

export function AnomalyBadge({ isAnomaly }) {
  if (isAnomaly === null || isAnomaly === undefined) {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium bg-surface-elevated text-ink-muted border border-line">
        Not Evaluated
      </span>
    );
  }
  if (!isAnomaly) {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium bg-surface-elevated text-ink-secondary border border-line">
        Normal
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-medium bg-cyber-cyan/12 text-cyber-cyan border border-cyber-cyan/30">
      <span className="w-1.5 h-1.5 rounded-full bg-cyber-cyan animate-pulse" />
      Anomaly
    </span>
  );
}

export function MonitorStatusBadge({ status = 'inactive' }) {
  const map = {
    active: {
      cls: 'bg-emerald-500/12 text-emerald-400 border-emerald-500/30',
      dot: 'bg-emerald-400 animate-pulse',
      label: 'Active',
    },
    stopping: {
      cls: 'bg-amber-500/12 text-amber-300 border-amber-500/30',
      dot: 'bg-amber-400 animate-pulse',
      label: 'Stopping...',
    },
    inactive: {
      cls: 'bg-surface-elevated text-ink-secondary border-line',
      dot: 'bg-ink-muted',
      label: 'Monitoring Inactive',
    },
    permission_denied: {
      cls: 'bg-amber-500/12 text-amber-300 border-amber-500/35',
      dot: 'bg-amber-400',
      label: 'Permission Denied',
    },
    error: {
      cls: 'bg-rose-500/12 text-rose-400 border-rose-500/35',
      dot: 'bg-rose-400',
      label: 'Error',
    },
  };
  const cfg = map[status] || map.inactive;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-medium border ${cfg.cls}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${cfg.dot}`} />
      {cfg.label}
    </span>
  );
}
