import React from 'react';
import { motion } from 'framer-motion';
import { AnimatedCounter, fadeUpItem } from '../../animations/motion';

const ACCENT_MAP = {
  cyan: {
    icon: 'text-cyber-cyan bg-cyber-cyan/10 border-cyber-cyan/25',
    hover: 'hover:border-cyber-cyan/40 hover:shadow-glow-cyan',
    glow: 'from-cyber-cyan/15',
  },
  blue: {
    icon: 'text-cyber-blue bg-cyber-blue/10 border-cyber-blue/25',
    hover: 'hover:border-cyber-blue/40 hover:shadow-glow-blue',
    glow: 'from-cyber-blue/15',
  },
  violet: {
    icon: 'text-violet-400 bg-cyber-violet/10 border-cyber-violet/25',
    hover: 'hover:border-cyber-violet/40',
    glow: 'from-cyber-violet/15',
  },
  emerald: {
    icon: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25',
    hover: 'hover:border-emerald-500/40',
    glow: 'from-emerald-500/15',
  },
  amber: {
    icon: 'text-amber-400 bg-amber-500/10 border-amber-500/25',
    hover: 'hover:border-amber-500/40',
    glow: 'from-amber-500/15',
  },
  rose: {
    icon: 'text-rose-400 bg-rose-500/10 border-rose-500/25',
    hover: 'hover:border-rose-500/40',
    glow: 'from-rose-500/15',
  },
};

export function StatCard({
  title,
  value,
  numericValue,
  decimals = 0,
  suffix = '',
  subtitle,
  trend,
  icon: Icon,
  accent = 'cyan',
  loading = false,
}) {
  const palette = ACCENT_MAP[accent] || ACCENT_MAP.cyan;

  return (
    <motion.div
      variants={fadeUpItem}
      whileHover={{ y: -3 }}
      transition={{ duration: 0.2, ease: 'easeOut' }}
      className={`group relative overflow-hidden glass-panel rounded-2xl p-5 flex flex-col justify-between gap-4 transition-colors duration-200 ${palette.hover}`}
    >
      {/* Subtle top edge sheen */}
      <div
        className={`pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r ${palette.glow} via-transparent to-transparent opacity-60 group-hover:opacity-100 transition-opacity`}
      />

      <div className="flex items-start justify-between gap-3">
        <span className="text-xs font-medium text-ink-secondary tracking-wide">{title}</span>
        {Icon && (
          <div className={`p-2 rounded-xl border transition-transform duration-200 group-hover:scale-105 ${palette.icon}`}>
            <Icon className="w-4 h-4" />
          </div>
        )}
      </div>

      <div className="space-y-1">
        {loading ? (
          <div className="h-9 w-28 skeleton-shimmer" />
        ) : (
          <div className="flex items-baseline gap-2.5 flex-wrap">
            <span className="text-3xl font-semibold tracking-tight text-ink-primary font-sans tabular-nums">
              {numericValue !== undefined ? (
                <AnimatedCounter value={numericValue} decimals={decimals} suffix={suffix} />
              ) : (
                value
              )}
            </span>
            {trend && (
              <span
                className={`text-[11px] font-mono font-medium px-2 py-0.5 rounded-full border ${
                  trend.tone === 'positive'
                    ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                    : trend.tone === 'danger'
                    ? 'bg-rose-500/10 text-rose-400 border-rose-500/25'
                    : 'bg-surface-elevated text-ink-secondary border-line'
                }`}
              >
                {trend.label}
              </span>
            )}
          </div>
        )}
        {subtitle && <p className="text-xs text-ink-muted">{subtitle}</p>}
      </div>
    </motion.div>
  );
}
