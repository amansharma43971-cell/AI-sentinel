import React from 'react';
import { Inbox, ShieldAlert } from 'lucide-react';

export function DashboardSkeleton() {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="glass-panel rounded-2xl p-5 space-y-4">
            <div className="flex justify-between">
              <div className="h-3.5 w-28 skeleton-shimmer" />
              <div className="h-8 w-8 skeleton-shimmer rounded-xl" />
            </div>
            <div className="h-8 w-24 skeleton-shimmer" />
            <div className="h-3 w-36 skeleton-shimmer" />
          </div>
        ))}
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="glass-panel rounded-2xl p-5 xl:col-span-2 h-80 skeleton-shimmer" />
        <div className="glass-panel rounded-2xl p-5 h-80 skeleton-shimmer" />
      </div>
    </div>
  );
}

export function TableSkeleton({ rows = 6 }) {
  return (
    <div className="space-y-2.5 py-2">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="h-10 w-full skeleton-shimmer rounded-xl" />
      ))}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }) {
  if (!message) return null;
  return (
    <div className="rounded-2xl border border-rose-500/35 bg-rose-500/10 p-4 flex flex-wrap items-center justify-between gap-4 text-rose-300 text-sm">
      <div className="flex items-center gap-3">
        <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button type="button" onClick={onRetry} className="btn-ghost text-xs py-1.5 px-3">
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ icon: Icon = Inbox, title, description, action }) {
  return (
    <div className="py-12 px-4 flex flex-col items-center justify-center text-center">
      <div className="w-12 h-12 rounded-2xl bg-surface-elevated border border-line flex items-center justify-center text-ink-muted mb-3">
        <Icon className="w-5 h-5" />
      </div>
      <h3 className="text-sm font-medium text-ink-primary">{title}</h3>
      {description && <p className="text-xs text-ink-muted mt-1 max-w-md leading-relaxed">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
