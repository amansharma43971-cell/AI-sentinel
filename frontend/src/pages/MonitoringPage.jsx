import React, { useCallback, useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  AlertTriangle,
  Play,
  Radio,
  ShieldAlert,
  Square,
  Wifi,
} from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { PageTransition, staggerContainer } from '../animations/motion';
import { StatCard } from '../components/ui/StatCard';
import { AnomalyBadge, ClassBadge, MonitorStatusBadge, SeverityBadge } from '../components/ui/Badges';
import { EmptyState } from '../components/ui/Feedback';
import { NetworkTopology } from '../components/monitoring/NetworkTopology';

export function MonitoringPage() {
  const { isAdmin } = useAuth();
  const { showToast } = useToast();
  const [status, setStatus] = useState(null);
  const [interfaces, setInterfaces] = useState([]);
  const [scapyAvailable, setScapyAvailable] = useState(false);
  const [selectedIface, setSelectedIface] = useState('');
  const [flowTimeout, setFlowTimeout] = useState(5.0);
  const [events, setEvents] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [packetCount, setPacketCount] = useState(0);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [st, ev] = await Promise.all([
        api.getMonitoringStatus(),
        api.getMonitoringEvents(50),
      ]);
      setStatus(st);
      setEvents(ev.events || []);
      setSessions(ev.sessions || []);
      setPacketCount(ev.total_packet_metadata || 0);
      setLastUpdated(new Date());
    } catch {
      // silent
    }
  }, []);

  useEffect(() => {
    Promise.all([
      api.getMonitoringInterfaces(),
      api.getSettings().catch(() => null),
    ])
      .then(([res, cfg]) => {
        setScapyAvailable(Boolean(res.scapy_available));
        const list = res.interfaces || [];
        setInterfaces(list);
        const preferred = cfg?.monitoring?.default_interface;
        if (preferred && list.includes(preferred)) {
          setSelectedIface(preferred);
        } else if (list.length > 0) {
          setSelectedIface(list[0]);
        }
      })
      .catch(() => {});
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    const onWs = (e) => {
      const { type, data } = e.detail || {};
      if (type === 'monitoring_status' && data) {
        setStatus(data);
        setLastUpdated(new Date());
      } else if (type === 'network_flow' && data) {
        setEvents((prev) => [data, ...prev].slice(0, 60));
        setLastUpdated(new Date());
      }
    };
    window.addEventListener('sentinel:ws', onWs);
    // Lightweight fallback status sync so Monitoring never stays stuck on stale state
    const pollTimer = setInterval(() => {
      api
        .getMonitoringStatus()
        .then((st) => {
          setStatus(st);
          setLastUpdated(new Date());
        })
        .catch(() => {});
    }, 5000);
    return () => {
      window.removeEventListener('sentinel:ws', onWs);
      clearInterval(pollTimer);
    };
  }, []);

  const handleStart = async () => {
    if (!selectedIface) {
      showToast('Select an authorized network interface first.', 'error');
      return;
    }
    setBusy(true);
    try {
      const res = await api.startMonitoring({
        interface: selectedIface,
        flow_timeout_seconds: flowTimeout,
      });
      setStatus(res);
      showToast(`Authorized monitoring active on ${res.interface}.`, 'success');
      loadAll();
    } catch (err) {
      showToast(err.message || 'Could not start live capture.', 'error', 7000);
      loadAll();
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      const res = await api.stopMonitoring();
      setStatus(res);
      showToast('Monitoring stopped.', 'info');
      loadAll();
    } catch (err) {
      showToast(err.message || 'Unable to stop monitoring.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const isActive = status?.status === 'active';

  return (
    <PageTransition className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 flex-wrap">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-ink-primary">
              Live Network Monitoring
            </h1>
            <MonitorStatusBadge status={status?.status || 'inactive'} />
          </div>
          <p className="text-sm text-ink-secondary mt-1">
            Real Scapy packet metadata capture on authorized interfaces. Payloads are never stored.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {!isActive ? (
            <button
              type="button"
              onClick={handleStart}
              disabled={!isAdmin || busy || !selectedIface}
              title={!isAdmin ? 'Administrator role required to start monitoring.' : undefined}
              className="btn-primary px-5"
            >
              <Play className="w-4 h-4" />
              Start Monitoring
            </button>
          ) : (
            <button
              type="button"
              onClick={handleStop}
              disabled={!isAdmin || busy}
              title={!isAdmin ? 'Administrator role required to stop monitoring.' : undefined}
              className="btn-danger px-5"
            >
              <Square className="w-4 h-4" />
              Stop Monitoring
            </button>
          )}
        </div>
      </div>

      {!isAdmin && (
        <div className="rounded-2xl border border-line bg-surface-elevated/70 px-4 py-3 text-xs text-ink-secondary">
          Read-only view: administrator role is required to start/stop monitoring or change capture settings.
        </div>
      )}

      {isAdmin && status?.status === 'inactive' && !status?.error_detail && (
        <div className="rounded-2xl border border-line bg-surface-elevated/60 px-4 py-3 text-xs text-ink-secondary">
          Monitoring is stopped. Select an interface and click <strong className="text-ink-primary">Start Monitoring</strong> to begin live capture (requires the backend started with <code className="font-mono">sudo</code> on macOS; capture does not auto-resume after a backend restart).
        </div>
      )}

      {/* Honest Permission / Error banner */}
      {status?.error_detail && (
        <div
          className={`rounded-2xl border p-4 flex items-start gap-3 text-xs ${
            status.status === 'permission_denied'
              ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
          }`}
        >
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
          <div className="leading-relaxed">
            <strong className="uppercase tracking-wider block mb-0.5">
              {status.status === 'permission_denied' ? 'Capture Permission Denied' : 'Monitoring Error'}
            </strong>
            {status.error_detail}
          </div>
        </div>
      )}

      {/* Interface Config */}
      <div className="glass-panel rounded-2xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
        <div>
          <label className="block text-xs font-medium text-ink-secondary mb-1.5">
            Authorized Network Interface
          </label>
          <select
            value={selectedIface}
            disabled={!isAdmin || isActive}
            onChange={(e) => setSelectedIface(e.target.value)}
            className="soc-input py-2 text-xs font-mono"
          >
            {interfaces.length === 0 ? (
              <option value="">No interfaces detected</option>
            ) : (
              interfaces.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))
            )}
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium text-ink-secondary mb-1.5">
            Capture Window: <span className="font-mono text-cyber-cyan">{flowTimeout.toFixed(1)}s</span>
          </label>
          <input
            type="range"
            min="2"
            max="15"
            step="1"
            disabled={!isAdmin || isActive}
            value={flowTimeout}
            onChange={(e) => setFlowTimeout(Number(e.target.value))}
            className="w-full accent-cyber-cyan mt-2"
          />
        </div>
        <div className="text-[11px] text-ink-muted leading-relaxed">
          Scapy: <strong className={scapyAvailable ? 'text-emerald-400' : 'text-rose-400'}>{scapyAvailable ? 'Available' : 'Unavailable'}</strong>
          {' · '}
          ML Classifier:{' '}
          <strong className={status?.model_trained ? 'text-cyber-cyan' : 'text-amber-300'}>
            {status?.model_trained ? 'Ready' : 'Model not trained (raw flows only)'}
          </strong>
          <div className="mt-1 font-mono text-[10px]">
            Last updated: {lastUpdated ? lastUpdated.toLocaleTimeString() : 'Never'}
            {' · '}Stored flows: {events.length}
          </div>
        </div>
      </div>

      {/* Live Feature Approximation Disclaimer */}
      <div className="rounded-2xl border border-cyber-cyan/25 bg-cyber-cyan/6 p-4 text-xs text-ink-secondary leading-relaxed space-y-1.5">
        <div className="font-semibold text-cyber-cyan">
          Live Feature Approximation Notice (Predictions on live traffic are approximate)
        </div>
        <p>
          <strong className="text-ink-primary">Exact (within capture window):</strong>{' '}
          <code className="font-mono">dst_port</code>, <code className="font-mono">protocol</code>,{' '}
          <code className="font-mono">syn_flag_count</code>, <code className="font-mono">rst_flag_count</code>,{' '}
          <code className="font-mono">psh_flag_count</code>, <code className="font-mono">ack_flag_count</code>.
        </p>
        <p>
          <strong className="text-ink-primary">Approximate vs. CICFlowMeter:</strong>{' '}
          <code className="font-mono">total_length_fwd/bwd_packets</code>,{' '}
          <code className="font-mono">fwd/bwd_packet_length_mean</code>,{' '}
          <code className="font-mono">packet_length_mean/std</code> (full frame <code>len(pkt)</code> incl. headers, population std),{' '}
          <code className="font-mono">flow_duration</code> (idle timeout flush vs 120s TCP FIN/RST),{' '}
          <code className="font-mono">flow_bytes/packets_per_s</code> (100 µs floor),{' '}
          <code className="font-mono">flow_iat_mean/std</code>, <code className="font-mono">fwd_iat_mean</code> (user-space timestamps, population std),{' '}
          <code className="font-mono">total_fwd/bwd_packets</code> (mid-stream direction), and{' '}
          <code className="font-mono">init_win_bytes_forward</code> (raw <code>tcp.window</code>, no scaling).
        </p>
      </div>

      {/* Live Counters */}
      <motion.div
        variants={staggerContainer}
        initial="initial"
        animate="animate"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4"
      >
        <StatCard
          title="Status"
          value={(status?.status || 'inactive').replace('_', ' ').toUpperCase()}
          subtitle={status?.session_code || 'No active session'}
          icon={Wifi}
          accent={isActive ? 'emerald' : status?.status === 'permission_denied' ? 'amber' : 'cyan'}
        />
        <StatCard
          title="Session Packets"
          numericValue={status?.packets_captured ?? 0}
          subtitle={`${packetCount} metadata rows in DB`}
          icon={Radio}
          accent="blue"
        />
        <StatCard
          title="Session Flows"
          numericValue={status?.flows_generated ?? 0}
          subtitle="Aggregated bidirectional flows"
          icon={Activity}
          accent="cyan"
        />
        <StatCard
          title="Potential Threats"
          numericValue={status?.threats_detected ?? 0}
          subtitle="Current capture session"
          icon={ShieldAlert}
          accent="rose"
        />
      </motion.div>

      {/* Real Topology */}
      <div className="glass-panel rounded-2xl p-5">
        <h2 className="text-sm font-semibold text-ink-primary mb-1">Network Topology</h2>
        <p className="text-xs text-ink-muted mb-4">Observed source and destination endpoints only</p>
        <NetworkTopology events={events} isActive={isActive} />
      </div>

      {/* Real Flows Table */}
      <div className="glass-panel rounded-2xl p-5">
        <h2 className="text-sm font-semibold text-ink-primary mb-3">Observed Network Flows</h2>
        {events.length === 0 ? (
          <EmptyState
            icon={Radio}
            title="No network events available"
            description="Start authorized packet capture on a permitted interface or upload a real CICFlowMeter CSV."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs min-w-[780px]">
              <thead>
                <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                  <th className="pb-2 pr-3">Time</th>
                  <th className="pb-2 pr-3">Source → Dest</th>
                  <th className="pb-2 pr-3">Proto</th>
                  <th className="pb-2 pr-3">Pkts (F/B)</th>
                  <th className="pb-2 pr-3">Bytes/s</th>
                  <th className="pb-2 pr-3">ML Prediction</th>
                  <th className="pb-2 pr-3">Anomaly</th>
                  <th className="pb-2 text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {events.map((ev) => (
                  <tr key={`${ev.id}-${ev.timestamp}`} className="hover:bg-surface-hover">
                    <td className="py-2.5 pr-3 font-mono text-ink-muted">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="py-2.5 pr-3 font-mono text-ink-primary">
                      {ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-cyber-cyan">{ev.protocol}</td>
                    <td className="py-2.5 pr-3 font-mono text-ink-secondary">{ev.total_fwd_packets}/{ev.total_bwd_packets}</td>
                    <td className="py-2.5 pr-3 font-mono text-ink-muted">{Math.round(ev.flow_bytes_per_s).toLocaleString()}</td>
                    <td className="py-2.5 pr-3"><ClassBadge value={ev.predicted_category} /></td>
                    <td className="py-2.5 pr-3"><AnomalyBadge isAnomaly={ev.is_anomaly} /></td>
                    <td className="py-2.5 text-right"><SeverityBadge value={ev.risk_level} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Real Session Log */}
      {sessions.length > 0 && (
        <div className="glass-panel rounded-2xl p-5 overflow-x-auto">
          <h2 className="text-sm font-semibold text-ink-primary mb-3">Monitoring Session History</h2>
          <table className="w-full text-left text-xs min-w-[640px]">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-wider text-ink-muted">
                <th className="pb-2 pr-3">Session</th>
                <th className="pb-2 pr-3">Interface</th>
                <th className="pb-2 pr-3">Status</th>
                <th className="pb-2 pr-3">Packets</th>
                <th className="pb-2 pr-3">Flows</th>
                <th className="pb-2 pr-3">Threats</th>
                <th className="pb-2 text-right">Started</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td className="py-2.5 pr-3 font-mono text-cyber-cyan">{s.session_code}</td>
                  <td className="py-2.5 pr-3 font-mono text-ink-secondary">{s.interface}</td>
                  <td className="py-2.5 pr-3"><MonitorStatusBadge status={s.status} /></td>
                  <td className="py-2.5 pr-3 font-mono text-ink-primary">{s.packets_captured}</td>
                  <td className="py-2.5 pr-3 font-mono text-ink-primary">{s.flows_generated}</td>
                  <td className="py-2.5 pr-3 font-mono text-rose-400">{s.threats_detected}</td>
                  <td className="py-2.5 text-right font-mono text-ink-muted">{new Date(s.started_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </PageTransition>
  );
}
