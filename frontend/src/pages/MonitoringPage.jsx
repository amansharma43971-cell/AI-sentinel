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
import { useToast } from '../hooks/useToast';
import { PageTransition, staggerContainer } from '../animations/motion';
import { StatCard } from '../components/ui/StatCard';
import { AnomalyBadge, ClassBadge, MonitorStatusBadge, SeverityBadge } from '../components/ui/Badges';
import { EmptyState } from '../components/ui/Feedback';
import { NetworkTopology } from '../components/monitoring/NetworkTopology';

export function MonitoringPage() {
  const { showToast } = useToast();
  const [status, setStatus] = useState(null);
  const [interfaces, setInterfaces] = useState([]);
  const [scapyAvailable, setScapyAvailable] = useState(false);
  const [selectedIface, setSelectedIface] = useState('');
  const [flowTimeout, setFlowTimeout] = useState(5.0);
  const [events, setEvents] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [packetCount, setPacketCount] = useState(0);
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
    } catch {
      // silent
    }
  }, []);

  useEffect(() => {
    api
      .getMonitoringInterfaces()
      .then((res) => {
        setScapyAvailable(Boolean(res.scapy_available));
        const list = res.interfaces || [];
        setInterfaces(list);
        if (list.length > 0) setSelectedIface(list[0]);
      })
      .catch(() => {});
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    const onWs = (e) => {
      const { type, data } = e.detail || {};
      if (type === 'monitoring_status' && data) {
        setStatus(data);
      } else if (type === 'network_flow' && data) {
        setEvents((prev) => [data, ...prev].slice(0, 60));
      }
    };
    window.addEventListener('sentinel:ws', onWs);
    return () => window.removeEventListener('sentinel:ws', onWs);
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
            <button type="button" onClick={handleStart} disabled={busy || !selectedIface} className="btn-primary px-5">
              <Play className="w-4 h-4" />
              Start Monitoring
            </button>
          ) : (
            <button type="button" onClick={handleStop} disabled={busy} className="btn-danger px-5">
              <Square className="w-4 h-4" />
              Stop Monitoring
            </button>
          )}
        </div>
      </div>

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
            disabled={isActive}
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
            disabled={isActive}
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
        </div>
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
