import React, { useMemo } from 'react';
import { motion } from 'framer-motion';
import { Network } from 'lucide-react';
import { EmptyState } from '../ui/Feedback';

/**
 * Interactive topology built EXCLUSIVELY from real captured or uploaded NetworkFlow rows.
 * Renders an honest empty state when no real flows exist.
 */
export function NetworkTopology({ events = [], isActive = false }) {
  const { nodes, edges } = useMemo(() => {
    const sample = events.slice(0, 16);
    if (sample.length === 0) return { nodes: [], edges: [] };

    const srcMap = new Map();
    const dstMap = new Map();

    sample.forEach((ev) => {
      const suspicious =
        (ev.predicted_category && ev.predicted_category !== 'Benign') ||
        ev.is_anomaly === true;
      const pSrc = srcMap.get(ev.src_ip);
      srcMap.set(ev.src_ip, {
        id: `src-${ev.src_ip}`,
        label: ev.src_ip,
        suspicious: Boolean(pSrc?.suspicious || suspicious),
      });
      const pDst = dstMap.get(ev.dst_ip);
      dstMap.set(ev.dst_ip, {
        id: `dst-${ev.dst_ip}`,
        label: ev.dst_ip,
        suspicious: Boolean(pDst?.suspicious || suspicious),
      });
    });

    const srcs = Array.from(srcMap.values()).slice(0, 5);
    const dsts = Array.from(dstMap.values()).slice(0, 4);

    const positioned = [
      { id: 'sentinel', label: 'AI SENTINEL', x: 320, y: 150, type: 'core', suspicious: false },
    ];
    srcs.forEach((s, i) => {
      positioned.push({
        ...s,
        x: 98,
        y: srcs.length === 1 ? 150 : 48 + (i * 204) / (srcs.length - 1),
        type: 'src',
      });
    });
    dsts.forEach((d, i) => {
      positioned.push({
        ...d,
        x: 542,
        y: dsts.length === 1 ? 150 : 58 + (i * 184) / (dsts.length - 1),
        type: 'dst',
      });
    });

    const byId = Object.fromEntries(positioned.map((n) => [n.id, n]));
    const edgeList = [];
    srcs.forEach((s) =>
      edgeList.push({ id: `e-${s.id}`, a: byId[s.id], b: byId['sentinel'], suspicious: s.suspicious })
    );
    dsts.forEach((d) =>
      edgeList.push({ id: `e-${d.id}`, a: byId['sentinel'], b: byId[d.id], suspicious: d.suspicious })
    );
    return { nodes: positioned, edges: edgeList };
  }, [events]);

  if (nodes.length === 0) {
    return (
      <div className="h-[300px] rounded-xl bg-midnight/60 border border-line flex items-center justify-center">
        <EmptyState
          icon={Network}
          title="No network events available"
          description="Topology renders real observed source and destination endpoints once authorized capture or CSV analysis records exist."
        />
      </div>
    );
  }

  return (
    <div className="relative w-full h-[300px] overflow-hidden rounded-xl bg-midnight/60 border border-line">
      <div className="absolute top-3 left-3 z-10 flex items-center gap-3 text-[10px] font-mono">
        <span className="px-2 py-0.5 rounded-full border bg-emerald-500/10 text-emerald-400 border-emerald-500/25">
          Observed Flows ({events.length})
        </span>
        <span className="text-ink-muted">
          <span className="inline-block w-2 h-2 rounded-full bg-cyber-cyan mr-1" />
          Normal/Unclassified
        </span>
        <span className="text-ink-muted">
          <span className="inline-block w-2 h-2 rounded-full bg-rose-400 mr-1" />
          Flagged
        </span>
      </div>

      <svg viewBox="0 0 640 300" className="w-full h-full">
        {edges.map((e, i) => {
          const color = e.suspicious ? '#F43F5E' : '#00D9FF';
          return (
            <g key={e.id}>
              <line
                x1={e.a.x}
                y1={e.a.y}
                x2={e.b.x}
                y2={e.b.y}
                stroke={color}
                strokeWidth={e.suspicious ? 1.6 : 1.1}
                strokeOpacity={e.suspicious ? 0.55 : 0.28}
              />
              {isActive && (
                <motion.circle
                  r={e.suspicious ? 3 : 2.3}
                  fill={color}
                  initial={{ cx: e.a.x, cy: e.a.y, opacity: 0 }}
                  animate={{ cx: [e.a.x, e.b.x], cy: [e.a.y, e.b.y], opacity: [0, 0.95, 0] }}
                  transition={{ duration: 1.8 + (i % 3) * 0.4, repeat: Infinity, delay: i * 0.25 }}
                />
              )}
            </g>
          );
        })}
        {nodes.map((n) => {
          const isCore = n.type === 'core';
          const stroke = isCore ? '#00D9FF' : n.suspicious ? '#F43F5E' : '#3B82F6';
          return (
            <g key={n.id}>
              <circle
                cx={n.x}
                cy={n.y}
                r={isCore ? 24 : 11}
                fill="#0D1320"
                stroke={stroke}
                strokeWidth={isCore ? 2.2 : 1.5}
              />
              {isCore && (
                <path
                  d="M320 139l-8 3.6v6.2c0 5 3.4 9.5 8 10.8 4.6-1.3 8-5.8 8-10.8v-6.2l-8-3.6z"
                  fill="none"
                  stroke="#00D9FF"
                  strokeWidth="1.7"
                />
              )}
              <text
                x={n.x}
                y={n.y + (isCore ? 38 : 24)}
                textAnchor="middle"
                fill={isCore ? '#00D9FF' : n.suspicious ? '#FDA4AF' : '#94A3B8'}
                fontSize={isCore ? '10' : '9'}
                fontFamily="JetBrains Mono, monospace"
              >
                {n.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
