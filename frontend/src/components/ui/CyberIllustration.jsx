import React from 'react';
import { motion } from 'framer-motion';

const NODES = [
  { id: 'core', cx: 240, cy: 190, r: 22, label: 'SENTINEL AI', primary: true },
  { id: 'fw', cx: 110, cy: 115, r: 12, label: 'EDGE FW' },
  { id: 'ids', cx: 375, cy: 110, r: 12, label: 'IDS NODE' },
  { id: 'db', cx: 115, cy: 275, r: 11, label: 'FLOW DB' },
  { id: 'api', cx: 365, cy: 275, r: 11, label: 'SOC API' },
  { id: 'gw', cx: 240, cy: 55, r: 9, label: 'GATEWAY' },
  { id: 'end', cx: 240, cy: 330, r: 9, label: 'ENDPOINTS' },
  { id: 'p1', cx: 52, cy: 195, r: 6 },
  { id: 'p2', cx: 428, cy: 195, r: 6 },
];

const EDGES = [
  ['core', 'fw'],
  ['core', 'ids'],
  ['core', 'db'],
  ['core', 'api'],
  ['core', 'gw'],
  ['core', 'end'],
  ['fw', 'gw'],
  ['ids', 'gw'],
  ['fw', 'p1'],
  ['db', 'p1'],
  ['ids', 'p2'],
  ['api', 'p2'],
  ['db', 'end'],
  ['api', 'end'],
];

const byId = Object.fromEntries(NODES.map((n) => [n.id, n]));

export function CyberIllustration() {
  return (
    <div className="relative w-full max-w-[460px] mx-auto aspect-[48/38] select-none">
      {/* Subtle radial glow behind core */}
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_50%,rgba(0,217,255,0.16),rgba(139,92,246,0.06)_45%,transparent_72%)] pointer-events-none" />

      {/* Vertical scanning beam */}
      <div className="absolute inset-x-6 top-6 bottom-6 overflow-hidden rounded-3xl pointer-events-none">
        <div className="w-full h-16 bg-gradient-to-b from-transparent via-cyber-cyan/12 to-transparent animate-scanline" />
      </div>

      <svg viewBox="0 0 480 380" className="relative w-full h-full">
        <defs>
          <linearGradient id="edgeGrad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#00D9FF" stopOpacity="0.6" />
            <stop offset="100%" stopColor="#8B5CF6" stopOpacity="0.35" />
          </linearGradient>
        </defs>

        {/* Orbital rings */}
        <motion.circle
          cx="240"
          cy="190"
          r="98"
          fill="none"
          stroke="rgba(0,217,255,0.14)"
          strokeWidth="1"
          strokeDasharray="4 6"
          animate={{ rotate: 360 }}
          transition={{ duration: 48, repeat: Infinity, ease: 'linear' }}
          style={{ transformOrigin: '240px 190px' }}
        />
        <motion.circle
          cx="240"
          cy="190"
          r="148"
          fill="none"
          stroke="rgba(139,92,246,0.12)"
          strokeWidth="1"
          strokeDasharray="2 8"
          animate={{ rotate: -360 }}
          transition={{ duration: 64, repeat: Infinity, ease: 'linear' }}
          style={{ transformOrigin: '240px 190px' }}
        />

        {/* Edges */}
        {EDGES.map(([a, b], idx) => {
          const n1 = byId[a];
          const n2 = byId[b];
          return (
            <g key={`${a}-${b}`}>
              <line
                x1={n1.cx}
                y1={n1.cy}
                x2={n2.cx}
                y2={n2.cy}
                stroke="url(#edgeGrad)"
                strokeWidth={a === 'core' ? '1.3' : '0.9'}
                strokeOpacity={a === 'core' ? '0.6' : '0.32'}
              />
              {/* Animated data pulse packet */}
              <motion.circle
                r={a === 'core' ? 2.4 : 1.7}
                fill={idx % 3 === 0 ? '#8B5CF6' : '#00D9FF'}
                initial={{ cx: n1.cx, cy: n1.cy, opacity: 0 }}
                animate={{
                  cx: [n1.cx, n2.cx],
                  cy: [n1.cy, n2.cy],
                  opacity: [0, 0.95, 0],
                }}
                transition={{
                  duration: 2.4 + (idx % 4) * 0.45,
                  repeat: Infinity,
                  delay: idx * 0.35,
                  ease: 'easeInOut',
                }}
              />
            </g>
          );
        })}

        {/* Nodes */}
        {NODES.map((n, idx) => (
          <g key={n.id}>
            {n.primary && (
              <motion.circle
                cx={n.cx}
                cy={n.cy}
                r={n.r + 12}
                fill="rgba(0,217,255,0.08)"
                stroke="#00D9FF"
                strokeWidth="1"
                strokeOpacity="0.4"
                animate={{ scale: [1, 1.18, 1], opacity: [0.6, 0.18, 0.6] }}
                transition={{ duration: 3.2, repeat: Infinity, ease: 'easeInOut' }}
                style={{ transformOrigin: `${n.cx}px ${n.cy}px` }}
              />
            )}
            <motion.circle
              cx={n.cx}
              cy={n.cy}
              r={n.r}
              fill={n.primary ? '#0D1320' : '#0D1320'}
              stroke={n.primary ? '#00D9FF' : idx % 2 === 0 ? '#3B82F6' : '#8B5CF6'}
              strokeWidth={n.primary ? 2.2 : 1.4}
              initial={{ scale: 0.9, opacity: 0.7 }}
              animate={{ scale: [1, 1.05, 1], opacity: 1 }}
              transition={{ duration: 3.6 + idx * 0.2, repeat: Infinity, ease: 'easeInOut' }}
              style={{ transformOrigin: `${n.cx}px ${n.cy}px` }}
            />
            {n.primary && (
              <path
                d="M240 179l-9 4v7c0 5.5 3.8 10.6 9 12 5.2-1.4 9-6.5 9-12v-7l-9-4z"
                fill="none"
                stroke="#00D9FF"
                strokeWidth="1.8"
                strokeLinejoin="round"
              />
            )}
            {n.label && (
              <text
                x={n.cx}
                y={n.cy + n.r + 15}
                textAnchor="middle"
                fill={n.primary ? '#00D9FF' : '#94A3B8'}
                fontSize={n.primary ? '9.5' : '8'}
                fontFamily="JetBrains Mono, monospace"
                letterSpacing="1.2"
              >
                {n.label}
              </text>
            )}
          </g>
        ))}

        {/* Floating ambient particles */}
        {[
          [75, 65],
          [405, 68],
          [48, 300],
          [425, 315],
          [168, 42],
          [320, 342],
        ].map(([x, y], i) => (
          <motion.circle
            key={i}
            cx={x}
            cy={y}
            r="1.6"
            fill={i % 2 === 0 ? '#00D9FF' : '#8B5CF6'}
            animate={{ y: [-6, 6, -6], opacity: [0.25, 0.8, 0.25] }}
            transition={{ duration: 4.5 + i * 0.6, repeat: Infinity, ease: 'easeInOut' }}
          />
        ))}
      </svg>
    </div>
  );
}
