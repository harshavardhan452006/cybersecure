'use client';

import React, { useState } from 'react';

interface RadarAxis {
  label: string;
  observed: number; // 0-100
  expected: number; // 0-100
  residual: number; // 0-100
}

export function ThreatSurfaceRadar({ axes }: { axes: RadarAxis[] }) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const cx = 210;
  const cy = 112;
  const radius = 74;
  const count = axes.length;

  const getPoint = (index: number, pct: number) => {
    const angle = (Math.PI * 2 * index) / count - Math.PI / 2;
    const r = (radius * pct) / 100;
    return {
      x: cx + r * Math.cos(angle),
      y: cy + r * Math.sin(angle),
    };
  };

  const buildPolygon = (key: 'observed' | 'expected' | 'residual') =>
    axes
      .map((axis, idx) => {
        const pt = getPoint(idx, axis[key]);
        return `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
      })
      .join(' ');

  const rings = [25, 50, 75, 100];
  const activeAxis = hoveredIdx !== null ? axes[hoveredIdx] : null;

  return (
    <div className="relative flex flex-col items-center">
      <div className="mb-1 flex flex-wrap items-center justify-end gap-4 self-end text-xs text-stone-500 dark:text-stone-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#F59E0B]" aria-hidden="true" />
          Observed
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#EA580C]" aria-hidden="true" />
          Protected Target
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#DC2626]" aria-hidden="true" />
          Residual Risk
        </span>
      </div>

      <svg
        viewBox="0 0 420 226"
        className="h-[196px] w-full max-w-[420px] select-none"
        role="img"
        aria-label="Threat Surface Map radar chart across six safety dimensions"
      >
        {/* Concentric hexagonal grid rings */}
        {rings.map((ring) => {
          const pts = axes
            .map((_, idx) => {
              const p = getPoint(idx, ring);
              return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
            })
            .join(' ');
          return (
            <polygon
              key={ring}
              points={pts}
              fill="none"
              className="stroke-stone-300/70 dark:stroke-white/10"
              strokeWidth="1"
            />
          );
        })}

        {/* Axis spokes */}
        {axes.map((axis, idx) => {
          const end = getPoint(idx, 100);
          return (
            <line
              key={axis.label}
              x1={cx}
              y1={cy}
              x2={end.x}
              y2={end.y}
              className="stroke-stone-300/70 dark:stroke-white/10"
              strokeWidth="1"
            />
          );
        })}

        {/* Expected polygon */}
        <polygon
          points={buildPolygon('expected')}
          fill="rgba(234, 88, 12, 0.14)"
          stroke="#EA580C"
          strokeWidth="1.5"
        />

        {/* Residual risk polygon */}
        <polygon
          points={buildPolygon('residual')}
          fill="rgba(220, 38, 38, 0.22)"
          stroke="#DC2626"
          strokeWidth="1.5"
        />

        {/* Observed polygon */}
        <polygon
          points={buildPolygon('observed')}
          fill="rgba(245, 158, 11, 0.24)"
          stroke="#F59E0B"
          strokeWidth="1.75"
        />

        {/* Interactive vertices & axis labels */}
        {axes.map((axis, idx) => {
          const pt = getPoint(idx, axis.observed);
          const labelPt = getPoint(idx, 123);
          const anchor =
            Math.abs(labelPt.x - cx) < 12
              ? 'middle'
              : labelPt.x > cx
                ? 'start'
                : 'end';

          return (
            <g
              key={axis.label}
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx(null)}
              className="cursor-pointer"
            >
              <circle
                cx={pt.x}
                cy={pt.y}
                r={hoveredIdx === idx ? 5 : 3.2}
                fill="#F59E0B"
                stroke="#0C0A09"
                strokeWidth="1.2"
              />
              <text
                x={labelPt.x}
                y={labelPt.y}
                textAnchor={anchor}
                dominantBaseline="middle"
                className={`text-[10.5px] font-medium transition-colors ${
                  hoveredIdx === idx
                    ? 'fill-[#E84A1A] dark:fill-[#F97316]'
                    : 'fill-stone-600 dark:fill-stone-400'
                }`}
              >
                {axis.label}
              </text>
            </g>
          );
        })}
      </svg>

      <div className="mt-1 min-h-[20px] text-center text-xs text-stone-500 dark:text-stone-400 font-mono tabular-nums">
        {activeAxis ? (
          <span>
            {activeAxis.label}: Shield {activeAxis.observed}% · Target{' '}
            {activeAxis.expected}% · Residual {activeAxis.residual}%
          </span>
        ) : (
          <span>Hover any axis node to inspect coverage vs. residual risk</span>
        )}
      </div>
    </div>
  );
}

interface PolarCategory {
  label: string;
  count: number;
  color: string;
  fill: string;
}

export function FindingsPolarChart({
  categories,
}: {
  categories: PolarCategory[];
}) {
  const [hovered, setHovered] = useState<number | null>(null);
  const cx = 110;
  const cy = 104;
  const maxR = 78;
  const maxCount = Math.max(1, ...categories.map((c) => c.count));
  const sliceAngle = (Math.PI * 2) / categories.length;

  const arcPath = (startAngle: number, endAngle: number, r: number) => {
    const x1 = cx + r * Math.cos(startAngle);
    const y1 = cy + r * Math.sin(startAngle);
    const x2 = cx + r * Math.cos(endAngle);
    const y2 = cy + r * Math.sin(endAngle);
    return `M ${cx} ${cy} L ${x1.toFixed(1)} ${y1.toFixed(1)} A ${r.toFixed(1)} ${r.toFixed(1)} 0 0 1 ${x2.toFixed(1)} ${y2.toFixed(1)} Z`;
  };

  return (
    <div className="flex flex-col items-center">
      <div className="mb-3 flex flex-wrap items-center gap-4 self-start text-xs text-stone-500 dark:text-stone-400">
        {categories.map((cat, i) => (
          <span
            key={cat.label}
            onMouseEnter={() => setHovered(i)}
            onMouseLeave={() => setHovered(null)}
            className="inline-flex cursor-pointer items-center gap-1.5"
          >
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: cat.color }}
              aria-hidden="true"
            />
            <span>{cat.label}</span>
            <span className="font-mono tabular-nums text-stone-700 dark:text-stone-300">
              ({cat.count})
            </span>
          </span>
        ))}
      </div>

      <svg
        viewBox="0 0 220 208"
        className="h-[195px] w-full max-w-[220px] select-none"
        role="img"
        aria-label="Findings radial breakdown across phishing, messages, malware, and device checks"
      >
        {[20, 38, 56, 78].map((r) => (
          <circle
            key={r}
            cx={cx}
            cy={cy}
            r={r}
            fill="none"
            className="stroke-stone-300/75 dark:stroke-white/10"
            strokeWidth="1"
          />
        ))}

        {/* Crosshair dividers */}
        {categories.map((_, idx) => {
          const angle = idx * sliceAngle - Math.PI / 2;
          return (
            <line
              key={idx}
              x1={cx}
              y1={cy}
              x2={cx + maxR * Math.cos(angle)}
              y2={cy + maxR * Math.sin(angle)}
              className="stroke-stone-300/70 dark:stroke-white/10"
              strokeWidth="1"
            />
          );
        })}

        {categories.map((cat, idx) => {
          const start = idx * sliceAngle - Math.PI / 2;
          const end = start + sliceAngle;
          const r = 24 + (cat.count / maxCount) * (maxR - 24);
          return (
            <path
              key={cat.label}
              d={arcPath(start, end, r)}
              fill={cat.fill}
              stroke={cat.color}
              strokeWidth={hovered === idx ? 2.2 : 1.3}
              opacity={hovered === null || hovered === idx ? 0.92 : 0.45}
              onMouseEnter={() => setHovered(idx)}
              onMouseLeave={() => setHovered(null)}
              className="cursor-pointer transition-opacity duration-150"
            />
          );
        })}

        <circle
          cx={cx}
          cy={cy}
          r="11"
          className="fill-[#F5F3F0] stroke-stone-300 dark:fill-[#14110F] dark:stroke-white/15"
          strokeWidth="1"
        />
      </svg>
    </div>
  );
}

export function ArchitectureSvgDiagram() {
  return (
    <div className="overflow-x-auto rounded-lg border border-stone-200 bg-stone-50/70 p-4 dark:border-[#26211E] dark:bg-[#100D0B]">
      <svg
        viewBox="0 0 920 430"
        className="h-auto min-w-[740px] w-full select-none"
        role="img"
        aria-label="CYBERSECURE AI split-privilege desktop system architecture diagram"
      >
        <defs>
          <marker
            id="arrow-ember"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#E84A1A" />
          </marker>
          <marker
            id="arrow-muted"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#78716C" />
          </marker>
        </defs>

        {/* Layer 1: Unprivileged UI */}
        <rect
          x="16"
          y="16"
          width="255"
          height="398"
          rx="8"
          className="fill-white stroke-stone-300 dark:fill-[#171311] dark:stroke-[#2A2420]"
          strokeWidth="1.2"
        />
        <text
          x="32"
          y="40"
          className="fill-[#E84A1A] text-[11px] font-semibold tracking-wider uppercase"
        >
          1. Unprivileged UI Layer
        </text>

        <rect
          x="32"
          y="58"
          width="223"
          height="84"
          rx="6"
          className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
        />
        <text x="44" y="80" className="fill-stone-900 dark:fill-stone-100 text-[12px] font-semibold">
          Tauri v2 Desktop WebView
        </text>
        <text x="44" y="99" className="fill-stone-500 dark:fill-stone-400 text-[10.5px]">
          React + TypeScript + Tailwind
        </text>
        <text x="44" y="116" className="fill-stone-500 dark:fill-stone-400 text-[10.5px]">
          Dashboard · Tray Widget · Elder Mode
        </text>
        <text x="44" y="131" className="fill-[#E84A1A] text-[10px]">
          Zero direct disk/admin privileges
        </text>

        <rect
          x="32"
          y="160"
          width="223"
          height="78"
          rx="6"
          className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
        />
        <text x="44" y="182" className="fill-stone-900 dark:fill-stone-100 text-[12px] font-semibold">
          Browser Extension (MV3)
        </text>
        <text x="44" y="201" className="fill-stone-500 dark:fill-stone-400 text-[10.5px]">
          Chrome / Edge / Firefox Guard
        </text>
        <text x="44" y="218" className="fill-stone-500 dark:fill-stone-400 text-[10.5px]">
          Pre-load phishing interstitial
        </text>

        <rect
          x="32"
          y="256"
          width="223"
          height="68"
          rx="6"
          className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
        />
        <text x="44" y="278" className="fill-stone-900 dark:fill-stone-100 text-[12px] font-semibold">
          OS Shell &amp; Clipboard Hooks
        </text>
        <text x="44" y="297" className="fill-stone-500 dark:fill-stone-400 text-[10.5px]">
          Right-click &quot;Scan with CYBERSECURE&quot;
        </text>
        <text x="44" y="313" className="fill-stone-500 dark:fill-stone-400 text-[10.5px]">
          Optional clipboard URL checker
        </text>

        <rect
          x="32"
          y="340"
          width="223"
          height="56"
          rx="6"
          className="fill-amber-500/10 stroke-amber-600/40"
        />
        <text x="44" y="362" className="fill-amber-700 dark:fill-amber-400 text-[11px] font-semibold">
          Hardened IPC Boundary
        </text>
        <text x="44" y="379" className="fill-stone-600 dark:fill-stone-400 text-[10px]">
          Signed named pipe + strict schema ACL
        </text>

        {/* Layer 2: Rust Core Security Service */}
        <rect
          x="306"
          y="16"
          width="332"
          height="398"
          rx="8"
          className="fill-white stroke-[#E84A1A]/50 dark:fill-[#171311] dark:stroke-[#E84A1A]/45"
          strokeWidth="1.4"
        />
        <text
          x="322"
          y="40"
          className="fill-[#E84A1A] text-[11px] font-semibold tracking-wider uppercase"
        >
          2. Rust Core Service (On-Device Default)
        </text>

        {[
          { y: 56, title: 'Link & QR Engine', desc: 'Homoglyphs · Redirects · TLS · Domain Age' },
          { y: 114, title: 'Message & Email Engine', desc: 'ONNX NLP · OCR · SPF/DKIM/DMARC Parser' },
          { y: 172, title: 'File & Malware Engine', desc: 'Watcher · SHA-256 · Magic Bytes · YARA-X' },
          { y: 230, title: 'Ransomware & Activity Guard', desc: 'Canaries · Entropy · Process Tree Suspend' },
        ].map((box) => (
          <g key={box.title}>
            <rect
              x="322"
              y={box.y}
              width="300"
              height="48"
              rx="6"
              className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
            />
            <text x="334" y={box.y + 19} className="fill-stone-900 dark:fill-stone-100 text-[11.5px] font-semibold">
              {box.title}
            </text>
            <text x="334" y={box.y + 36} className="fill-stone-500 dark:fill-stone-400 text-[10px]">
              {box.desc}
            </text>
          </g>
        ))}

        {/* Local Encrypted Storage inside core column */}
        <rect
          x="322"
          y="294"
          width="144"
          height="102"
          rx="6"
          className="fill-stone-100 stroke-stone-300 dark:fill-[#14100E] dark:stroke-[#38302B]"
        />
        <text x="334" y="316" className="fill-stone-900 dark:fill-stone-100 text-[11px] font-semibold">
          SQLCipher DB
        </text>
        <text x="334" y="334" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          AES-256 encrypted
        </text>
        <text x="334" y="350" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Key via DPAPI /
        </text>
        <text x="334" y="364" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          OS Keychain
        </text>
        <text x="334" y="384" className="fill-emerald-600 dark:fill-emerald-400 text-[9.5px] font-medium">
          Zero cloud sync default
        </text>

        <rect
          x="478"
          y="294"
          width="144"
          height="102"
          rx="6"
          className="fill-stone-100 stroke-stone-300 dark:fill-[#14100E] dark:stroke-[#38302B]"
        />
        <text x="490" y="316" className="fill-stone-900 dark:fill-stone-100 text-[11px] font-semibold">
          Vault &amp; Backups
        </text>
        <text x="490" y="334" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Non-executable
        </text>
        <text x="490" y="350" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Quarantine Container
        </text>
        <text x="490" y="366" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          + Versioned Local /
        </text>
        <text x="490" y="380" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          External Snapshots
        </text>

        {/* Layer 3: Opt-In Cloud Reputation & AI */}
        <rect
          x="672"
          y="16"
          width="232"
          height="398"
          rx="8"
          className="fill-white stroke-stone-300 dark:fill-[#171311] dark:stroke-[#2A2420]"
          strokeWidth="1.2"
          strokeDasharray="5 4"
        />
        <text
          x="688"
          y="40"
          className="fill-stone-500 dark:fill-stone-400 text-[11px] font-semibold tracking-wider uppercase"
        >
          3. Opt-In Cloud (Minimal)
        </text>

        <rect
          x="688"
          y="58"
          width="200"
          height="74"
          rx="6"
          className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
        />
        <text x="700" y="80" className="fill-stone-900 dark:fill-stone-100 text-[11.5px] font-semibold">
          Reputation Proxy API
        </text>
        <text x="700" y="98" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Key isolation &amp; rate limiting
        </text>
        <text x="700" y="114" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          No raw file or PII logging
        </text>

        <rect
          x="688"
          y="150"
          width="200"
          height="76"
          rx="6"
          className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
        />
        <text x="700" y="172" className="fill-stone-900 dark:fill-stone-100 text-[11.5px] font-semibold">
          Threat Intel Feeds
        </text>
        <text x="700" y="190" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Google Safe Browsing · URLhaus
        </text>
        <text x="700" y="206" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          VirusTotal (Hash Only) · PhishTank
        </text>

        <rect
          x="688"
          y="244"
          width="200"
          height="66"
          rx="6"
          className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
        />
        <text x="700" y="266" className="fill-stone-900 dark:fill-stone-100 text-[11.5px] font-semibold">
          HaveIBeenPwned Range
        </text>
        <text x="700" y="284" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Strict 5-char SHA-1 k-Anonymity
        </text>
        <text x="700" y="298" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Full passwords never sent
        </text>

        <rect
          x="688"
          y="328"
          width="200"
          height="68"
          rx="6"
          className="fill-stone-50 stroke-stone-300 dark:fill-[#1F1A17] dark:stroke-[#38302B]"
        />
        <text x="700" y="350" className="fill-stone-900 dark:fill-stone-100 text-[11.5px] font-semibold">
          Opt-In Gemini Explainability
        </text>
        <text x="700" y="368" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Plain-language &amp; Screenshot OCR
        </text>
        <text x="700" y="382" className="fill-stone-500 dark:fill-stone-400 text-[10px]">
          Explicit user toggle required
        </text>

        {/* Arrows connecting UI -> Core -> Cloud */}
        <line
          x1="271"
          y1="100"
          x2="304"
          y2="100"
          stroke="#E84A1A"
          strokeWidth="1.8"
          markerEnd="url(#arrow-ember)"
        />
        <line
          x1="271"
          y1="196"
          x2="304"
          y2="196"
          stroke="#E84A1A"
          strokeWidth="1.8"
          markerEnd="url(#arrow-ember)"
        />
        <line
          x1="271"
          y1="286"
          x2="304"
          y2="286"
          stroke="#E84A1A"
          strokeWidth="1.8"
          markerEnd="url(#arrow-ember)"
        />

        <line
          x1="638"
          y1="95"
          x2="670"
          y2="95"
          stroke="#78716C"
          strokeWidth="1.5"
          strokeDasharray="4 3"
          markerEnd="url(#arrow-muted)"
        />
        <line
          x1="638"
          y1="276"
          x2="670"
          y2="276"
          stroke="#78716C"
          strokeWidth="1.5"
          strokeDasharray="4 3"
          markerEnd="url(#arrow-muted)"
        />
        <line
          x1="638"
          y1="360"
          x2="670"
          y2="360"
          stroke="#78716C"
          strokeWidth="1.5"
          strokeDasharray="4 3"
          markerEnd="url(#arrow-muted)"
        />
      </svg>
    </div>
  );
}
