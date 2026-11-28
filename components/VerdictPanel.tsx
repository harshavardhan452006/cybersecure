'use client';

import React from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  HeartHandshake,
  Lock,
  ShieldAlert,
} from 'lucide-react';
import type { ScanResult } from '@/lib/types';

interface VerdictPanelProps {
  result: ScanResult;
  elderMode?: boolean;
  onQuarantine?: () => void;
  onAskFamily?: () => void;
  onOpenPanic?: () => void;
  quarantinedAlready?: boolean;
}

export function VerdictPanel({
  result,
  elderMode = false,
  onQuarantine,
  onAskFamily,
  onOpenPanic,
  quarantinedAlready = false,
}: VerdictPanelProps) {
  const verdictMeta =
    result.verdict === 'Dangerous'
      ? {
          icon: AlertOctagon,
          color: 'text-red-600 dark:text-red-400',
          border: 'border-red-500/35 dark:border-red-500/35',
          bg: 'bg-red-500/[0.06] dark:bg-red-500/[0.08]',
          label: 'Dangerous — Do Not Open or Share',
        }
      : result.verdict === 'Suspicious'
        ? {
            icon: AlertTriangle,
            color: 'text-amber-600 dark:text-amber-400',
            border: 'border-amber-500/35 dark:border-amber-500/35',
            bg: 'bg-amber-500/[0.06] dark:bg-amber-500/[0.08]',
            label: 'Suspicious — Pause and Verify First',
          }
        : {
            icon: CheckCircle2,
            color: 'text-emerald-600 dark:text-emerald-400',
            border: 'border-emerald-500/30 dark:border-emerald-500/30',
            bg: 'bg-emerald-500/[0.05] dark:bg-emerald-500/[0.07]',
            label: 'Safe — No Known Threats Detected',
          };

  const Icon = verdictMeta.icon;

  return (
    <div
      className={`rounded-lg border ${verdictMeta.border} ${verdictMeta.bg} p-5 transition-colors`}
      role="region"
      aria-label={`Scan verdict: ${result.verdict}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <Icon className={`mt-0.5 h-5 w-5 shrink-0 ${verdictMeta.color}`} />
          <div>
            <h3 className={`font-semibold ${verdictMeta.color} ${elderMode ? 'text-xl' : 'text-base'}`}>
              {verdictMeta.label}
            </h3>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-stone-500 dark:text-stone-400 font-mono tabular-nums">
              <span>Risk score {result.riskScore}/100</span>
              <span aria-hidden="true">·</span>
              <span>Confidence {result.confidence}%</span>
              <span aria-hidden="true">·</span>
              <span>
                {result.source === 'on-device + ai'
                  ? 'On-device + Opt-in AI'
                  : '100% On-device'}
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onQuarantine && result.verdict !== 'Safe' && (
            <button
              type="button"
              onClick={onQuarantine}
              disabled={quarantinedAlready}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-[#D13E12] disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Lock className="h-3.5 w-3.5" />
              {quarantinedAlready ? 'In Quarantine' : 'Move to Quarantine'}
            </button>
          )}
          {onAskFamily && (elderMode || result.verdict !== 'Safe') && (
            <button
              type="button"
              onClick={onAskFamily}
              className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 bg-white px-3.5 py-2 text-xs font-medium text-stone-800 transition-colors hover:bg-stone-100 dark:border-[#342D28] dark:bg-[#1B1714] dark:text-stone-200 dark:hover:bg-[#241E1A] whitespace-nowrap shrink-0"
            >
              <HeartHandshake className="h-3.5 w-3.5" />
              Ask my family before opening
            </button>
          )}
          {onOpenPanic && result.verdict === 'Dangerous' && (
            <button
              type="button"
              onClick={onOpenPanic}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-transparent px-3.5 py-2 text-xs font-medium text-red-700 transition-colors hover:bg-red-500/10 dark:text-red-300 whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              Already clicked? Get help
            </button>
          )}
        </div>
      </div>

      {/* Plain-language What & Why */}
      <div className="mt-4 grid gap-4 border-t border-stone-200/80 pt-4 dark:border-white/10 md:grid-cols-2">
        <div>
          <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
            What we found
          </p>
          <p className={`mt-1 leading-relaxed text-stone-800 dark:text-stone-200 ${elderMode ? 'text-base' : 'text-sm'}`}>
            {result.summary}
          </p>
        </div>
        <div>
          <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
            Why this matters
          </p>
          <p className={`mt-1 leading-relaxed text-stone-700 dark:text-stone-300 ${elderMode ? 'text-base' : 'text-sm'}`}>
            {result.whyItMatters}
          </p>
        </div>
      </div>

      {/* Red Flags Breakdown */}
      {result.redFlags.length > 0 && (
        <div className="mt-4 border-t border-stone-200/80 pt-4 dark:border-white/10">
          <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
            Specific warning signs ({result.redFlags.length})
          </p>
          <ul className="mt-2 space-y-2">
            {result.redFlags.map((flag) => (
              <li
                key={flag.id}
                className="rounded-md border border-stone-200/80 bg-white/75 px-3.5 py-2.5 dark:border-white/8 dark:bg-[#14110F]/85"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-medium text-stone-900 dark:text-stone-100">
                    {flag.title}
                  </span>
                  <span
                    className={`text-xs font-medium capitalize ${
                      flag.severity === 'high'
                        ? 'text-red-600 dark:text-red-400'
                        : flag.severity === 'medium'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-stone-500 dark:text-stone-400'
                    }`}
                  >
                    {flag.severity} risk
                  </span>
                </div>
                <p className="mt-1 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
                  {flag.explanation}
                </p>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Calm Actionable Next Steps */}
      <div className="mt-4 border-t border-stone-200/80 pt-4 dark:border-white/10">
        <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
          What to do next
        </p>
        <ol className="mt-2 space-y-1.5 text-sm text-stone-800 dark:text-stone-200">
          {result.nextSteps.map((step, i) => (
            <li key={i} className="flex items-start gap-2.5">
              <span className="font-mono text-xs font-semibold text-[#E84A1A] tabular-nums mt-0.5">
                {i + 1}.
              </span>
              <span className="leading-relaxed">{step}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}
