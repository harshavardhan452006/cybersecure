import { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Link2,
  Square,
} from 'lucide-react';
import type { AiStatus, Finding, LogEntry } from '../types';

interface VerdictCardProps {
  finding: Finding;
  entries: LogEntry[];
  maskPii: boolean;
  elderMode: boolean;
  aiStatus: AiStatus;
  streamingText?: string;
  isStreamingThis?: boolean;
  onExplainWithAi: (findingId: string) => void;
  onStopAi: () => void;
  onGoToAiSetup: () => void;
}

export function VerdictCard({
  finding,
  entries,
  maskPii,
  elderMode,
  aiStatus,
  streamingText,
  isStreamingThis = false,
  onExplainWithAi,
  onStopAi,
  onGoToAiSetup,
}: VerdictCardProps) {
  const [showEvidence, setShowEvidence] = useState(false);

  const meta =
    finding.verdict === 'Dangerous'
      ? {
          icon: AlertOctagon,
          color: 'text-red-600 dark:text-red-400',
          border: 'border-red-500/35',
          bg: 'bg-red-500/[0.06] dark:bg-red-500/[0.08]',
          badge: 'bg-red-500/15 text-red-700 dark:text-red-300',
        }
      : finding.verdict === 'Suspicious'
        ? {
            icon: AlertTriangle,
            color: 'text-amber-600 dark:text-amber-400',
            border: 'border-amber-500/35',
            bg: 'bg-amber-500/[0.06] dark:bg-amber-500/[0.08]',
            badge: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
          }
        : {
            icon: CheckCircle2,
            color: 'text-emerald-600 dark:text-emerald-400',
            border: 'border-emerald-500/30',
            bg: 'bg-emerald-500/[0.05] dark:bg-emerald-500/[0.07]',
            badge: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
          };

  const Icon = meta.icon;
  const evidence = entries.filter((e) =>
    finding.evidenceEntryIds.includes(e.id)
  );
  const effectiveAiText = isStreamingThis
    ? streamingText
    : finding.aiExplanation || streamingText;

  return (
    <article
      className={`rounded-lg border ${meta.border} ${meta.bg} p-5 transition-colors`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Icon className={`mt-0.5 h-5 w-5 shrink-0 ${meta.color}`} />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              {finding.id.startsWith('LIVE-') && (
                <span className="rounded bg-[#E84A1A] px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-white">
                  Live Alert
                </span>
              )}
              <span
                className={`rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${meta.badge}`}
              >
                {finding.verdict}
              </span>
              {(finding.severity || finding.redFlags[0]?.severity) && (
                <span className="rounded bg-stone-900/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-stone-800 dark:bg-white/10 dark:text-stone-200">
                  {finding.severity || finding.redFlags[0]?.severity} severity
                </span>
              )}
              <span className="rounded bg-stone-200/80 px-2 py-0.5 text-[11px] font-medium text-stone-700 dark:bg-[#231E1B] dark:text-stone-300">
                {finding.sourceApp}
                {finding.sourceKind ? ` (${finding.sourceKind})` : ''}
              </span>
              <span className="rounded bg-stone-200/60 px-2 py-0.5 font-mono text-[11px] text-stone-600 dark:bg-[#1D1815] dark:text-stone-400">
                {finding.category.replace('_', ' ')}
              </span>
            </div>

            <h3
              className={`mt-1.5 font-semibold text-stone-900 dark:text-[#F4EFEA] ${
                elderMode ? 'text-lg' : 'text-base'
              }`}
            >
              {finding.title}
            </h3>

            <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs text-stone-500 dark:text-stone-400 tabular-nums">
              <span>Risk {finding.riskScore}/100</span>
              <span>·</span>
              <span>Confidence {finding.confidence}%</span>
              <span>·</span>
              <span>{finding.occurrenceCount}x seen</span>
              <span>·</span>
              <span>
                {effectiveAiText ? 'On-Device + Local GGUF AI' : '100% On-Device'}
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isStreamingThis ? (
            <button
              type="button"
              onClick={onStopAi}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-red-600 hover:bg-red-500/20 dark:text-red-300"
            >
              <Square className="h-3.5 w-3.5" />
              Stop Local AI
            </button>
          ) : aiStatus.loaded ? (
            <button
              type="button"
              disabled={aiStatus.generating}
              onClick={() => onExplainWithAi(finding.id)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-[#D13E12] disabled:opacity-50"
            >
              <Cpu className="h-3.5 w-3.5" />
              Explain with Local GGUF
            </button>
          ) : (
            <button
              type="button"
              onClick={onGoToAiSetup}
              className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 bg-white px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:bg-[#1B1714] dark:text-stone-200 dark:hover:bg-[#241E1A]"
            >
              <Cpu className="h-3.5 w-3.5 text-[#E84A1A]" />
              Load .gguf for AI Explain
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
          <p className="mt-1 text-sm leading-relaxed text-stone-800 dark:text-stone-200">
            {finding.whatWeFound}
          </p>
        </div>
        <div>
          <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
            Why this matters
          </p>
          <p className="mt-1 text-sm leading-relaxed text-stone-700 dark:text-stone-300">
            {finding.whyItMatters}
          </p>
        </div>
      </div>

      {finding.detectedUrls && finding.detectedUrls.length > 0 && (
        <div className="mt-3 rounded-md border border-red-500/30 bg-stone-950/90 px-3 py-2 text-xs text-stone-100">
          <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wide text-red-400">
            <Link2 className="h-3.5 w-3.5" />
            <span>
              Detected URL{finding.detectedUrls.length > 1 ? 's' : ''} (Never Opened — Do Not Click)
            </span>
          </div>
          <div className="mt-1 space-y-0.5">
            {finding.detectedUrls.map((url) => (
              <code
                key={url}
                className="block select-all break-all font-mono text-xs text-amber-300"
              >
                {url}
              </code>
            ))}
          </div>
        </div>
      )}

      {/* Embedded Local AI Explanation */}
      {(effectiveAiText || isStreamingThis) && (
        <div className="mt-4 rounded-md border border-[#E84A1A]/35 bg-[#E84A1A]/[0.06] p-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#E84A1A]">
            <Cpu className="h-3.5 w-3.5" />
            <span>
              Offline Local GGUF Analysis ({aiStatus.modelName || 'Local Model'})
              {isStreamingThis ? ' · Generating...' : ''}
            </span>
          </div>
          <p className="mt-1.5 whitespace-pre-wrap text-sm leading-relaxed text-stone-800 dark:text-stone-100">
            {effectiveAiText || 'Thinking locally on CPU...'}
          </p>
        </div>
      )}

      {/* Next steps */}
      <div className="mt-4 border-t border-stone-200/80 pt-4 dark:border-white/10">
        <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
          What to do next
        </p>
        <ol className="mt-2 space-y-1.5 text-sm text-stone-800 dark:text-stone-200">
          {finding.nextSteps.map((step, idx) => (
            <li key={idx} className="flex items-start gap-2.5">
              <span className="mt-0.5 font-mono text-xs font-semibold text-[#E84A1A] tabular-nums">
                {idx + 1}.
              </span>
              <span className="leading-relaxed">{step}</span>
            </li>
          ))}
        </ol>
      </div>

      {/* Evidence toggle */}
      {evidence.length > 0 && (
        <div className="mt-4 border-t border-stone-200/80 pt-3 dark:border-white/10">
          <button
            type="button"
            onClick={() => setShowEvidence((v) => !v)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-stone-600 hover:text-[#E84A1A] dark:text-stone-300"
          >
            {showEvidence ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
            {showEvidence
              ? 'Hide evidence log lines'
              : `Inspect ${evidence.length} matching evidence log line${evidence.length === 1 ? '' : 's'}`}
          </button>

          {showEvidence && (
            <div className="mt-2.5 max-h-64 space-y-1.5 overflow-y-auto rounded-md border border-stone-200 bg-stone-950 p-3 font-mono text-[11px] text-stone-200 dark:border-[#2A231F]">
              {evidence.map((ev) => (
                <div
                  key={ev.id}
                  className="border-b border-stone-800/80 pb-1.5 last:border-b-0 last:pb-0"
                >
                  <div className="text-[10px] text-stone-400">
                    {ev.timestamp} · {ev.level} · {ev.sourcePath} (line{' '}
                    {ev.lineNumber})
                  </div>
                  <div className="mt-0.5 whitespace-pre-wrap break-words text-stone-100">
                    {maskPii ? ev.maskedMessage : ev.message}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </article>
  );
}
