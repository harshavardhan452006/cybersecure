import { AlertTriangle, Clock, Cpu, FileCheck2, Link2, ShieldAlert } from 'lucide-react';
import type { AiStatus, LiveAlertEvent, Severity } from '../types';

export function resolveAlertSeverity(alert: LiveAlertEvent): Severity {
  if (alert.severity) return alert.severity;
  if (alert.verdict === 'Dangerous' || alert.riskScore >= 70) return 'high';
  if (alert.verdict === 'Suspicious' || alert.riskScore >= 40) return 'medium';
  return 'low';
}

export function formatAlertTimestamp(ts: string): string {
  const parsed = Date.parse(ts);
  if (Number.isNaN(parsed)) return ts;
  return new Date(parsed).toLocaleString();
}

export function severityBadgeClass(severity: Severity): string {
  switch (severity) {
    case 'high':
      return 'bg-red-600 text-white';
    case 'medium':
      return 'bg-amber-500 text-stone-950';
    default:
      return 'bg-stone-600 text-white';
  }
}

function isMessageOrEmailSource(sourceApp: string): boolean {
  const lower = sourceApp.toLowerCase();
  return (
    lower.includes('whatsapp') ||
    lower.includes('gmail') ||
    lower.includes('sms') ||
    lower.includes('phone link') ||
    lower.includes('clipboard')
  );
}

interface LiveAlertCardProps {
  alert: LiveAlertEvent;
  aiStatus?: AiStatus;
  onExplainWithAi?: (findingId: string) => void;
}

export function LiveAlertCard({
  alert,
  aiStatus,
  onExplainWithAi,
}: LiveAlertCardProps) {
  const severity = resolveAlertSeverity(alert);
  const detectedUrls = alert.detectedUrls ?? [];
  const reason = alert.reason || alert.summary;
  const isHigh = severity === 'high' || alert.verdict === 'Dangerous';
  const isMessageAlert = Boolean(alert.preClick) || isMessageOrEmailSource(alert.sourceApp);
  const headline = isMessageAlert
    ? alert.verdict === 'Dangerous'
      ? 'DANGEROUS MESSAGE DETECTED'
      : 'SUSPICIOUS MESSAGE DETECTED'
    : alert.title;

  return (
    <div
      className={`rounded-md border p-3 text-xs ${
        isHigh
          ? 'border-red-500/40 bg-red-500/[0.07]'
          : 'border-amber-500/40 bg-amber-500/[0.07]'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span
            className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${severityBadgeClass(
              severity
            )}`}
          >
            {severity} severity
          </span>
          <span className="rounded bg-stone-900/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-stone-800 dark:bg-white/10 dark:text-stone-100">
            {alert.verdict} · Risk {alert.riskScore}/100
          </span>
          <span className="rounded bg-stone-200/80 px-1.5 py-0.5 font-medium text-stone-800 dark:bg-[#231E1B] dark:text-stone-200">
            Source: {alert.sourceApp}
            {alert.sourceKind ? ` (${alert.sourceKind})` : ''}
          </span>
          {alert.preClick ? (
            <span className="inline-flex items-center gap-1 rounded bg-[#E84A1A]/15 px-1.5 py-0.5 text-[10px] font-semibold text-[#E84A1A]">
              <ShieldAlert className="h-3 w-3" />
              Pre-Click Detection
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded bg-stone-500/15 px-1.5 py-0.5 text-[10px] font-medium text-stone-600 dark:text-stone-300">
              <FileCheck2 className="h-3 w-3" />
              Post-Download / System Event
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 font-mono text-[10px] text-stone-500 dark:text-stone-400">
            <Clock className="h-3 w-3" />
            {formatAlertTimestamp(alert.timestamp)}
          </span>
          {aiStatus?.loaded && onExplainWithAi && (alert.findingId || alert.id) && (
            <button
              type="button"
              disabled={aiStatus.generating}
              onClick={() => onExplainWithAi(alert.findingId || alert.id)}
              className="inline-flex items-center gap-1 rounded bg-[#E84A1A] px-2 py-1 text-[10px] font-semibold text-white hover:bg-[#D13E12] disabled:opacity-50"
            >
              <Cpu className="h-3 w-3" />
              Explain with AI
            </button>
          )}
        </div>
      </div>

      <p
        className={`mt-2 font-bold tracking-wide ${
          isHigh
            ? 'text-red-700 dark:text-red-300'
            : 'text-amber-800 dark:text-amber-300'
        }`}
      >
        {headline}
      </p>

      <div className="mt-1 grid grid-cols-1 gap-0.5 text-[11px] text-stone-700 dark:text-stone-300">
        {isMessageAlert && (
          <div>
            <span className="font-semibold text-stone-900 dark:text-stone-100">
              Threat:{' '}
            </span>
            {alert.title}
          </div>
        )}
        <div>
          <span className="font-semibold text-stone-900 dark:text-stone-100">
            Reason:{' '}
          </span>
          {reason}
        </div>
      </div>

      {detectedUrls.length > 0 && (
        <div className="mt-2 rounded border border-red-500/35 bg-stone-950/95 px-2.5 py-2 text-[11px] text-stone-100">
          <div className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wide text-red-400">
            <Link2 className="h-3 w-3" />
            <span>WARNING: DO NOT CLICK THIS LINK.</span>
          </div>
          <div className="mt-1 space-y-0.5">
            {detectedUrls.map((url) => (
              <code
                key={url}
                className="block select-all break-all font-mono text-[11px] text-amber-300"
              >
                {url}
              </code>
            ))}
          </div>
        </div>
      )}

      {alert.isTruncatedPreview && (
        <p className="mt-1.5 inline-flex items-center gap-1 text-[10px] text-amber-700 dark:text-amber-300">
          <AlertTriangle className="h-3 w-3 shrink-0" />
          Windows notification preview was truncated; only the visible snippet was inspected.
        </p>
      )}
    </div>
  );
}
