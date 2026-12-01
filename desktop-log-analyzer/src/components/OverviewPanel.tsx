import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  FileSearch,
  FolderOpen,
  Link2,
  Loader2,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  UploadCloud,
} from 'lucide-react';
import type {
  AiStatus,
  LiveAlertEvent,
  LogEntry,
  ProtectionStatusSnapshot,
  ScanResponse,
  WhatsAppGuardStatus,
} from '../types';
import { LiveAlertCard } from './LiveAlertCard';
import { ProtectionStatusGrid } from './ProtectionStatusGrid';
import { VerdictCard } from './VerdictCard';

interface OverviewPanelProps {
  scan: ScanResponse | null;
  scanning: boolean;
  isElevated: boolean;
  maskPii: boolean;
  elderMode: boolean;
  aiStatus: AiStatus;
  streamingMap: Record<string, string>;
  activeAiFindingId: string | null;
  overviewAiText: string;
  overviewAiStreaming: boolean;
  guardRunning: boolean;
  liveAlerts: LiveAlertEvent[];
  liveEntries: LogEntry[];
  whatsappStatus: WhatsAppGuardStatus | null;
  protectionStatus: ProtectionStatusSnapshot | null;
  onDismissLiveAlerts: () => void;
  onRunAutoScan: (withUac: boolean) => void;
  onPickFiles: () => void;
  onPickFolder: () => void;
  onExport: (format: 'json' | 'csv' | 'html') => void;
  onExplainWithAi: (findingId: string) => void;
  onExplainOverview: (customFocus?: string) => void;
  onStopAi: () => void;
  onGoToAiSetup: () => void;
}

export function OverviewPanel({
  scan,
  scanning,
  isElevated,
  maskPii,
  elderMode,
  aiStatus,
  streamingMap,
  activeAiFindingId,
  overviewAiText,
  overviewAiStreaming,
  guardRunning,
  liveAlerts,
  liveEntries,
  whatsappStatus,
  protectionStatus,
  onDismissLiveAlerts,
  onRunAutoScan,
  onPickFiles,
  onPickFolder,
  onExport,
  onExplainWithAi,
  onExplainOverview,
  onStopAi,
  onGoToAiSetup,
}: OverviewPanelProps) {
  const [categoryFilter, setCategoryFilter] = useState<string>('all');

  const findings = scan?.findings ?? [];
  const filteredFindings =
    categoryFilter === 'all'
      ? findings
      : findings.filter((f) => f.category === categoryFilter);

  const scoreColor =
    !scan
      ? 'text-stone-400'
      : scan.summary.overallScore >= 85
        ? 'text-emerald-600 dark:text-emerald-400'
        : scan.summary.overallScore >= 60
          ? 'text-amber-600 dark:text-amber-400'
          : 'text-red-600 dark:text-red-400';

  return (
    <div className="space-y-5">
      {/* Command Center & Drag-Drop Hero */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-2xl">
            <div className="flex items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded bg-[#E84A1A]/15 px-2 py-0.5 text-[11px] font-semibold text-[#E84A1A]">
                <ShieldCheck className="h-3.5 w-3.5" />
                Windows Native Engine
              </span>
              <span className="rounded bg-stone-200/80 px-2 py-0.5 font-mono text-[11px] text-stone-700 dark:bg-[#231E1B] dark:text-stone-300">
                {isElevated ? 'Administrator Mode' : 'Standard User Mode'}
              </span>
              {guardRunning && (
                <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-300">
                  <Activity className="h-3 w-3" />
                  Live Guard Active
                </span>
              )}
            </div>
            <h2 className="mt-2 text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Real-Time Threat Guard &amp; Desktop Log Analyzer
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
              Live pre-click inspection of visible WhatsApp notification previews &amp; URLs, Windows Clipboard (Ctrl+C), downloaded files/QR images, Edge/Chrome history, and Event Logs—updates Overview alerts automatically without rescanning.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={scanning}
              onClick={() => onRunAutoScan(false)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#D13E12] disabled:opacity-50"
            >
              {scanning ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <FileSearch className="h-3.5 w-3.5" />
              )}
              {scanning ? 'Scanning Logs...' : 'Scan All Logs'}
            </button>

            <button
              type="button"
              disabled={scanning}
              onClick={() => onRunAutoScan(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#E84A1A]/45 bg-[#E84A1A]/10 px-3.5 py-2 text-xs font-medium text-[#E84A1A] transition-colors hover:bg-[#E84A1A]/20 disabled:opacity-50"
              title="Spawns a short-lived elevated UAC collector to include Windows Security (.evtx) and restricted ProgramData logs"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              Scan + Admin Security Logs (UAC)
            </button>

            <button
              type="button"
              disabled={scanning}
              onClick={onPickFiles}
              className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 px-3 py-2 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-200 dark:hover:bg-[#1E1A17]"
            >
              <UploadCloud className="h-3.5 w-3.5" />
              Open Files
            </button>

            <button
              type="button"
              disabled={scanning}
              onClick={onPickFolder}
              className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 px-3 py-2 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-200 dark:hover:bg-[#1E1A17]"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              Open Folder
            </button>
          </div>
        </div>

        {/* Export strip when a scan exists */}
        {scan && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-stone-200 pt-3.5 dark:border-[#241F1C]">
            <div className="font-mono text-[11px] text-stone-500 dark:text-stone-400">
              Run <span className="text-stone-900 dark:text-stone-200">{scan.summary.runId}</span> ·{' '}
              {scan.summary.scopeLabel} · Completed in {scan.summary.durationMs} ms
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-[11px] text-stone-500">Export ({maskPii ? 'PII Masked' : 'Raw'}):</span>
              {(['html', 'json', 'csv'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => onExport(fmt)}
                  className="inline-flex items-center gap-1 rounded border border-stone-300 px-2.5 py-1 text-[11px] font-medium uppercase text-stone-700 hover:border-[#E84A1A] hover:text-[#E84A1A] dark:border-[#342D28] dark:text-stone-300"
                >
                  <Download className="h-3 w-3" />
                  {fmt === 'html' ? 'HTML / PDF' : fmt}
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Real-Time Alerts Feed + Overview LLM Briefing */}
      <div className="grid gap-4 lg:grid-cols-2">
        {/* Live Real-Time Alerts */}
        <section className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Radio
                className={`h-4 w-4 ${
                  guardRunning ? 'animate-pulse text-emerald-500' : 'text-stone-400'
                }`}
              />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-stone-900 dark:text-[#F4EFEA]">
                Real-Time Alerts ({liveAlerts.length})
              </h3>
            </div>
            {liveAlerts.length > 0 && (
              <button
                type="button"
                onClick={onDismissLiveAlerts}
                className="text-[11px] text-stone-500 hover:text-stone-900 dark:hover:text-stone-200"
              >
                Clear alerts
              </button>
            )}
          </div>

          {protectionStatus && (
            <div className="mt-3">
              <ProtectionStatusGrid snapshot={protectionStatus} compact />
            </div>
          )}

          {whatsappStatus && (
            <div
              className={`mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-[11px] ${
                !whatsappStatus.dbAvailable ||
                whatsappStatus.windowsNotificationsEnabled === false ||
                whatsappStatus.whatsappNotificationsEnabled === false
                  ? 'border-amber-500/35 bg-amber-500/[0.08] text-amber-800 dark:text-amber-200'
                  : 'border-stone-200 bg-stone-50 text-stone-600 dark:border-[#241F1C] dark:bg-[#100D0B] dark:text-stone-300'
              }`}
            >
              <span className="min-w-0 flex-1">
                <strong className="font-semibold">Windows Notification Collector:</strong>{' '}
                {whatsappStatus.statusMessage}
                {whatsappStatus.smsStatusMessage ? ` · ${whatsappStatus.smsStatusMessage}` : ''}
              </span>
              <span className="shrink-0 font-mono text-[10px] text-stone-500 dark:text-stone-400">
                {whatsappStatus.notificationsInspected + (whatsappStatus.smsNotificationsInspected ?? 0)} inspected
                {whatsappStatus.deduplicatedCount > 0
                  ? ` · ${whatsappStatus.deduplicatedCount} deduped`
                  : ''}
                {whatsappStatus.missingPreviewCount > 0
                  ? ` · ${whatsappStatus.missingPreviewCount} hidden`
                  : ''}
                {whatsappStatus.truncatedPreviewCount > 0
                  ? ` · ${whatsappStatus.truncatedPreviewCount} truncated`
                  : ''}
              </span>
            </div>
          )}

          {liveAlerts.length > 0 ? (
            <div className="mt-3 max-h-72 space-y-2 overflow-y-auto pr-1">
              {liveAlerts.slice(0, 10).map((a) => (
                <LiveAlertCard
                  key={`${a.id}-${a.timestamp}`}
                  alert={a}
                  aiStatus={aiStatus}
                  onExplainWithAi={onExplainWithAi}
                />
              ))}
            </div>
          ) : (
            <div className="mt-3 rounded-md border border-dashed border-stone-200 bg-stone-50/70 p-3.5 text-xs text-stone-600 dark:border-[#2A2420] dark:bg-[#100D0B] dark:text-stone-400">
              <p className="font-medium text-stone-800 dark:text-stone-200">
                {guardRunning
                  ? 'Listening live for incoming threats...'
                  : 'Real-Time Guard is paused'}
              </p>
              <p className="mt-1 text-[11px] leading-relaxed">
                Pre-click inspection covers WhatsApp Desktop &amp; Phone Link SMS notifications (where visible), WhatsApp Web &amp; Gmail (via the Chrome/Edge extension), and Clipboard URLs (`Ctrl+C`). Saved QR images and downloaded files trigger post-download scanning—links are never opened automatically.
              </p>
              {liveEntries.length > 0 && (
                <div className="mt-2 border-t border-stone-200 pt-2 font-mono text-[10px] text-stone-500 dark:border-[#241F1C]">
                  Latest monitored event: [{liveEntries[0].sourceApp}]{' '}
                  {(maskPii ? liveEntries[0].maskedMessage : liveEntries[0].message).slice(0, 95)}
                </div>
              )}
            </div>
          )}
        </section>

        {/* Overview LLM Explanation */}
        <section className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-[#E84A1A]" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-stone-900 dark:text-[#F4EFEA]">
                Local GGUF AI — Overview Explanation
              </h3>
            </div>

            {overviewAiStreaming ? (
              <button
                type="button"
                onClick={onStopAi}
                className="inline-flex items-center gap-1 rounded bg-red-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-red-700"
              >
                <Square className="h-3 w-3" />
                Stop AI
              </button>
            ) : aiStatus.loaded ? (
              <button
                type="button"
                disabled={!scan || aiStatus.generating}
                onClick={() => onExplainOverview()}
                className="inline-flex items-center gap-1.5 rounded bg-[#E84A1A] px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-[#D13E12] disabled:opacity-50"
              >
                <Cpu className="h-3.5 w-3.5" />
                Explain Overview with Local GGUF
              </button>
            ) : (
              <button
                type="button"
                onClick={onGoToAiSetup}
                className="inline-flex items-center gap-1.5 rounded border border-[#E84A1A]/40 bg-[#E84A1A]/10 px-2.5 py-1 text-[11px] font-medium text-[#E84A1A] hover:bg-[#E84A1A]/20"
              >
                <Cpu className="h-3.5 w-3.5" />
                {aiStatus.loading ? 'Loading Model...' : 'Load .gguf Model'}
              </button>
            )}
          </div>

          {aiStatus.loaded && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {[
                {
                  label: 'WhatsApp & Link Check',
                  prompt: 'Check if there are any suspicious WhatsApp, link, QR, or download threats right now and tell me whether anything is dangerous.',
                },
                {
                  label: 'Top 3 Fixes First',
                  prompt: 'Ignore minor warnings and list only the top 3 urgent items to fix first in simple steps.',
                },
              ].map((q) => (
                <button
                  key={q.label}
                  type="button"
                  disabled={!scan || aiStatus.generating}
                  onClick={() => onExplainOverview(q.prompt)}
                  className="rounded border border-stone-300 px-2 py-0.5 text-[10px] font-medium text-stone-700 hover:border-[#E84A1A] hover:text-[#E84A1A] disabled:opacity-45 dark:border-[#302925] dark:text-stone-300"
                >
                  {q.label}
                </button>
              ))}
            </div>
          )}

          {overviewAiText || overviewAiStreaming ? (
            <div className="mt-3 max-h-56 overflow-y-auto rounded-md border border-[#E84A1A]/35 bg-[#E84A1A]/[0.06] p-3 text-xs leading-relaxed text-stone-800 dark:text-stone-100">
              <div className="mb-1 flex items-center gap-1.5 text-[11px] font-semibold text-[#E84A1A]">
                <Cpu className="h-3 w-3" />
                <span>
                  {aiStatus.modelName || 'Local GGUF'}
                  {overviewAiStreaming ? ' · Streaming locally...' : ' · Complete'}
                </span>
              </div>
              <p className="whitespace-pre-wrap">
                {overviewAiText || 'Analyzing current telemetry & live alerts locally on CPU...'}
              </p>
            </div>
          ) : (
            <div className="mt-3 rounded-md border border-dashed border-stone-200 bg-stone-50/70 p-3.5 text-xs text-stone-600 dark:border-[#2A2420] dark:bg-[#100D0B] dark:text-stone-400">
              <p className="leading-relaxed">
                {aiStatus.loaded
                  ? `Model ready (${aiStatus.modelName}). Click "Explain Overview with Local GGUF" for a live plain-English briefing covering your current score, real-time alerts, and exact next actions.`
                  : 'Load your local .gguf model in Local AI (.gguf) to summarize your entire security overview offline.'}
              </p>
            </div>
          )}
        </section>
      </div>

      {/* KPI Row */}
      {scan ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
            <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
              Log Hygiene Score
            </p>
            <p className={`mt-1.5 text-2xl font-bold tabular-nums ${scoreColor}`}>
              {scan.summary.overallScore}/100{' '}
              <span className="text-base font-semibold">
                ({scan.summary.grade})
              </span>
            </p>
            <p className="mt-1 text-[11px] text-stone-500">
              Calculated 100% locally on-device
            </p>
          </div>

          <div className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
            <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
              Threats &amp; Secret Leaks
            </p>
            <p className="mt-1.5 text-2xl font-bold text-red-600 dark:text-red-400 tabular-nums">
              {scan.summary.dangerousCount}
            </p>
            <p className="mt-1 text-[11px] text-stone-500">
              High-priority findings requiring review
            </p>
          </div>

          <div className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
            <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
              Crashes &amp; Anomalies
            </p>
            <p className="mt-1.5 text-2xl font-bold text-amber-600 dark:text-amber-400 tabular-nums">
              {scan.summary.suspiciousCount}
            </p>
            <p className="mt-1 text-[11px] text-stone-500">
              App faults, bursts, TLS &amp; lock issues
            </p>
          </div>

          <div className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
            <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
              Logs Analyzed
            </p>
            <p className="mt-1.5 text-2xl font-bold text-stone-900 dark:text-[#F4EFEA] tabular-nums">
              {scan.summary.entriesParsed.toLocaleString()}
            </p>
            <p className="mt-1 text-[11px] text-stone-500">
              Across {scan.summary.sourcesScanned} discovered sources
            </p>
          </div>
        </div>
      ) : (
        <div className="rounded-lg border border-dashed border-stone-300 bg-white/60 p-8 text-center dark:border-[#302823] dark:bg-[#14110F]/70">
          <img
            src="/logo.png"
            alt="CYBERSECURE LogGuard"
            className="mx-auto h-16 w-16 rounded-xl object-cover ring-1 ring-[#E84A1A]/45"
          />
          <h3 className="mt-3 text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
            Ready to Inspect Your Windows &amp; Desktop App Logs
          </h3>
          <p className="mx-auto mt-1.5 max-w-xl text-xs leading-relaxed text-stone-600 dark:text-stone-400">
            Click <strong>Scan All Logs</strong> above for automatic system-wide discovery, or drag and drop any Windows Event Log (.evtx), crash report (.wer), or desktop app log file/folder right into this window.
          </p>
        </div>
      )}

      {/* Cross-App Timeline Correlations */}
      {scan && scan.correlations.length > 0 && (
        <section className="rounded-lg border border-amber-500/35 bg-amber-500/[0.06] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-amber-700 dark:text-amber-300">
            <Link2 className="h-4 w-4" />
            Cross-App Timeline Correlations ({scan.correlations.length})
          </div>
          <div className="mt-2.5 space-y-2">
            {scan.correlations.map((c) => (
              <div
                key={c.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-amber-500/20 bg-white/70 px-3 py-2 text-xs dark:bg-[#14110F]/80"
              >
                <span className="font-medium text-stone-800 dark:text-stone-200">
                  {c.summary}
                </span>
                <span className="font-mono text-[11px] text-stone-500">
                  {c.windowStart} → {c.windowEnd}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Findings Filter + Cards */}
      {scan && (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Diagnostic &amp; Security Findings ({filteredFindings.length})
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {[
                { id: 'all', label: `All (${findings.length})` },
                { id: 'link', label: 'Links & Phishing' },
                { id: 'qr', label: 'QR Codes' },
                { id: 'download', label: 'Downloads' },
                { id: 'security', label: 'Security' },
                { id: 'secret_leak', label: 'Secret Leaks' },
                { id: 'crash', label: 'Crashes' },
                { id: 'anomaly', label: 'Anomalies' },
              ].map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setCategoryFilter(tab.id)}
                  className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                    categoryFilter === tab.id
                      ? 'bg-[#E84A1A] text-white'
                      : 'bg-stone-200/70 text-stone-700 hover:bg-stone-300/70 dark:bg-[#1E1A17] dark:text-stone-300 dark:hover:bg-[#29231F]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {filteredFindings.length === 0 ? (
            <div className="flex items-center gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/[0.06] p-5 text-sm text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-5 w-5 shrink-0" />
              <span>
                No threats, leaked secrets, or crash anomalies matched in this category across {scan.summary.entriesParsed.toLocaleString()} parsed entries.
              </span>
            </div>
          ) : (
            <div className="space-y-3.5">
              {filteredFindings.map((f) => (
                <VerdictCard
                  key={f.id}
                  finding={f}
                  entries={scan.entries}
                  maskPii={maskPii}
                  elderMode={elderMode}
                  aiStatus={aiStatus}
                  streamingText={streamingMap[f.id]}
                  isStreamingThis={activeAiFindingId === f.id}
                  onExplainWithAi={onExplainWithAi}
                  onStopAi={onStopAi}
                  onGoToAiSetup={onGoToAiSetup}
                />
              ))}
            </div>
          )}

          {!isElevated && !scan.summary.isAdminElevated && (
            <div className="flex items-center justify-between gap-3 rounded-lg border border-stone-200 bg-white p-3.5 text-xs text-stone-600 dark:border-[#26211E] dark:bg-[#14110F] dark:text-stone-400">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0" />
                <span>
                  Windows <strong>Security (.evtx)</strong> and restricted ProgramData folders were skipped under standard privileges.
                </span>
              </div>
              <button
                type="button"
                onClick={() => onRunAutoScan(true)}
                className="shrink-0 font-medium text-[#E84A1A] hover:underline"
              >
                Include via UAC →
              </button>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
