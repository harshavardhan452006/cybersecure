import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Check,
  Copy,
  Eye,
  EyeOff,
  FolderSearch,
  KeyRound,
  Lock,
  Play,
  Plug,
  RefreshCw,
  Shield,
  ShieldAlert,
  Square,
} from 'lucide-react';
import type {
  AiStatus,
  LiveAlertEvent,
  LogEntry,
  LogSourceInfo,
  ProtectionStatusSnapshot,
  WhatsAppGuardStatus,
} from '../types';
import { LiveAlertCard } from './LiveAlertCard';
import { ProtectionStatusGrid } from './ProtectionStatusGrid';

interface SourcesAndGuardPanelProps {
  sources: LogSourceInfo[];
  guardRunning: boolean;
  liveAlerts: LiveAlertEvent[];
  liveEntries: LogEntry[];
  maskPii: boolean;
  aiStatus: AiStatus;
  whatsappStatus: WhatsAppGuardStatus | null;
  protectionStatus: ProtectionStatusSnapshot | null;
  bridgeToken: string;
  onRefreshSources: () => void;
  onRefreshWhatsappStatus: () => void;
  onRefreshProtectionStatus: () => void;
  onRegenerateBridgeToken: () => void;
  onDismissLiveAlerts: () => void;
  onExplainWithAi: (findingId: string) => void;
  onToggleGuard: (enabled: boolean) => void;
  onInspectSourcePath: (path: string) => void;
}

function formatSize(bytes: number): string {
  if (bytes === 0) return 'Live channel';
  if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${bytes} B`;
}

export function SourcesAndGuardPanel({
  sources,
  guardRunning,
  liveAlerts,
  liveEntries,
  maskPii,
  aiStatus,
  whatsappStatus,
  protectionStatus,
  bridgeToken,
  onRefreshSources,
  onRefreshWhatsappStatus,
  onRefreshProtectionStatus,
  onRegenerateBridgeToken,
  onDismissLiveAlerts,
  onExplainWithAi,
  onToggleGuard,
  onInspectSourcePath,
}: SourcesAndGuardPanelProps) {
  const [showToken, setShowToken] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);

  const handleCopyToken = async () => {
    if (!bridgeToken) return;
    try {
      await navigator.clipboard.writeText(bridgeToken);
      setCopiedToken(true);
      setTimeout(() => setCopiedToken(false), 2000);
    } catch {
      // ignore clipboard permission failure
    }
  };

  const ext = protectionStatus?.extension;
  const dbLabel =
    whatsappStatus?.dbStatus === 'ready'
      ? 'Connected (wpndatabase.db)'
      : whatsappStatus?.dbStatus === 'access_denied'
        ? 'Access Denied'
        : whatsappStatus?.dbStatus === 'missing'
          ? 'Not Found'
          : whatsappStatus?.dbStatus === 'schema_unavailable'
            ? 'Schema Unavailable'
            : 'Unavailable';

  const hasWarning =
    whatsappStatus &&
    (!whatsappStatus.dbAvailable ||
      whatsappStatus.windowsNotificationsEnabled === false ||
      whatsappStatus.whatsappNotificationsEnabled === false);

  return (
    <div className="space-y-5">
      {/* Real-Time Guard Control */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div
              className={`rounded-lg p-2.5 ${
                guardRunning
                  ? 'bg-emerald-500/15 text-emerald-500'
                  : 'bg-stone-200 text-stone-500 dark:bg-[#231E1B]'
              }`}
            >
              <Activity className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Real-Time Live Guard &amp; Three-Source Protection (WhatsApp, Gmail, SMS)
              </h2>
              <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
                Pre-click inspection across WhatsApp Desktop, WhatsApp Web, Gmail, and Phone Link SMS, plus live file/QR download scanning, Clipboard, and Windows Event channels without opening URLs.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => onToggleGuard(!guardRunning)}
            className={`inline-flex items-center gap-1.5 rounded-md px-4 py-2 text-xs font-semibold text-white transition-colors ${
              guardRunning
                ? 'bg-red-600 hover:bg-red-700'
                : 'bg-[#E84A1A] hover:bg-[#D13E12]'
            }`}
          >
            {guardRunning ? (
              <>
                <Square className="h-3.5 w-3.5" />
                Stop Live Guard
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5" />
                Start Live Guard
              </>
            )}
          </button>
        </div>

        {/* Three-Source Status Grid */}
        <div className="mt-4 space-y-2 border-t border-stone-200 pt-4 dark:border-[#241F1C]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#E84A1A]" />
              <span className="text-xs font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Three-Source Message &amp; Email Channels
              </span>
            </div>
            <button
              type="button"
              onClick={() => {
                onRefreshProtectionStatus();
                onRefreshWhatsappStatus();
              }}
              className="inline-flex items-center gap-1 rounded border border-stone-300 px-2 py-1 text-[11px] font-medium text-stone-700 hover:border-[#E84A1A] hover:text-[#E84A1A] dark:border-[#342D28] dark:text-stone-300"
            >
              <RefreshCw className="h-3 w-3" />
              Recheck All Channels
            </button>
          </div>
          <ProtectionStatusGrid snapshot={protectionStatus} />
        </div>

        {/* Chrome & Edge Extension Pairing Card */}
        <div className="mt-4 rounded-md border border-stone-200 bg-stone-50/70 p-3.5 text-xs dark:border-[#241F1C] dark:bg-[#100D0B]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Plug className="h-4 w-4 text-[#E84A1A]" />
              <span className="font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Chrome &amp; Microsoft Edge Extension Bridge (WhatsApp Web &amp; Gmail)
              </span>
              <span
                className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                  ext?.connected
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                    : ext?.bridgeListening
                      ? 'bg-amber-500/20 text-amber-800 dark:text-amber-200'
                      : 'bg-red-500/15 text-red-700 dark:text-red-300'
                }`}
              >
                {ext?.connected
                  ? 'Connected'
                  : ext?.bridgeListening
                    ? 'Waiting for Extension'
                    : 'Bridge Stopped'}
              </span>
            </div>
            <span className="font-mono text-[10px] text-stone-500">
              {ext?.bridgeUrl || 'http://127.0.0.1:47821'}
            </span>
          </div>

          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-stone-700 dark:text-stone-300">
              <KeyRound className="h-3.5 w-3.5 text-[#E84A1A]" />
              Pairing Token:
            </span>
            <code className="rounded border border-stone-200 bg-white px-2 py-1 font-mono text-[11px] text-stone-900 dark:border-[#2C2521] dark:bg-[#181411] dark:text-stone-100">
              {bridgeToken
                ? showToken
                  ? bridgeToken
                  : `${bridgeToken.slice(0, 8)}••••••••••••••••${bridgeToken.slice(-4)}`
                : 'Loading...'}
            </code>
            <button
              type="button"
              onClick={() => setShowToken((v) => !v)}
              className="inline-flex items-center gap-1 rounded border border-stone-300 px-2 py-1 text-[11px] text-stone-700 hover:border-[#E84A1A] dark:border-[#342D28] dark:text-stone-300"
            >
              {showToken ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
              {showToken ? 'Hide' : 'Show'}
            </button>
            <button
              type="button"
              onClick={handleCopyToken}
              className="inline-flex items-center gap-1 rounded border border-stone-300 px-2 py-1 text-[11px] text-stone-700 hover:border-[#E84A1A] dark:border-[#342D28] dark:text-stone-300"
            >
              {copiedToken ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
              {copiedToken ? 'Copied' : 'Copy Token'}
            </button>
            <button
              type="button"
              onClick={onRegenerateBridgeToken}
              className="inline-flex items-center gap-1 rounded border border-stone-300 px-2 py-1 text-[11px] text-stone-700 hover:border-amber-500 dark:border-[#342D28] dark:text-stone-300"
            >
              Regenerate Token
            </button>
          </div>

          <p className="mt-2 text-[11px] leading-relaxed text-stone-600 dark:text-stone-400">
            <strong>Install &amp; Pair:</strong> Open <code>chrome://extensions</code> (Chrome) or <code>edge://extensions</code> (Edge), enable <strong>Developer mode</strong>, click <strong>Load unpacked</strong>, and select <code>desktop-log-analyzer\dist-extension</code> (built via <code>npm run build:extension</code> from <code>browser-extension</code>). Open the CYBERSECUR Guard popup, paste the pairing token above, and click <strong>Connect</strong>. Least-privilege scope: only runs on <code>web.whatsapp.com</code> and <code>mail.google.com</code>; never reads passwords, cookies, or tokens.
          </p>

          {protectionStatus?.diagnostics && protectionStatus.diagnostics.length > 0 && (
            <div className="mt-2.5 border-t border-stone-200 pt-2 dark:border-[#241F1C]">
              <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-stone-500">
                Bridge &amp; Extension Stage Diagnostics (Latest {Math.min(protectionStatus.diagnostics.length, 8)})
              </div>
              <div className="max-h-28 space-y-1 overflow-y-auto pr-1 font-mono text-[10px]">
                {protectionStatus.diagnostics.slice(0, 8).map((d, idx) => (
                  <div
                    key={`${d.timestamp}-${idx}`}
                    className={`rounded border px-2 py-1 ${
                      d.status.includes('Error') ||
                      d.status.includes('Rejected') ||
                      d.status.includes('Unauthorized')
                        ? 'border-red-500/30 bg-red-500/[0.06] text-red-700 dark:text-red-300'
                        : d.status.includes('Threat') || d.status.includes('Skipped')
                          ? 'border-amber-500/30 bg-amber-500/[0.06] text-amber-800 dark:text-amber-200'
                          : 'border-stone-200/80 bg-white/70 text-stone-600 dark:border-[#241F1C] dark:bg-[#14110F] dark:text-stone-400'
                    }`}
                  >
                    [{d.timestamp.slice(11, 19)}] [{d.stage}/{d.source}] <strong>{d.status}</strong>: {d.detail}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Windows Notification Collector Diagnostics (WhatsApp Desktop & Phone Link SMS) */}
        {whatsappStatus && (
          <div
            className={`mt-4 rounded-md border p-3.5 text-xs ${
              hasWarning
                ? 'border-amber-500/40 bg-amber-500/[0.06]'
                : 'border-stone-200 bg-stone-50/70 dark:border-[#241F1C] dark:bg-[#100D0B]'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {hasWarning ? (
                  <AlertTriangle className="h-4 w-4 text-amber-500" />
                ) : (
                  <Bell className="h-4 w-4 text-[#E84A1A]" />
                )}
                <span className="font-semibold text-stone-900 dark:text-[#F4EFEA]">
                  Windows Notification Collector Diagnostics (WhatsApp Desktop &amp; Phone Link SMS)
                </span>
                <span
                  className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                    guardRunning && !hasWarning
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : hasWarning
                        ? 'bg-amber-500/20 text-amber-800 dark:text-amber-200'
                        : 'bg-stone-200 text-stone-700 dark:bg-[#231E1B] dark:text-stone-300'
                  }`}
                >
                  {guardRunning ? (hasWarning ? 'Limited' : 'Active') : 'Paused'}
                </span>
              </div>

              <button
                type="button"
                onClick={onRefreshWhatsappStatus}
                className="inline-flex items-center gap-1 rounded border border-stone-300 px-2 py-1 text-[11px] font-medium text-stone-700 hover:border-[#E84A1A] hover:text-[#E84A1A] dark:border-[#342D28] dark:text-stone-300"
              >
                <RefreshCw className="h-3 w-3" />
                Recheck Status
              </button>
            </div>

            <p className="mt-1.5 text-[11px] text-stone-700 dark:text-stone-300">
              <strong>WhatsApp Desktop:</strong> {whatsappStatus.statusMessage}
            </p>
            {whatsappStatus.smsStatusMessage && (
              <p className="mt-1 text-[11px] text-stone-700 dark:text-stone-300">
                <strong>SMS (Phone Link):</strong> {whatsappStatus.smsStatusMessage}
              </p>
            )}

            <div className="mt-3 grid gap-2 sm:grid-cols-4 lg:grid-cols-8">
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">Notification DB</div>
                <div className="font-mono text-[11px] font-semibold text-stone-900 dark:text-stone-100">
                  {dbLabel}
                </div>
              </div>
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">Windows Toasts</div>
                <div className="font-mono text-[11px] font-semibold text-stone-900 dark:text-stone-100">
                  {whatsappStatus.windowsNotificationsEnabled === null
                    ? 'Unknown'
                    : whatsappStatus.windowsNotificationsEnabled
                      ? 'Enabled'
                      : 'Disabled'}
                </div>
              </div>
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">WhatsApp Toasts</div>
                <div className="font-mono text-[11px] font-semibold text-stone-900 dark:text-stone-100">
                  {whatsappStatus.whatsappNotificationsEnabled === null
                    ? whatsappStatus.whatsappPackageDetected
                      ? 'Default (On)'
                      : 'Not Detected'
                    : whatsappStatus.whatsappNotificationsEnabled
                      ? 'Enabled'
                      : 'Disabled'}
                </div>
              </div>
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">Phone Link SMS</div>
                <div className="font-mono text-[11px] font-semibold text-stone-900 dark:text-stone-100">
                  {!whatsappStatus.smsPackageDetected && !whatsappStatus.smsHandlerDetected
                    ? 'Not Detected'
                    : whatsappStatus.smsNotificationsEnabled === false
                      ? 'Disabled'
                      : 'Available'}
                </div>
              </div>
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">WA Inspected</div>
                <div className="font-mono text-[11px] font-semibold tabular-nums text-stone-900 dark:text-stone-100">
                  {whatsappStatus.notificationsInspected}
                </div>
              </div>
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">SMS Inspected</div>
                <div className="font-mono text-[11px] font-semibold tabular-nums text-stone-900 dark:text-stone-100">
                  {whatsappStatus.smsNotificationsInspected ?? 0}
                </div>
              </div>
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">Hidden / Truncated</div>
                <div className="font-mono text-[11px] font-semibold tabular-nums text-stone-900 dark:text-stone-100">
                  {whatsappStatus.missingPreviewCount + (whatsappStatus.smsMissingPreviewCount ?? 0)} /{' '}
                  {whatsappStatus.truncatedPreviewCount + (whatsappStatus.smsTruncatedPreviewCount ?? 0)}
                </div>
              </div>
              <div className="rounded border border-stone-200/80 bg-white/80 px-2.5 py-1.5 dark:border-[#241F1C] dark:bg-[#14110F]">
                <div className="text-[10px] text-stone-500">Alerts / Deduped</div>
                <div className="font-mono text-[11px] font-semibold tabular-nums text-stone-900 dark:text-stone-100">
                  {whatsappStatus.alertsGenerated} / {whatsappStatus.deduplicatedCount}
                </div>
              </div>
            </div>

            <p className="mt-2.5 text-[10px] leading-relaxed text-stone-500 dark:text-stone-400">
              <strong>Privacy &amp; Windows / Phone Link Limitations:</strong> Benign messages are never stored; personal sender/phone/OTP/UPI fields are masked; URLs are never visited. Windows only exposes WhatsApp Desktop &amp; Phone Link SMS messages that produce visible Windows toast notifications—historical inbox history, muted threads, hidden previews, Focus Assist/DND suppressed messages, disconnected Phone Link phones, and undownloaded attachments/QR images are not visible through notifications.
            </p>
          </div>
        )}

        {/* Live Alerts Feed */}
        <div className="mt-4 space-y-2 border-t border-stone-200 pt-4 dark:border-[#241F1C]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#E84A1A]">
              <ShieldAlert className="h-3.5 w-3.5" />
              Live Guard Alerts ({liveAlerts.length})
            </p>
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

          {liveAlerts.length > 0 ? (
            <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
              {liveAlerts.slice(0, 20).map((a) => (
                <LiveAlertCard
                  key={`${a.id}-${a.timestamp}`}
                  alert={a}
                  aiStatus={aiStatus}
                  onExplainWithAi={onExplainWithAi}
                />
              ))}
            </div>
          ) : (
            <p className="rounded border border-dashed border-stone-200 bg-stone-50/70 px-3 py-2.5 text-[11px] text-stone-500 dark:border-[#241F1C] dark:bg-[#100D0B] dark:text-stone-400">
              {guardRunning
                ? 'No live threats triggered yet. Incoming WhatsApp Desktop/Web messages, Gmail emails, Phone Link SMS previews, files, or QR images with phishing/scam indicators will appear here immediately.'
                : 'Start Live Guard to monitor incoming WhatsApp, Gmail, SMS (Phone Link), files, QR images, and system events in real time.'}
            </p>
          )}
        </div>

        {/* Live Tailed Lines */}
        {liveEntries.length > 0 && (
          <div className="mt-4 border-t border-stone-200 pt-3 dark:border-[#241F1C]">
            <p className="text-xs font-medium text-stone-500">
              Recent Live Tailed Activity ({liveEntries.length})
            </p>
            <div className="mt-2 max-h-44 overflow-auto rounded bg-stone-950 p-2.5 font-mono text-[11px] text-stone-300">
              {liveEntries.slice(0, 40).map((e) => (
                <div key={e.id} className="truncate py-0.5">
                  <span className="text-stone-500">[{e.sourceApp}]</span>{' '}
                  {maskPii ? e.maskedMessage : e.message}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Discovered Sources Table */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Discovered Windows &amp; Desktop App Log Sources ({sources.length})
            </h3>
            <p className="mt-0.5 text-xs text-stone-600 dark:text-stone-400">
              Click Inspect on any desktop app folder to run a targeted scan on that app alone.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshSources}
            className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-300 dark:hover:bg-[#1E1A17]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh Discovery
          </button>
        </div>

        <div className="mt-4 max-h-[420px] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 border-b border-stone-200 bg-stone-100 text-[11px] uppercase tracking-wider text-stone-600 dark:border-[#241F1C] dark:bg-[#1A1613] dark:text-stone-400">
              <tr>
                <th className="px-3 py-2">Application / Channel</th>
                <th className="px-3 py-2">Type</th>
                <th className="px-3 py-2">Records / Files &amp; Size</th>
                <th className="px-3 py-2">Path / Channel</th>
                <th className="px-3 py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-stone-200/70 dark:divide-[#201C19]">
              {sources.map((src) => (
                <tr key={src.id} className="hover:bg-stone-50 dark:hover:bg-[#1A1614]">
                  <td className="px-3 py-2.5 font-medium text-stone-900 dark:text-stone-100">
                    <div className="flex items-center gap-1.5">
                      <Shield className="h-3.5 w-3.5 text-[#E84A1A]" />
                      {src.appName}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-stone-500">
                    {src.category}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-stone-500">
                    {src.category === 'windows_event'
                      ? `${src.fileCount.toLocaleString()} events`
                      : `${src.fileCount.toLocaleString()} files`}{' '}
                    · {formatSize(src.totalBytes)}
                  </td>
                  <td className="max-w-[320px] truncate px-3 py-2.5 font-mono text-[11px] text-stone-500">
                    {src.path}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-right">
                    {src.requiresAdmin && !src.accessible ? (
                      <span className="inline-flex items-center gap-1 text-[11px] text-amber-500">
                        <Lock className="h-3 w-3" />
                        Requires UAC
                      </span>
                    ) : src.category !== 'windows_event' ? (
                      <button
                        type="button"
                        onClick={() => onInspectSourcePath(src.path)}
                        className="inline-flex items-center gap-1 rounded border border-stone-300 px-2.5 py-1 text-[11px] font-medium text-stone-700 hover:border-[#E84A1A] hover:text-[#E84A1A] dark:border-[#342D28] dark:text-stone-300"
                      >
                        <FolderSearch className="h-3 w-3" />
                        Inspect
                      </button>
                    ) : (
                      <span className="text-[11px] text-emerald-500">
                        Auto-included
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
