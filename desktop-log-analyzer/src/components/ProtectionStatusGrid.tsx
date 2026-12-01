import {
  Chrome,
  Clock,
  Globe,
  Mail,
  MessageSquare,
  Smartphone,
} from 'lucide-react';
import type { ProtectionStatusSnapshot, SourceMonitorStatus } from '../types';

function formatShortTime(iso: string | null): string {
  if (!iso) return 'Never';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function stateBadgeStyle(state: string): {
  pill: string;
  dot: string;
} {
  switch (state) {
    case 'active':
      return {
        pill: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
        dot: 'bg-emerald-500',
      };
    case 'standby':
      return {
        pill: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
        dot: 'bg-amber-500',
      };
    case 'disconnected':
    case 'disabled':
    case 'unavailable':
    default:
      return {
        pill: 'bg-stone-500/15 text-stone-700 dark:text-stone-300 border-stone-500/30',
        dot: 'bg-red-500',
      };
  }
}

function sourceIcon(id: string) {
  switch (id) {
    case 'whatsapp_desktop':
      return <MessageSquare className="h-3.5 w-3.5 text-emerald-500" />;
    case 'whatsapp_web':
      return <Globe className="h-3.5 w-3.5 text-emerald-500" />;
    case 'gmail':
      return <Mail className="h-3.5 w-3.5 text-red-500" />;
    case 'sms_phone_link':
      return <Smartphone className="h-3.5 w-3.5 text-sky-500" />;
    default:
      return <Chrome className="h-3.5 w-3.5 text-[#E84A1A]" />;
  }
}

interface ProtectionStatusGridProps {
  snapshot: ProtectionStatusSnapshot | null;
  compact?: boolean;
}

export function ProtectionStatusGrid({
  snapshot,
  compact = false,
}: ProtectionStatusGridProps) {
  if (!snapshot) return null;

  const sources: SourceMonitorStatus[] = [
    snapshot.whatsappDesktop,
    snapshot.whatsappWeb,
    snapshot.gmail,
    snapshot.smsPhoneLink,
  ];

  const ext = snapshot.extension;
  const extState = !ext.bridgeListening
    ? 'unavailable'
    : ext.connected
      ? 'active'
      : 'disconnected';
  const extLabel = !ext.bridgeListening
    ? 'Bridge Error'
    : ext.connected
      ? 'Connected'
      : 'Disconnected';
  const extBadge = stateBadgeStyle(extState);

  const extDetail = ext.bridgeError
    ? ext.bridgeError
    : ext.connected
      ? `Connected (${ext.browsersSeen.length > 0 ? ext.browsersSeen.join(', ') : 'Browser'} v${ext.extensionVersion || '1.0'})${
          ext.blockedClicksCount > 0 ? ` · ${ext.blockedClicksCount} malicious clicks blocked` : ''
        }`
      : `Listening on ${ext.bridgeUrl}. Install & pair the Chrome/Edge extension to inspect WhatsApp Web and Gmail.`;

  return (
    <div
      className={
        compact
          ? 'grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5'
          : 'grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-5'
      }
    >
      {sources.map((src) => {
        const badge = stateBadgeStyle(src.state);
        return (
          <div
            key={src.id}
            className="rounded-md border border-stone-200 bg-white/80 p-2.5 text-xs dark:border-[#2C2521] dark:bg-[#191513]"
          >
            <div className="flex items-start justify-between gap-1.5">
              <div className="flex min-w-0 items-center gap-1.5 font-semibold text-stone-900 dark:text-stone-100">
                {sourceIcon(src.id)}
                <span className="truncate">{src.name}</span>
              </div>
              <span
                className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-semibold ${badge.pill}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${badge.dot}`} />
                {src.statusLabel}
              </span>
            </div>

            {!compact && (
              <p className="mt-1.5 line-clamp-3 text-[11px] leading-snug text-stone-600 dark:text-stone-400">
                {src.detail}
              </p>
            )}

            <div className="mt-2 flex flex-wrap items-center justify-between gap-1 border-t border-stone-100 pt-1.5 font-mono text-[10px] text-stone-500 dark:border-[#27211D] dark:text-stone-400">
              <span>{src.inspectedCount} inspected</span>
              <span className={src.threatsDetected > 0 ? 'font-bold text-red-500' : ''}>
                {src.threatsDetected} threats
              </span>
            </div>

            <div className="mt-1 flex items-center gap-1 text-[10px] text-stone-400">
              <Clock className="h-2.5 w-2.5" />
              <span>Last: {formatShortTime(src.lastInspectedAt)}</span>
            </div>
          </div>
        );
      })}

      {/* 5th card: Browser Extension Connection */}
      <div className="rounded-md border border-stone-200 bg-white/80 p-2.5 text-xs dark:border-[#2C2521] dark:bg-[#191513]">
        <div className="flex items-start justify-between gap-1.5">
          <div className="flex min-w-0 items-center gap-1.5 font-semibold text-stone-900 dark:text-stone-100">
            <Chrome className="h-3.5 w-3.5 text-[#E84A1A]" />
            <span className="truncate">Browser Extension</span>
          </div>
          <span
            className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-semibold ${extBadge.pill}`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${extBadge.dot}`} />
            {extLabel}
          </span>
        </div>

        {!compact && (
          <p className="mt-1.5 line-clamp-3 text-[11px] leading-snug text-stone-600 dark:text-stone-400">
            {extDetail}
          </p>
        )}

        <div className="mt-2 flex flex-wrap items-center justify-between gap-1 border-t border-stone-100 pt-1.5 font-mono text-[10px] text-stone-500 dark:border-[#27211D] dark:text-stone-400">
          <span>
            {ext.browsersSeen.length > 0 ? ext.browsersSeen.join('/') : 'Chrome / Edge'}
          </span>
          <span className={ext.blockedClicksCount > 0 ? 'font-bold text-amber-500' : ''}>
            {ext.blockedClicksCount} blocked
          </span>
        </div>

        <div className="mt-1 flex items-center gap-1 text-[10px] text-stone-400">
          <Clock className="h-2.5 w-2.5" />
          <span>Heartbeat: {formatShortTime(ext.lastHeartbeatAt)}</span>
        </div>
      </div>
    </div>
  );
}
