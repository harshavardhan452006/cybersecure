import { useMemo, useState } from 'react';
import { Eye, EyeOff, Search, X } from 'lucide-react';
import type { LogEntry } from '../types';

interface LogExplorerPanelProps {
  entries: LogEntry[];
  maskPii: boolean;
  onToggleMaskPii: (v: boolean) => void;
}

export function LogExplorerPanel({
  entries,
  maskPii,
  onToggleMaskPii,
}: LogExplorerPanelProps) {
  const [query, setQuery] = useState('');
  const [levelFilter, setLevelFilter] = useState('all');
  const [appFilter, setAppFilter] = useState('all');
  const [selected, setSelected] = useState<LogEntry | null>(null);

  const apps = useMemo(() => {
    const set = new Set(entries.map((e) => e.sourceApp));
    return Array.from(set).sort();
  }, [entries]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((e) => {
      if (levelFilter !== 'all' && e.level !== levelFilter) return false;
      if (appFilter !== 'all' && e.sourceApp !== appFilter) return false;
      if (!q) return true;
      const msg = (maskPii ? e.maskedMessage : e.message).toLowerCase();
      return (
        msg.includes(q) ||
        e.sourceApp.toLowerCase().includes(q) ||
        e.sourceKind.toLowerCase().includes(q) ||
        e.sourcePath.toLowerCase().includes(q) ||
        (e.eventId !== null &&
          e.eventId !== undefined &&
          String(e.eventId).includes(q))
      );
    });
  }, [entries, levelFilter, appFilter, query, maskPii]);

  const levelBadge = (lvl: LogEntry['level']) => {
    switch (lvl) {
      case 'critical':
      case 'audit_failure':
        return 'bg-red-500/15 text-red-600 dark:text-red-300';
      case 'error':
        return 'bg-orange-500/15 text-orange-600 dark:text-orange-300';
      case 'warning':
        return 'bg-amber-500/15 text-amber-600 dark:text-amber-300';
      default:
        return 'bg-stone-200 text-stone-700 dark:bg-[#231E1B] dark:text-stone-300';
    }
  };

  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[240px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-stone-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search message, Event ID (e.g. 4625, 1000), path, or keyword..."
              className="w-full rounded-md border border-stone-300 bg-stone-50 py-1.5 pl-9 pr-3 text-sm text-stone-900 placeholder:text-stone-400 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2723] dark:bg-[#0E0C0A] dark:text-[#F4EFEA]"
            />
          </div>

          <select
            value={levelFilter}
            onChange={(e) => setLevelFilter(e.target.value)}
            className="rounded-md border border-stone-300 bg-stone-50 px-3 py-1.5 text-xs text-stone-800 dark:border-[#2E2723] dark:bg-[#0E0C0A] dark:text-stone-200"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="error">Error</option>
            <option value="audit_failure">Audit Failure</option>
            <option value="warning">Warning</option>
            <option value="info">Info</option>
          </select>

          <select
            value={appFilter}
            onChange={(e) => setAppFilter(e.target.value)}
            className="max-w-[220px] rounded-md border border-stone-300 bg-stone-50 px-3 py-1.5 text-xs text-stone-800 dark:border-[#2E2723] dark:bg-[#0E0C0A] dark:text-stone-200"
          >
            <option value="all">All Apps ({apps.length})</option>
            {apps.map((app) => (
              <option key={app} value={app}>
                {app}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => onToggleMaskPii(!maskPii)}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium ${
              maskPii
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : 'border-stone-300 text-stone-700 dark:border-[#342D28] dark:text-stone-300'
            }`}
          >
            {maskPii ? (
              <EyeOff className="h-3.5 w-3.5" />
            ) : (
              <Eye className="h-3.5 w-3.5" />
            )}
            {maskPii ? 'PII Masking ON' : 'PII Masking OFF'}
          </button>
        </div>

        <p className="mt-2 font-mono text-[11px] text-stone-500">
          Showing {Math.min(filtered.length, 400).toLocaleString()} of{' '}
          {filtered.length.toLocaleString()} matching entries (click any row to inspect full stack/XML)
        </p>
      </section>

      <div className="grid gap-4 lg:grid-cols-3">
        <div
          className={`overflow-hidden rounded-lg border border-stone-200 bg-white dark:border-[#26211E] dark:bg-[#14110F] ${
            selected ? 'lg:col-span-2' : 'lg:col-span-3'
          }`}
        >
          <div className="max-h-[540px] overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-stone-200 bg-stone-100 text-[11px] uppercase tracking-wider text-stone-600 dark:border-[#241F1C] dark:bg-[#1A1613] dark:text-stone-400">
                <tr>
                  <th className="px-3 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">App / Channel</th>
                  <th className="px-3 py-2.5">Level</th>
                  <th className="px-3 py-2.5">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200/70 dark:divide-[#201C19]">
                {filtered.slice(0, 400).map((entry) => (
                  <tr
                    key={entry.id}
                    onClick={() => setSelected(entry)}
                    className={`cursor-pointer transition-colors hover:bg-stone-100/80 dark:hover:bg-[#1E1A17] ${
                      selected?.id === entry.id
                        ? 'bg-[#E84A1A]/10'
                        : ''
                    }`}
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-stone-500 tabular-nums">
                      {entry.timestamp.replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="max-w-[190px] px-3 py-2 font-medium text-stone-800 dark:text-stone-200">
                      <div className="truncate">
                        {entry.sourceApp}
                        {entry.eventId ? (
                          <span className="ml-1 font-mono text-[10px] text-stone-400">
                            #{entry.eventId}
                          </span>
                        ) : null}
                      </div>
                      <div className="truncate font-mono text-[10px] font-normal text-stone-500">
                        {entry.sourceKind}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${levelBadge(
                          entry.level
                        )}`}
                      >
                        {entry.level}
                      </span>
                    </td>
                    <td className="max-w-[520px] truncate px-3 py-2 font-mono text-[11px] text-stone-700 dark:text-stone-300">
                      {maskPii ? entry.maskedMessage : entry.message}
                    </td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td
                      colSpan={4}
                      className="px-4 py-10 text-center text-xs text-stone-500"
                    >
                      No log entries match your filter. Run a scan or adjust search filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {selected && (
          <aside className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
            <div className="flex items-center justify-between border-b border-stone-200 pb-2.5 dark:border-[#241F1C]">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#E84A1A]">
                Log Entry Inspector
              </h4>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="rounded p-1 text-stone-400 hover:text-stone-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <dl className="mt-3 space-y-2 text-xs">
              <div>
                <dt className="text-stone-500">Source App</dt>
                <dd className="font-medium text-stone-900 dark:text-stone-100">
                  {selected.sourceApp} ({selected.sourceKind})
                </dd>
              </div>
              <div>
                <dt className="text-stone-500">Timestamp</dt>
                <dd className="font-mono text-stone-700 dark:text-stone-300">
                  {selected.timestamp}
                </dd>
              </div>
              <div>
                <dt className="text-stone-500">Source Path</dt>
                <dd className="break-all font-mono text-[11px] text-stone-600 dark:text-stone-400">
                  {selected.sourcePath} (line {selected.lineNumber})
                </dd>
              </div>
              {selected.eventId && (
                <div>
                  <dt className="text-stone-500">Windows Event ID</dt>
                  <dd className="font-mono text-stone-700 dark:text-stone-300">
                    {selected.eventId}
                  </dd>
                </div>
              )}
            </dl>
            <div className="mt-3">
              <p className="text-xs text-stone-500">Full Message / Stack Trace</p>
              <pre className="mt-1.5 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded border border-stone-200 bg-stone-950 p-3 font-mono text-[11px] text-stone-200 dark:border-[#2A231F]">
                {maskPii ? selected.maskedMessage : selected.message}
              </pre>
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
