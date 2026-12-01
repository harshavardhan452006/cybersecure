import { useState } from 'react';
import { History, Lock, Save, Trash2 } from 'lucide-react';
import type { AppSettings, Finding, SavedScanRun } from '../types';

interface HistoryAndSettingsPanelProps {
  history: SavedScanRun[];
  settings: AppSettings;
  dataDir: string;
  onLoadRunFindings: (runId: string) => Promise<Finding[]>;
  onClearHistory: () => void;
  onSaveSettings: (next: AppSettings) => void;
}

export function HistoryAndSettingsPanel({
  history,
  settings,
  dataDir,
  onLoadRunFindings,
  onClearHistory,
  onSaveSettings,
}: HistoryAndSettingsPanelProps) {
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [runFindings, setRunFindings] = useState<Finding[]>([]);

  const updateToggle = (key: keyof AppSettings, value: boolean) => {
    const next = { ...draft, [key]: value };
    setDraft(next);
    onSaveSettings(next);
  };

  const handleViewRun = async (runId: string) => {
    setSelectedRunId(runId);
    const items = await onLoadRunFindings(runId);
    setRunFindings(items);
  };

  return (
    <div className="space-y-5">
      {/* Windows Integration & Privacy Settings */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <h2 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
          Windows Integration, Privacy &amp; UX Preferences
        </h2>
        <p className="mt-1 font-mono text-[11px] text-stone-500">
          Local encrypted SQLite + DPAPI store: {dataDir}
        </p>

        <div className="mt-4 grid gap-3 md:grid-cols-2">
          {(
            [
              {
                key: 'piiMasking',
                title: 'Mask PII & Credentials (Recommended)',
                desc: 'Redacts API tokens, passwords, emails, and Windows usernames in the viewer, local AI prompts, and exported reports.',
              },
              {
                key: 'darkMode',
                title: 'Obsidian Dark Theme',
                desc: 'Switches between CYBERSECURE AI obsidian-vermilion dark mode and clean daylight mode.',
              },
              {
                key: 'elderMode',
                title: 'Larger Accessible Text (Elder Mode)',
                desc: 'Scales base typography to 18px with extra-clear verdict spacing.',
              },
              {
                key: 'toastAlerts',
                title: 'Native Windows Toast Alerts',
                desc: 'Shows a Windows desktop notification if Real-Time Guard detects a high-risk finding.',
              },
              {
                key: 'minimizeToTray',
                title: 'Minimize to System Tray When Guard Runs',
                desc: 'Closing the window hides it to the Windows notification tray instead of stopping Real-Time Guard.',
              },
              {
                key: 'autostartEnabled',
                title: 'Start Minimized on Windows Sign-In',
                desc: 'Registers HKCU\\...\\Run to launch quietly in the system tray at login (no admin required).',
              },
              {
                key: 'explorerContextMenu',
                title: 'Windows Explorer Right-Click Menu',
                desc: 'Adds "Analyze Logs with CYBERSECURE AI" to files and folders in File Explorer (HKCU per-user).',
              },
            ] as const
          ).map((item) => (
            <label
              key={item.key}
              className="flex cursor-pointer items-start justify-between gap-3 rounded-md border border-stone-200 p-3.5 hover:border-[#E84A1A]/50 dark:border-[#26211E] dark:bg-[#181412]"
            >
              <div>
                <p className="text-sm font-medium text-stone-900 dark:text-stone-100">
                  {item.title}
                </p>
                <p className="mt-0.5 text-xs text-stone-500 dark:text-stone-400">
                  {item.desc}
                </p>
              </div>
              <input
                type="checkbox"
                checked={Boolean(draft[item.key])}
                onChange={(e) => updateToggle(item.key, e.target.checked)}
                className="mt-1 h-4 w-4 accent-[#E84A1A]"
              />
            </label>
          ))}
        </div>

        {/* DPAPI Protected Analyst Notes */}
        <div className="mt-4 border-t border-stone-200 pt-4 dark:border-[#241F1C]">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-[#E84A1A]" />
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
              DPAPI-Encrypted Local Incident Notes
            </h3>
          </div>
          <p className="mt-1 text-xs text-stone-500">
            Encrypted with your Windows user credentials (CryptProtectData) before saving to SQLite.
          </p>
          <textarea
            rows={3}
            value={draft.analystNote}
            onChange={(e) => setDraft({ ...draft, analystNote: e.target.value })}
            placeholder="Record private troubleshooting observations, ticket numbers, or suspicious PIDs..."
            className="mt-2 w-full rounded-md border border-stone-300 bg-stone-50 p-3 text-xs text-stone-900 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2723] dark:bg-[#0E0C0A] dark:text-[#F4EFEA]"
          />
          <button
            type="button"
            onClick={() => onSaveSettings(draft)}
            className="mt-2 inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#D13E12]"
          >
            <Save className="h-3.5 w-3.5" />
            Save Encrypted Note &amp; Settings
          </button>
        </div>
      </section>

      {/* Historical Scans */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-[#E84A1A]" />
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Saved Local Scan History ({history.length})
            </h3>
          </div>
          {history.length > 0 && (
            <button
              type="button"
              onClick={onClearHistory}
              className="inline-flex items-center gap-1 rounded border border-red-500/35 px-2.5 py-1 text-xs font-medium text-red-500 hover:bg-red-500/10"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Erase Local History
            </button>
          )}
        </div>

        {history.length === 0 ? (
          <p className="mt-3 text-xs text-stone-500">
            No saved scan runs yet. Every scan automatically stores its score and findings locally.
          </p>
        ) : (
          <div className="mt-3 space-y-2">
            {history.map((run) => (
              <div
                key={run.runId}
                onClick={() => handleViewRun(run.runId)}
                className={`cursor-pointer rounded-md border p-3 transition-colors ${
                  selectedRunId === run.runId
                    ? 'border-[#E84A1A] bg-[#E84A1A]/[0.06]'
                    : 'border-stone-200 hover:bg-stone-50 dark:border-[#26211E] dark:bg-[#181412] dark:hover:bg-[#1E1A17]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div>
                    <span className="font-mono font-semibold text-stone-900 dark:text-stone-100">
                      {run.runId}
                    </span>
                    <span className="ml-2 text-stone-500">{run.scopeLabel}</span>
                  </div>
                  <div className="font-mono text-[11px] tabular-nums">
                    <span className="font-semibold text-[#E84A1A]">
                      {run.overallScore}/100 ({run.grade})
                    </span>{' '}
                    · {run.dangerousCount} dangerous · {run.suspiciousCount} suspicious
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {selectedRunId && (
          <div className="mt-4 border-t border-stone-200 pt-3 dark:border-[#241F1C]">
            <p className="text-xs font-semibold text-stone-700 dark:text-stone-300">
              Saved Findings for {selectedRunId} ({runFindings.length})
            </p>
            <div className="mt-2 space-y-1.5">
              {runFindings.map((f) => (
                <div
                  key={f.id}
                  className="rounded border border-stone-200 px-3 py-2 text-xs dark:border-[#26211E]"
                >
                  <span className="font-semibold text-stone-900 dark:text-stone-100">
                    [{f.verdict} · {f.riskScore}/100] {f.title}
                  </span>{' '}
                  <span className="text-stone-500">({f.sourceApp})</span>
                  <p className="mt-0.5 text-[11px] text-stone-600 dark:text-stone-400">
                    {f.whatWeFound}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
