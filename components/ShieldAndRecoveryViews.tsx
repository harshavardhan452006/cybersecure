'use client';

import React, { useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Download,
  FolderLock,
  HardDrive,
  KeyRound,
  PhoneCall,
  Play,
  Printer,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  analyzeScamCall,
  evaluatePasswordStrength,
  evaluateRansomwareBurst,
  splitSha1ForKAnonymity,
} from '@/lib/scanners';
import {
  COUNTRY_EMERGENCY_GUIDE,
  SCAM_SCRIPT_LIBRARY,
} from '@/lib/seed-data';
import type {
  FamilySettings,
  ProcessAlert,
  ProtectedFolder,
  ScanResult,
} from '@/lib/types';
import { VerdictPanel } from './VerdictPanel';

interface RansomwareShieldViewProps {
  elderMode: boolean;
  folders: ProtectedFolder[];
  processAlerts: ProcessAlert[];
  onToggleFolder: (id: string) => void;
  onScanComplete: (res: ScanResult) => void;
  onAddProcessAlert: (alert: ProcessAlert) => void;
  onOpenPanic: () => void;
}

export function RansomwareShieldView({
  elderMode,
  folders,
  processAlerts,
  onToggleFolder,
  onScanComplete,
  onAddProcessAlert,
  onOpenPanic,
}: RansomwareShieldViewProps) {
  const [simResult, setSimResult] = useState<
    (ScanResult & { shouldAutoSuspend: boolean; offendingProcess: string | null }) | null
  >(null);
  const [restoredMsg, setRestoredMsg] = useState<string | null>(null);

  const runHarmlessSandboxSimulation = () => {
    setRestoredMsg(null);
    const res = evaluateRansomwareBurst([
      {
        filePath: 'CyberSecure_Sandbox\\00_canary_budget.docx',
        operation: 'modify',
        processName: 'sim_locker_harmless.exe',
        isCanary: true,
      },
      {
        filePath: 'CyberSecure_Sandbox\\sample_photo_1.jpg.simlock',
        operation: 'write_high_entropy',
        entropy: 7.94,
        processName: 'sim_locker_harmless.exe',
      },
      {
        filePath: 'CyberSecure_Sandbox\\sample_photo_2.jpg.simlock',
        operation: 'write_high_entropy',
        entropy: 7.91,
        processName: 'sim_locker_harmless.exe',
      },
      {
        filePath: 'CyberSecure_Sandbox\\sample_tax.pdf.simlock',
        operation: 'write_high_entropy',
        entropy: 7.96,
        processName: 'sim_locker_harmless.exe',
      },
      {
        filePath: 'CyberSecure_Sandbox\\sample_tax.pdf.simlock',
        operation: 'rename',
        processName: 'sim_locker_harmless.exe',
      },
      {
        filePath: 'CyberSecure_Sandbox\\sample_photo_1.jpg.simlock',
        operation: 'rename',
        processName: 'sim_locker_harmless.exe',
      },
      {
        filePath: 'CyberSecure_Sandbox\\sample_photo_2.jpg.simlock',
        operation: 'rename',
        processName: 'sim_locker_harmless.exe',
      },
    ]);

    setSimResult(res);
    onScanComplete(res);
    onAddProcessAlert({
      id: `PRC-${Date.now().toString(36).slice(-3).toUpperCase()}`,
      timestamp: 'Just now',
      parentProcess: 'explorer.exe',
      childProcess: 'sim_locker_harmless.exe',
      behavior:
        'Canary tripwire touched + rapid high-entropy rename burst inside CyberSecure_Sandbox',
      verdict: 'Dangerous',
      actionTaken: 'Suspended',
    });
  };

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Ransomware Resilience &amp; Controlled Folders
            </h2>
            <p className="mt-1 text-sm text-stone-600 dark:text-stone-400">
              Guards personal folders with allow-listed apps, hidden canary tripwire files, entropy burst detection, and versioned encrypted backups.
            </p>
          </div>
          <button
            type="button"
            onClick={runHarmlessSandboxSimulation}
            className="inline-flex items-center gap-2 rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12] whitespace-nowrap shrink-0"
          >
            <Play className="h-3.5 w-3.5" />
            Run Safe Sandbox Simulation
          </button>
        </div>

        {/* Protected Folders List */}
        <div className="mt-5 grid gap-3 md:grid-cols-2">
          {folders.map((folder) => (
            <div
              key={folder.id}
              className="rounded-md border border-stone-200 p-4 dark:border-[#26211E] dark:bg-[#181412]"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-2.5 min-w-0">
                  <FolderLock className="mt-0.5 h-4 w-4 shrink-0 text-[#E84A1A]" />
                  <div className="min-w-0">
                    <p className="text-sm font-semibold text-stone-900 dark:text-stone-100">
                      {folder.label}
                    </p>
                    <p className="truncate font-mono text-xs text-stone-500 dark:text-stone-400">
                      {folder.path}
                    </p>
                  </div>
                </div>
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-stone-700 dark:text-stone-300 shrink-0">
                  <input
                    type="checkbox"
                    checked={folder.enabled}
                    onChange={() => onToggleFolder(folder.id)}
                    aria-label={`Protect ${folder.label}`}
                    className="h-4 w-4 accent-[#E84A1A]"
                  />
                  {folder.enabled ? 'Locked' : 'Paused'}
                </label>
              </div>

              <div className="mt-3 space-y-1 border-t border-stone-200/80 pt-2.5 text-xs text-stone-600 dark:border-[#26211E] dark:text-stone-400">
                <p>
                  Canary tripwire:{' '}
                  <span className="font-mono text-stone-800 dark:text-stone-200">
                    {folder.canaryFile}
                  </span>
                </p>
                <p className="font-mono tabular-nums">
                  Backup: {folder.lastBackupAt} · {folder.versionCount} encrypted snapshots
                </p>
              </div>
            </div>
          ))}
        </div>
      </section>

      {simResult && (
        <div className="space-y-3">
          <VerdictPanel
            result={simResult}
            elderMode={elderMode}
            onOpenPanic={onOpenPanic}
          />
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-stone-200 bg-white px-5 py-3.5 dark:border-[#26211E] dark:bg-[#14110F]">
            <div className="flex items-center gap-2.5 text-xs text-stone-700 dark:text-stone-300">
              <HardDrive className="h-4 w-4 text-[#E84A1A]" />
              <span>
                {restoredMsg ||
                  'Simulated process "sim_locker_harmless.exe" is suspended. Restore the 3 sandbox files from your encrypted local snapshot?'}
              </span>
            </div>
            <button
              type="button"
              onClick={() =>
                setRestoredMsg(
                  'All 3 sandbox files were cleanly restored from Version Snapshot #3 (verified SHA-256).'
                )
              }
              className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 px-3 py-1.5 text-xs font-medium text-stone-800 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-200 dark:hover:bg-[#1F1B18] whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Restore Sandbox Snapshot
            </button>
          </div>
        </div>
      )}

      {/* Suspicious Activity & Process Tree Monitor (Module D2) */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-[#E84A1A]" />
          <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
            Suspicious Activity &amp; Process-Tree Monitor
          </h3>
        </div>
        <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
          Watches for abnormal parent-child spawns (e.g. Word launching PowerShell), new startup tasks, and risky browser extensions.
        </p>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-stone-200 text-[11px] font-medium uppercase tracking-wider text-stone-500 dark:border-[#241F1C]">
                <th className="pb-2.5 pr-3">Time</th>
                <th className="pb-2.5 pr-3">Process Tree</th>
                <th className="pb-2.5 pr-3">Behavior</th>
                <th className="pb-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-stone-200/70 dark:divide-[#201C19]">
              {processAlerts.map((alert) => (
                <tr key={alert.id}>
                  <td className="py-3 pr-3 font-mono text-stone-500 dark:text-stone-400 whitespace-nowrap tabular-nums">
                    {alert.timestamp}
                  </td>
                  <td className="py-3 pr-3 font-mono text-stone-900 dark:text-stone-100 whitespace-nowrap">
                    {alert.parentProcess} → {alert.childProcess}
                  </td>
                  <td className="py-3 pr-3 text-stone-700 dark:text-stone-300">
                    {alert.behavior}
                  </td>
                  <td className="py-3 text-right font-medium text-[#E84A1A] whitespace-nowrap">
                    {alert.actionTaken}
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

interface CallsAndIdentityViewProps {
  familySettings: FamilySettings;
  onScanComplete: (res: ScanResult) => void;
  onAskFamily: (res: ScanResult) => void;
  onOpenPanic: () => void;
}

export function CallsAndIdentityView({
  familySettings,
  onScanComplete,
  onAskFamily,
  onOpenPanic,
}: CallsAndIdentityViewProps) {
  const [phoneNumber, setPhoneNumber] = useState('');
  const [callNotes, setCallNotes] = useState('');
  const [callResult, setCallResult] = useState<ScanResult | null>(null);
  const [callError, setCallError] = useState<string | null>(null);

  // Identity / k-Anonymity Breach Check
  const [passwordInput, setPasswordInput] = useState('');
  const [breachStatus, setBreachStatus] = useState<{
    checked: boolean;
    loading: boolean;
    prefix?: string;
    pwnedCount?: number;
    error?: string;
  }>({ checked: false, loading: false });

  const strength = passwordInput ? evaluatePasswordStrength(passwordInput) : null;

  const runCallCheck = (notesOverride?: string, phoneOverride?: string) => {
    const notes = (notesOverride ?? callNotes).trim();
    const phone = (phoneOverride ?? phoneNumber).trim();
    if (!notes && !phone) {
      setCallError('Enter what the caller said or their phone number to check.');
      return;
    }
    setCallError(null);
    const res = analyzeScamCall(notes || 'Unknown caller lookup', phone || undefined);
    setCallResult(res);
    onScanComplete(res);
  };

  const runKAnonymityBreachCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passwordInput) return;
    setBreachStatus({ checked: false, loading: true });

    try {
      const encoded = new TextEncoder().encode(passwordInput);
      const hashBuffer = await window.crypto.subtle.digest('SHA-1', encoded);
      const sha1Hex = Array.from(new Uint8Array(hashBuffer))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase();

      const { prefix, suffix } = splitSha1ForKAnonymity(sha1Hex);

      const resp = await fetch('/api/breach-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix }),
      });

      const data = await resp.json();
      if (!resp.ok || typeof data.rangeText !== 'string') {
        setBreachStatus({
          checked: false,
          loading: false,
          prefix,
          error:
            data.error ||
            'Could not reach HaveIBeenPwned right now. Local password strength audit still succeeded.',
        });
        return;
      }

      const lines = data.rangeText.split(/\r?\n/);
      let count = 0;
      for (const line of lines) {
        const [hashSuffix, occurrences] = line.split(':');
        if (hashSuffix?.trim().toUpperCase() === suffix) {
          count = parseInt(occurrences, 10) || 1;
          break;
        }
      }

      setBreachStatus({
        checked: true,
        loading: false,
        prefix,
        pwnedCount: count,
      });
    } catch {
      setBreachStatus({
        checked: false,
        loading: false,
        error: 'Unable to contact breach lookup service.',
      });
    }
  };

  return (
    <div className="space-y-5">
      {/* Scam Call Helper */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Scam Call Helper &amp; Voice-Clone Defense
            </h2>
            <p className="mt-1 text-sm text-stone-600 dark:text-stone-400">
              Describe what the caller said or look up a suspicious number. Never stay on the line with anyone demanding secrecy or money.
            </p>
          </div>
          <div className="rounded-md border border-stone-200 bg-stone-50 px-3.5 py-2 dark:border-[#2E2824] dark:bg-[#1A1613]">
            <p className="text-[11px] font-medium uppercase tracking-wider text-stone-500">
              Family Safe Word
            </p>
            <p className="mt-0.5 font-mono text-sm font-semibold text-[#E84A1A]">
              {familySettings.safeWord || 'Not set'}
            </p>
          </div>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-3">
          <div className="sm:col-span-1">
            <label
              htmlFor="scam-phone-input"
              className="block text-xs font-medium text-stone-700 dark:text-stone-300"
            >
              Caller number (optional)
            </label>
            <input
              id="scam-phone-input"
              type="text"
              value={phoneNumber}
              onChange={(e) => setPhoneNumber(e.target.value)}
              placeholder="+91 8800-192411"
              className="mt-1 w-full rounded-md border border-stone-300 bg-stone-50 px-3 py-2 font-mono text-sm text-stone-900 dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
            />
          </div>
          <div className="sm:col-span-2">
            <label
              htmlFor="scam-call-notes"
              className="block text-xs font-medium text-stone-700 dark:text-stone-300"
            >
              What did the caller claim or ask you to do?
            </label>
            <input
              id="scam-call-notes"
              type="text"
              value={callNotes}
              onChange={(e) => setCallNotes(e.target.value)}
              placeholder="e.g. Claimed to be police about drugs in a FedEx parcel and asked for a Skype video call..."
              className="mt-1 w-full rounded-md border border-stone-300 bg-stone-50 px-3 py-2 text-sm text-stone-900 dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
            />
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-stone-500 dark:text-stone-400">Test scam call:</span>
            <button
              type="button"
              onClick={() => {
                const ph = '+91 8800-192411';
                const nt =
                  'Caller claimed to be CBI police about drugs in parcel and put me under digital arrest on Skype video call.';
                setPhoneNumber(ph);
                setCallNotes(nt);
                runCallCheck(nt, ph);
              }}
              className="rounded-md border border-stone-300 px-2.5 py-1 text-stone-700 hover:bg-stone-100 dark:border-[#2E2824] dark:text-stone-300 dark:hover:bg-[#1F1B18]"
            >
              Digital Arrest Sample
            </button>
            <button
              type="button"
              onClick={() => {
                const ph = '+1 800-555-0199';
                const nt =
                  'Said my laptop has a virus and asked me to install AnyDesk right now.';
                setPhoneNumber(ph);
                setCallNotes(nt);
                runCallCheck(nt, ph);
              }}
              className="rounded-md border border-stone-300 px-2.5 py-1 text-stone-700 hover:bg-stone-100 dark:border-[#2E2824] dark:text-stone-300 dark:hover:bg-[#1F1B18]"
            >
              Remote Support Sample
            </button>
          </div>

          <button
            type="button"
            onClick={() => runCallCheck()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12] whitespace-nowrap shrink-0"
          >
            <PhoneCall className="h-3.5 w-3.5" />
            Analyze Call
          </button>
        </div>

        {callError && (
          <p className="mt-2 text-xs font-medium text-red-600 dark:text-red-400">
            {callError}
          </p>
        )}
      </section>

      {callResult && (
        <VerdictPanel
          result={callResult}
          elderMode={familySettings.elderMode}
          onAskFamily={() => onAskFamily(callResult)}
          onOpenPanic={onOpenPanic}
        />
      )}

      {/* Scam Script Playbook Library */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
          Common Scam Scripts &amp; How to Respond
        </h3>
        <div className="mt-4 grid gap-4 md:grid-cols-2">
          {SCAM_SCRIPT_LIBRARY.map((script) => (
            <div
              key={script.id}
              className="rounded-md border border-stone-200 p-4 dark:border-[#26211E] dark:bg-[#181412]"
            >
              <p className="text-xs font-medium text-[#E84A1A]">{script.category}</p>
              <h4 className="mt-0.5 text-sm font-semibold text-stone-900 dark:text-stone-100">
                {script.title}
              </h4>
              <p className="mt-2 text-xs italic text-stone-600 dark:text-stone-400">
                {script.commonOpening}
              </p>
              <div className="mt-3 border-t border-stone-200/80 pt-2.5 dark:border-[#26211E]">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-stone-500">
                  How to respond
                </p>
                <ul className="mt-1.5 space-y-1 text-xs text-stone-700 dark:text-stone-300">
                  {script.howToRespond.map((tip, idx) => (
                    <li key={idx}>• {tip}</li>
                  ))}
                </ul>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Account & Identity Safety (k-Anonymity Breach Check) */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex items-start gap-2.5">
          <KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-[#E84A1A]" />
          <div>
            <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Password Breach &amp; Strength Check (k-Anonymity Privacy)
            </h3>
            <p className="mt-1 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
              Your password is hashed locally in your browser. Only the first 5 characters of its SHA-1 hash are sent to HaveIBeenPwned — your actual password never leaves your device.
            </p>
          </div>
        </div>

        <form
          onSubmit={runKAnonymityBreachCheck}
          className="mt-4 flex flex-col gap-3 sm:flex-row"
        >
          <label htmlFor="breach-password-input" className="sr-only">
            Password to check privately
          </label>
          <input
            id="breach-password-input"
            type="password"
            value={passwordInput}
            onChange={(e) => {
              setPasswordInput(e.target.value);
              setBreachStatus({ checked: false, loading: false });
            }}
            placeholder="Type a password to check strength & exposure privately..."
            className="flex-1 rounded-md border border-stone-300 bg-stone-50 px-3 py-2 text-sm text-stone-900 dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
          />
          <button
            type="submit"
            disabled={!passwordInput || breachStatus.loading}
            className="rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12] disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {breachStatus.loading ? 'Checking prefix...' : 'Run k-Anonymity Check'}
          </button>
        </form>

        {strength && (
          <div className="mt-4 rounded-md border border-stone-200 bg-stone-50/70 p-3.5 dark:border-[#26211E] dark:bg-[#181412]">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-stone-800 dark:text-stone-200">
                Local Strength Audit: {strength.label}
              </span>
              <span className="font-mono font-semibold text-stone-900 dark:text-stone-100 tabular-nums">
                {strength.score}/100
              </span>
            </div>
            {strength.tips.length > 0 && (
              <ul className="mt-2 space-y-1 text-xs text-stone-600 dark:text-stone-400">
                {strength.tips.map((t, i) => (
                  <li key={i}>• {t}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {breachStatus.checked && (
          <div
            className={`mt-3 rounded-md border p-3.5 text-xs ${
              (breachStatus.pwnedCount || 0) > 0
                ? 'border-red-500/35 bg-red-500/[0.07] text-red-700 dark:text-red-300'
                : 'border-emerald-500/35 bg-emerald-500/[0.07] text-emerald-700 dark:text-emerald-300'
            }`}
          >
            {(breachStatus.pwnedCount || 0) > 0 ? (
              <p>
                <strong>Exposed in known data breaches:</strong> This password has appeared{' '}
                <span className="font-mono font-semibold tabular-nums">
                  {breachStatus.pwnedCount?.toLocaleString()}
                </span>{' '}
                times in public breach lists. Change it immediately and turn on 2-Factor Authentication (2FA).
              </p>
            ) : (
              <p>
                <strong>Good news:</strong> Not found in known HaveIBeenPwned password breaches (verified via 5-character prefix{' '}
                <span className="font-mono">{breachStatus.prefix}</span>).
              </p>
            )}
          </div>
        )}

        {breachStatus.error && (
          <p className="mt-3 text-xs text-amber-700 dark:text-amber-400">
            {breachStatus.error}
          </p>
        )}
      </section>
    </div>
  );
}

interface PanicRecoveryViewProps {
  onDownloadIncidentReport: (details: {
    countryName: string;
    helpline: string;
    portal: string;
    incidentSummary: string;
    scammerContact: string;
    completedSteps: string[];
  }) => void;
}

const PANIC_STEPS = [
  {
    id: 'step-disconnect',
    title: '1. Pause & disconnect if someone had screen access',
    detail:
      'If you installed AnyDesk, TeamViewer, or QuickSupport, turn off Wi-Fi / unplug Ethernet immediately and uninstall that app.',
  },
  {
    id: 'step-freeze',
    title: '2. Freeze bank cards, UPI, and report within the Golden Hour',
    detail:
      'Call the national cyber helpline (1930 in India) and your bank’s 24×7 fraud helpline to put an immediate lien/freeze on transferred funds.',
  },
  {
    id: 'step-passwords',
    title: '3. Change critical passwords from a DIFFERENT clean device',
    detail:
      'Start with your primary email, banking login, and Apple/Google account. Turn on 2-Factor Authentication (authenticator app or hardware key).',
  },
  {
    id: 'step-evidence',
    title: '4. Preserve evidence before deleting anything',
    detail:
      'Take screenshots of chats, scammer phone numbers, fake websites, bank transaction UTR / reference IDs, and exact date/time.',
  },
  {
    id: 'step-report',
    title: '5. File an official cybercrime complaint & keep the acknowledgement ID',
    detail:
      'Submit your evidence on the official portal and share the acknowledgement number with your bank branch for dispute resolution.',
  },
];

export function PanicRecoveryView({
  onDownloadIncidentReport,
}: PanicRecoveryViewProps) {
  const [countryCode, setCountryCode] = useState('IN');
  const [completed, setCompleted] = useState<Record<string, boolean>>({});
  const [incidentSummary, setIncidentSummary] = useState('');
  const [scammerContact, setScammerContact] = useState('');

  const country =
    COUNTRY_EMERGENCY_GUIDE.find((c) => c.code === countryCode) ||
    COUNTRY_EMERGENCY_GUIDE[0];

  const completedTitles = PANIC_STEPS.filter((s) => completed[s.id]).map(
    (s) => s.title
  );

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-red-500/35 bg-white p-5 dark:border-red-500/30 dark:bg-[#14110F]">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-[#E84A1A]" />
            <div>
              <h2 className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Take a deep breath — let&apos;s secure your accounts step by step
              </h2>
              <p className="mt-1 text-sm text-stone-600 dark:text-stone-400">
                Acting calmly in the first 60 minutes gives banks and authorities the best chance to freeze stolen money and lock down accounts.
              </p>
            </div>
          </div>

          <div className="shrink-0">
            <label
              htmlFor="panic-country-select"
              className="block text-[11px] font-medium uppercase tracking-wider text-stone-500"
            >
              Reporting Country
            </label>
            <select
              id="panic-country-select"
              value={countryCode}
              onChange={(e) => setCountryCode(e.target.value)}
              className="mt-1 rounded-md border border-stone-300 bg-stone-50 px-3 py-1.5 text-xs font-medium text-stone-900 dark:border-[#342D28] dark:bg-[#1A1613] dark:text-stone-100"
            >
              {COUNTRY_EMERGENCY_GUIDE.map((c) => (
                <option key={c.code} value={c.code}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Emergency Helpline Banner */}
        <div className="mt-4 grid gap-4 rounded-md border border-stone-200 bg-stone-50 p-4 dark:border-[#26211E] dark:bg-[#1A1512] md:grid-cols-3">
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-stone-500">
              Immediate Helpline
            </p>
            <p className="mt-1 font-mono text-base font-bold text-[#E84A1A]">
              {country.cyberHelpline}
            </p>
          </div>
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-stone-500">
              Official Reporting Portal
            </p>
            <p className="mt-1 font-mono text-sm font-semibold text-stone-900 dark:text-stone-100">
              {country.portalLabel}
            </p>
          </div>
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-stone-500">
              Bank &amp; Card Freeze Guidance
            </p>
            <p className="mt-1 text-xs leading-relaxed text-stone-700 dark:text-stone-300">
              {country.bankFreezeAdvice}
            </p>
          </div>
        </div>
      </section>

      {/* Interactive Guided Recovery Checklist */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
            Step-by-Step Recovery Checklist
          </h3>
          <span className="font-mono text-xs text-stone-500 dark:text-stone-400 tabular-nums">
            {completedTitles.length}/{PANIC_STEPS.length} completed
          </span>
        </div>

        <div className="mt-4 space-y-2.5">
          {PANIC_STEPS.map((step) => {
            const done = Boolean(completed[step.id]);
            return (
              <label
                key={step.id}
                className={`flex cursor-pointer items-start gap-3 rounded-md border p-3.5 transition-colors ${
                  done
                    ? 'border-emerald-500/35 bg-emerald-500/[0.05]'
                    : 'border-stone-200 hover:bg-stone-50 dark:border-[#26211E] dark:hover:bg-[#191512]'
                }`}
              >
                <input
                  type="checkbox"
                  checked={done}
                  onChange={(e) =>
                    setCompleted((prev) => ({
                      ...prev,
                      [step.id]: e.target.checked,
                    }))
                  }
                  className="mt-1 h-4 w-4 accent-[#E84A1A]"
                />
                <div>
                  <p className="text-sm font-medium text-stone-900 dark:text-stone-100">
                    {step.title}
                  </p>
                  <p className="mt-0.5 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
                    {step.detail}
                  </p>
                </div>
              </label>
            );
          })}
        </div>
      </section>

      {/* Evidence Log & Exportable Report */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
          Prepare Your Incident Report (for Bank / Police)
        </h3>
        <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
          Everything you type stays strictly on your device and formats cleanly for printing or saving as PDF.
        </p>

        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <div>
            <label
              htmlFor="panic-scammer-id"
              className="block text-xs font-medium text-stone-700 dark:text-stone-300"
            >
              Scammer phone, UPI ID, email, or link
            </label>
            <input
              id="panic-scammer-id"
              type="text"
              value={scammerContact}
              onChange={(e) => setScammerContact(e.target.value)}
              placeholder="e.g. +91 8800-XXXXXX, fake-kyc@upi, http://paypa1.xyz"
              className="mt-1 w-full rounded-md border border-stone-300 bg-stone-50 px-3 py-2 text-sm text-stone-900 dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
            />
          </div>
          <div>
            <label
              htmlFor="panic-summary"
              className="block text-xs font-medium text-stone-700 dark:text-stone-300"
            >
              What happened &amp; UTR / Transaction reference numbers
            </label>
            <input
              id="panic-summary"
              type="text"
              value={incidentSummary}
              onChange={(e) => setIncidentSummary(e.target.value)}
              placeholder="e.g. Clicked fake courier SMS at 2:15 PM, entered card OTP, UTR 432198..."
              className="mt-1 w-full rounded-md border border-stone-300 bg-stone-50 px-3 py-2 text-sm text-stone-900 dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
            />
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() =>
              onDownloadIncidentReport({
                countryName: country.name,
                helpline: country.cyberHelpline,
                portal: country.portalLabel,
                incidentSummary:
                  incidentSummary.trim() || 'No incident notes entered yet.',
                scammerContact:
                  scammerContact.trim() || 'Not recorded yet.',
                completedSteps: completedTitles,
              })
            }
            className="inline-flex items-center gap-2 rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12]"
          >
            <Download className="h-3.5 w-3.5" />
            Export Incident Report (HTML / PDF)
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 rounded-md border border-stone-300 px-4 py-2 text-xs font-medium text-stone-800 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-200 dark:hover:bg-[#1F1B18]"
          >
            <Printer className="h-3.5 w-3.5" />
            Print Recovery Sheet
          </button>
          <span className="inline-flex items-center gap-1.5 text-xs text-emerald-700 dark:text-emerald-400">
            <ShieldCheck className="h-3.5 w-3.5" />
            Stored locally only
          </span>
        </div>
      </section>
    </div>
  );
}
