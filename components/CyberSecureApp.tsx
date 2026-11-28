'use client';

import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  ChevronRight,
  Download,
  Eye,
  FolderLock,
  Home,
  Layers,
  LayoutDashboard,
  LifeBuoy,
  Link2,
  MailWarning,
  Menu,
  Moon,
  PhoneCall,
  Plus,
  ShieldAlert,
  Sun,
  X,
} from 'lucide-react';
import { analyzeMessage, analyzeUrl, computeSecurityScore } from '@/lib/scanners';
import {
  DEFAULT_FAMILY_SETTINGS,
  INITIAL_DEVICE_CHECKS,
  INITIAL_PROCESS_ALERTS,
  INITIAL_PROTECTED_FOLDERS,
  INITIAL_QUARANTINE,
  INITIAL_SCANS,
} from '@/lib/seed-data';
import type {
  DeviceHealthCheck,
  FamilySettings,
  NavSection,
  ProcessAlert,
  ProtectedFolder,
  QuarantineItem,
  ScanResult,
} from '@/lib/types';
import { ArchitectureBlueprintView } from './ArchitectureBlueprintView';
import { OverviewSection } from './OverviewSection';
import {
  FileQuarantineView,
  LinkQrScannerView,
  MessageEmailScannerView,
} from './ScannerModules';
import {
  CallsAndIdentityView,
  PanicRecoveryView,
  RansomwareShieldView,
} from './ShieldAndRecoveryViews';
import { VerdictPanel } from './VerdictPanel';

const STORAGE_KEY = 'cybersecure_ai_state_v1';

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  breadcrumb: string;
  title: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'overview',
    label: 'Overview',
    breadcrumb: 'Shield Overview',
    title: 'Personal Shield Overview',
    icon: LayoutDashboard,
  },
  {
    id: 'links',
    label: 'Links & QR',
    breadcrumb: 'Link & QR Scanner',
    title: 'Link & QR Protection',
    icon: Link2,
  },
  {
    id: 'messages',
    label: 'Messages & Email',
    breadcrumb: 'Message Analyzer',
    title: 'Message & Email Protection',
    icon: MailWarning,
  },
  {
    id: 'files',
    label: 'Files & Quarantine',
    breadcrumb: 'File Vault',
    title: 'File Scanner & Quarantine',
    icon: FolderLock,
  },
  {
    id: 'ransomware',
    label: 'Ransomware Guard',
    breadcrumb: 'Ransomware Shield',
    title: 'Ransomware Resilience & Activity',
    icon: ShieldAlert,
  },
  {
    id: 'calls_identity',
    label: 'Calls & Identity',
    breadcrumb: 'Calls & Identity',
    title: 'Scam Call Helper & Identity Safety',
    icon: PhoneCall,
  },
  {
    id: 'panic',
    label: 'Panic Recovery',
    breadcrumb: 'Emergency Recovery',
    title: 'Panic Recovery Wizard',
    icon: LifeBuoy,
  },
  {
    id: 'architecture',
    label: 'Architecture',
    breadcrumb: 'Section 6 Blueprint',
    title: 'Desktop Architecture & Threat Model',
    icon: Layers,
  },
];

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function triggerHtmlReportDownload(filename: string, html: string) {
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function CyberSecureApp() {
  const [section, setSection] = useState<NavSection>('overview');
  const [darkMode, setDarkMode] = useState(true);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [scans, setScans] = useState<ScanResult[]>(INITIAL_SCANS);
  const [quarantine, setQuarantine] =
    useState<QuarantineItem[]>(INITIAL_QUARANTINE);
  const [folders, setFolders] = useState<ProtectedFolder[]>(
    INITIAL_PROTECTED_FOLDERS
  );
  const [processAlerts, setProcessAlerts] = useState<ProcessAlert[]>(
    INITIAL_PROCESS_ALERTS
  );
  const [deviceChecks, setDeviceChecks] = useState<DeviceHealthCheck[]>(
    INITIAL_DEVICE_CHECKS
  );
  const [familySettings, setFamilySettings] = useState<FamilySettings>(
    DEFAULT_FAMILY_SETTINGS
  );

  // Interactive overlays
  const [selectedScan, setSelectedScan] = useState<ScanResult | null>(null);
  const [quickScanOpen, setQuickScanOpen] = useState(false);
  const [quickInput, setQuickInput] = useState('');
  const [quickResult, setQuickResult] = useState<ScanResult | null>(null);
  const [quickError, setQuickError] = useState<string | null>(null);
  const [noticeBanner, setNoticeBanner] = useState<string | null>(null);
  const [hydrated, setHydrated] = useState(false);

  // Hydrate persisted state from localStorage once on client mount
  useEffect(() => {
    const timer = window.setTimeout(() => {
      try {
        const raw = window.localStorage.getItem(STORAGE_KEY);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (Array.isArray(parsed.scans) && parsed.scans.length > 0) {
            setScans(parsed.scans);
          }
          if (Array.isArray(parsed.quarantine)) {
            setQuarantine(parsed.quarantine);
          }
          if (
            Array.isArray(parsed.deviceChecks) &&
            parsed.deviceChecks.length > 0
          ) {
            setDeviceChecks(parsed.deviceChecks);
          }
          if (parsed.familySettings) {
            setFamilySettings({
              ...DEFAULT_FAMILY_SETTINGS,
              ...parsed.familySettings,
            });
          }
          if (typeof parsed.darkMode === 'boolean') {
            setDarkMode(parsed.darkMode);
          }
        }
      } catch {
        // Ignore malformed storage
      } finally {
        setHydrated(true);
      }
    }, 0);
    return () => window.clearTimeout(timer);
  }, []);

  // Sync theme & elder mode classes to <html>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');

    if (familySettings.elderMode) root.classList.add('elder-mode');
    else root.classList.remove('elder-mode');
  }, [darkMode, familySettings.elderMode]);

  // Persist changes
  useEffect(() => {
    if (!hydrated) return;
    try {
      window.localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          scans: scans.slice(0, 40),
          quarantine,
          deviceChecks,
          familySettings,
          darkMode,
        })
      );
    } catch {
      // Ignore quota errors
    }
  }, [hydrated, scans, quarantine, deviceChecks, familySettings, darkMode]);

  const showNotice = (message: string) => {
    setNoticeBanner(message);
    setTimeout(() => {
      setNoticeBanner((current) => (current === message ? null : current));
    }, 5500);
  };

  const handleScanComplete = (res: ScanResult) => {
    setScans((prev) => [res, ...prev]);
  };

  const handleMoveToQuarantine = (item: QuarantineItem) => {
    setQuarantine((prev) => [item, ...prev]);
    showNotice(`"${item.fileName}" was safely isolated in the Quarantine Vault.`);
  };

  const handleRestoreQuarantine = (id: string) => {
    setQuarantine((prev) =>
      prev.map((q) => (q.id === id ? { ...q, status: 'Restored' } : q))
    );
    showNotice('File restored from Quarantine Vault and logged in local audit history.');
  };

  const handleDeleteQuarantine = (id: string) => {
    setQuarantine((prev) =>
      prev.map((q) => (q.id === id ? { ...q, status: 'Deleted' } : q))
    );
    showNotice('Quarantined file was permanently deleted.');
  };

  const handleFixDeviceCheck = (checkId: string) => {
    setDeviceChecks((prev) =>
      prev.map((c) =>
        c.id === checkId
          ? {
              ...c,
              status: 'pass',
              plainExplanation: 'Verified healthy after applying recommended fix.',
              fixAction: 'Protected',
            }
          : c
      )
    );
    showNotice('Device health check resolved — Security Score updated.');
  };

  const handleToggleFolder = (id: string) => {
    setFolders((prev) =>
      prev.map((f) => (f.id === id ? { ...f, enabled: !f.enabled } : f))
    );
  };

  const handleUpdateFamily = (patch: Partial<FamilySettings>) => {
    setFamilySettings((prev) => ({ ...prev, ...patch }));
  };

  const handleAskFamily = (res: ScanResult) => {
    showNotice(
      `Prepared metadata-only safety alert for ${familySettings.guardianName}: "${res.verdict} ${res.category} check (Risk ${res.riskScore}/100)" — private text was NOT shared.`
    );
  };

  const handleRunQuickScan = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickInput.trim();
    if (!trimmed) {
      setQuickError('Paste a link or suspicious message to check.');
      return;
    }
    setQuickError(null);

    const looksLikeUrl =
      /^(https?:\/\/|www\.)\S+$/i.test(trimmed) ||
      (!trimmed.includes(' ') && /^[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(trimmed));

    const res = looksLikeUrl ? analyzeUrl(trimmed) : analyzeMessage(trimmed);
    setQuickResult(res);
    handleScanComplete(res);
  };

  const handleDownloadShieldReport = () => {
    const summary = computeSecurityScore(deviceChecks);
    const rows = scans
      .slice(0, 12)
      .map(
        (s) =>
          `<tr><td>${escapeHtml(s.id)}</td><td>${escapeHtml(s.category)}</td><td>${escapeHtml(s.verdict)} (${s.riskScore}/100)</td><td>${escapeHtml(s.target)}</td><td>${escapeHtml(s.summary)}</td></tr>`
      )
      .join('');

    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CYBERSECURE AI — Security Report</title>
<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:32px auto;color:#18181b;line-height:1.5}
h1{font-size:22px;margin-bottom:4px}table{width:100%;border-collapse:collapse;margin-top:16px;font-size:13px}
th,td{border:1px solid #d4d4d8;padding:8px;text-align:left}th{background:#f4f4f5}</style></head>
<body>
<h1>CYBERSECURE AI — Personal Security &amp; Incident Report</h1>
<p>Generated locally on ${new Date().toLocaleString()} · Security Score: <strong>${summary.score}/100 (${summary.grade})</strong> · Active Quarantined Files: ${quarantine.filter((q) => q.status === 'Quarantined').length}</p>
<h2>Recent Scanned Entities</h2>
<table><thead><tr><th>ID</th><th>Type</th><th>Verdict</th><th>Target</th><th>Plain-Language Summary</th></tr></thead>
<tbody>${rows}</tbody></table>
<p style="margin-top:24px;font-size:12px;color:#52525b">Print this file to PDF (Ctrl/Cmd + P) to save or share with your bank or cybercrime authority.</p>
</body></html>`;

    triggerHtmlReportDownload('cybersecure-ai-security-report.html', html);
    showNotice('Security report downloaded locally (open and print to PDF if needed).');
  };

  const handleDownloadIncidentReport = (details: {
    countryName: string;
    helpline: string;
    portal: string;
    incidentSummary: string;
    scammerContact: string;
    completedSteps: string[];
  }) => {
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CYBERSECURE AI — Incident Evidence Report</title>
<style>body{font-family:system-ui,sans-serif;max-width:780px;margin:32px auto;color:#18181b;line-height:1.6}
h1{font-size:22px;border-bottom:2px solid #e84a1a;padding-bottom:8px}.box{background:#f8f7f5;border:1px solid #e4e4e7;padding:14px;border-radius:6px;margin:14px 0}</style></head>
<body>
<h1>CYBERSECURE AI — Cyber Scam Incident Report</h1>
<p><strong>Date Prepared:</strong> ${new Date().toLocaleString()}<br>
<strong>Jurisdiction:</strong> ${escapeHtml(details.countryName)}<br>
<strong>Helpline / Portal:</strong> ${escapeHtml(details.helpline)} · ${escapeHtml(details.portal)}</p>
<div class="box"><strong>Scammer Identifier (Phone / UPI / Email / Link):</strong><br>${escapeHtml(details.scammerContact)}</div>
<div class="box"><strong>Incident Timeline &amp; Transaction References:</strong><br>${escapeHtml(details.incidentSummary)}</div>
<h2>Recovery Steps Completed (${details.completedSteps.length})</h2>
<ul>${details.completedSteps.map((s) => `<li>${escapeHtml(s)}</li>`).join('') || '<li>Checklist not yet marked</li>'}</ul>
</body></html>`;

    triggerHtmlReportDownload('cybersecure-ai-incident-report.html', html);
    showNotice('Incident evidence report exported locally.');
  };

  const currentNav =
    NAV_ITEMS.find((item) => item.id === section) || NAV_ITEMS[0];
  const activeQuarantineCount = quarantine.filter(
    (q) => q.status === 'Quarantined'
  ).length;

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between">
      <div>
        {/* Brand Wordmark echoing reference screenshot */}
        <div className="flex items-center justify-between px-4 pt-5 pb-4">
          <span className="text-[13px] font-bold tracking-[0.22em] text-stone-900 dark:text-[#F4EFEA] whitespace-nowrap">
            CYBER · SECURE
          </span>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation menu"
            className="rounded p-1 text-stone-500 hover:bg-stone-200 dark:text-stone-400 dark:hover:bg-[#1E1A17] lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Iconic Vermilion-Orange Primary CTA with split + icon */}
        <div className="px-3 pb-4">
          <button
            type="button"
            onClick={() => {
              setQuickScanOpen(true);
              setQuickResult(null);
              setQuickError(null);
              setMobileMenuOpen(false);
            }}
            className="flex w-full items-center justify-between overflow-hidden rounded-md bg-[#E84A1A] text-white transition-colors hover:bg-[#D13E12] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#E84A1A]"
          >
            <span className="px-4 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap">
              Quick Scan
            </span>
            <span className="flex h-full items-center border-l border-white/20 bg-black/10 px-3 py-2.5">
              <Plus className="h-4 w-4" />
            </span>
          </button>
        </div>

        {/* Primary Navigation Links */}
        <nav aria-label="Main navigation" className="space-y-0.5 px-2.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setSection(item.id);
                  setMobileMenuOpen(false);
                }}
                aria-current={active ? 'page' : undefined}
                className={`flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'border border-stone-300 bg-stone-100 text-stone-950 dark:border-[#302925] dark:bg-[#1C1714] dark:text-[#F4EFEA]'
                    : 'border border-transparent text-stone-600 hover:bg-stone-100 hover:text-stone-900 dark:text-stone-400 dark:hover:bg-[#161311] dark:hover:text-stone-200'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      active
                        ? 'text-[#E84A1A]'
                        : 'text-stone-500 dark:text-stone-500'
                    }`}
                  />
                  <span>{item.label}</span>
                </span>
                {item.id === 'files' && activeQuarantineCount > 0 && (
                  <span className="font-mono text-[11px] text-stone-500 dark:text-stone-400 tabular-nums">
                    {activeQuarantineCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom Accessibility, Theme & User Card */}
      <div className="border-t border-stone-200 p-3 dark:border-[#241F1C]">
        <div className="mb-3 grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={() =>
              handleUpdateFamily({ elderMode: !familySettings.elderMode })
            }
            aria-pressed={familySettings.elderMode}
            className={`inline-flex items-center justify-center gap-1.5 rounded-md border px-2 py-1.5 text-[11px] font-medium transition-colors whitespace-nowrap ${
              familySettings.elderMode
                ? 'border-[#E84A1A] bg-[#E84A1A]/15 text-[#E84A1A]'
                : 'border-stone-200 text-stone-600 hover:bg-stone-100 dark:border-[#2B2521] dark:text-stone-400 dark:hover:bg-[#1A1613]'
            }`}
          >
            <Eye className="h-3.5 w-3.5 shrink-0" />
            Elder Mode
          </button>

          <button
            type="button"
            onClick={() => setDarkMode((d) => !d)}
            aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
            className="inline-flex items-center justify-center gap-1.5 rounded-md border border-stone-200 px-2 py-1.5 text-[11px] font-medium text-stone-600 transition-colors hover:bg-stone-100 dark:border-[#2B2521] dark:text-stone-400 dark:hover:bg-[#1A1613] whitespace-nowrap"
          >
            {darkMode ? (
              <>
                <Sun className="h-3.5 w-3.5 shrink-0" />
                Light
              </>
            ) : (
              <>
                <Moon className="h-3.5 w-3.5 shrink-0" />
                Dark
              </>
            )}
          </button>
        </div>

        <div className="flex items-center gap-2.5 rounded-md px-1.5 py-1">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-[#E84A1A]/15 font-mono text-xs font-bold text-[#E84A1A]">
            FS
          </div>
          <div className="min-w-0">
            <p className="truncate text-xs font-semibold text-stone-900 dark:text-stone-100">
              Family Shield
            </p>
            <p className="truncate text-[11px] text-stone-500 dark:text-stone-400">
              On-device · India 1930
            </p>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen overflow-x-hidden bg-[#F5F3F0] text-[#171412] dark:bg-[#0B0908] dark:text-[#F4EFEA]">
      {/* Desktop Fixed Left Sidebar */}
      <aside className="no-print hidden w-[236px] shrink-0 border-r border-stone-200 bg-white dark:border-[#221D1A] dark:bg-[#0E0B0A] lg:block">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile Drawer Sidebar */}
      <AnimatePresence>
        {mobileMenuOpen && (
          <div className="no-print fixed inset-0 z-50 flex lg:hidden">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.15 }}
              onClick={() => setMobileMenuOpen(false)}
              className="fixed inset-0 bg-black/60"
            />
            <motion.aside
              initial={{ x: -240 }}
              animate={{ x: 0 }}
              exit={{ x: -240 }}
              transition={{ duration: 0.18 }}
              className="relative z-10 w-[244px] border-r border-stone-200 bg-white dark:border-[#241F1C] dark:bg-[#0E0B0A]"
            >
              {sidebarContent}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Content Area with subtle warm top ember ambient glow matching screenshot */}
      <div
        className={`flex min-w-0 flex-1 flex-col ${
          darkMode ? 'dark-ember-ambient' : 'light-ember-ambient'
        }`}
      >
        {/* Top Breadcrumb Header Bar */}
        <header className="no-print flex items-center justify-between gap-4 border-b border-stone-200/80 px-4 py-3 dark:border-[#221D1A] lg:px-7">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md border border-stone-300 p-1.5 text-stone-700 hover:bg-stone-100 dark:border-[#2E2824] dark:text-stone-300 dark:hover:bg-[#1B1714] lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <nav
              aria-label="Breadcrumb"
              className="flex items-center gap-1.5 text-xs text-stone-500 dark:text-stone-400 truncate"
            >
              <Home className="h-3.5 w-3.5 shrink-0" />
              <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-60" />
              <span className="truncate">{currentNav.breadcrumb}</span>
              <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-60 hidden sm:inline" />
              <span className="hidden font-medium text-stone-800 dark:text-stone-200 sm:inline">
                CYBERSECURE AI
              </span>
            </nav>
          </div>

          <button
            type="button"
            onClick={handleDownloadShieldReport}
            className="inline-flex items-center gap-2 rounded-md border border-stone-300 bg-white/90 px-3.5 py-1.5 text-xs font-medium text-stone-800 transition-colors hover:bg-stone-100 dark:border-[#322B27] dark:bg-[#191512] dark:text-stone-200 dark:hover:bg-[#231D19] whitespace-nowrap shrink-0"
          >
            <span>Download report</span>
            <Download className="h-3.5 w-3.5" />
          </button>
        </header>

        {/* Main Scroll Viewport */}
        <main className="mx-auto w-full max-w-[1200px] flex-1 px-4 py-4 lg:px-7">
          <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
            <div>
              <h1 className="text-xl font-semibold tracking-tight text-stone-950 dark:text-[#F4EFEA]">
                {currentNav.title}
              </h1>
            </div>
            {familySettings.elderMode && (
              <button
                type="button"
                onClick={() => setSection('panic')}
                className="rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-semibold text-white hover:bg-[#D13E12]"
              >
                Need urgent help? Open Recovery Steps
              </button>
            )}
          </div>

          {/* Calm feedback notice */}
          {noticeBanner && (
            <div
              role="status"
              className="mb-5 flex items-center justify-between gap-3 rounded-md border border-[#E84A1A]/35 bg-[#E84A1A]/[0.08] px-4 py-3 text-xs text-stone-900 dark:text-stone-100"
            >
              <span>{noticeBanner}</span>
              <button
                type="button"
                onClick={() => setNoticeBanner(null)}
                aria-label="Dismiss notification"
                className="text-stone-500 hover:text-stone-900 dark:text-stone-400 dark:hover:text-stone-100"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* Active Workspace View */}
          {section === 'overview' && (
            <OverviewSection
              scans={scans}
              quarantine={quarantine}
              deviceChecks={deviceChecks}
              familySettings={familySettings}
              onSelectScan={setSelectedScan}
              onFixDeviceCheck={handleFixDeviceCheck}
              onUpdateFamily={handleUpdateFamily}
              onNavigate={setSection}
              onOpenQuickScan={() => {
                setQuickScanOpen(true);
                setQuickResult(null);
              }}
            />
          )}

          {section === 'links' && (
            <LinkQrScannerView
              elderMode={familySettings.elderMode}
              onScanComplete={handleScanComplete}
              onAskFamily={handleAskFamily}
              onOpenPanic={() => setSection('panic')}
            />
          )}

          {section === 'messages' && (
            <MessageEmailScannerView
              familySettings={familySettings}
              onEnableCloudAi={() => {
                handleUpdateFamily({ cloudAiOptIn: true });
                showNotice(
                  'Opt-In Cloud AI Screenshot OCR & Explainability enabled. You can turn it off anytime in Family & Tips.'
                );
              }}
              onScanComplete={handleScanComplete}
              onAskFamily={handleAskFamily}
              onOpenPanic={() => setSection('panic')}
            />
          )}

          {section === 'files' && (
            <FileQuarantineView
              elderMode={familySettings.elderMode}
              quarantine={quarantine}
              onScanComplete={handleScanComplete}
              onMoveToQuarantine={handleMoveToQuarantine}
              onRestoreQuarantine={handleRestoreQuarantine}
              onDeleteQuarantine={handleDeleteQuarantine}
              onAskFamily={handleAskFamily}
            />
          )}

          {section === 'ransomware' && (
            <RansomwareShieldView
              elderMode={familySettings.elderMode}
              folders={folders}
              processAlerts={processAlerts}
              onToggleFolder={handleToggleFolder}
              onScanComplete={handleScanComplete}
              onAddProcessAlert={(alert) =>
                setProcessAlerts((prev) => [alert, ...prev])
              }
              onOpenPanic={() => setSection('panic')}
            />
          )}

          {section === 'calls_identity' && (
            <CallsAndIdentityView
              familySettings={familySettings}
              onScanComplete={handleScanComplete}
              onAskFamily={handleAskFamily}
              onOpenPanic={() => setSection('panic')}
            />
          )}

          {section === 'panic' && (
            <PanicRecoveryView
              onDownloadIncidentReport={handleDownloadIncidentReport}
            />
          )}

          {section === 'architecture' && <ArchitectureBlueprintView />}
        </main>
      </div>

      {/* Quick Scan Modal (System Tray Widget Equivalent) */}
      <AnimatePresence>
        {quickScanOpen && (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center p-4"
            role="dialog"
            aria-modal="true"
            aria-labelledby="quick-scan-title"
          >
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.14 }}
              onClick={() => setQuickScanOpen(false)}
              className="fixed inset-0 bg-black/70"
            />
            <motion.div
              initial={{ opacity: 0, scale: 0.97 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.97 }}
              transition={{ duration: 0.16 }}
              className="relative z-10 max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-stone-200 bg-white p-6 dark:border-[#2E2824] dark:bg-[#14110F]"
            >
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h2
                    id="quick-scan-title"
                    className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]"
                  >
                    Quick Safety Check — &ldquo;Is this safe?&rdquo;
                  </h2>
                  <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
                    Paste any link, SMS, WhatsApp text, or email snippet. Analyzed immediately on your device.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setQuickScanOpen(false)}
                  aria-label="Close Quick Scan"
                  className="rounded-md p-1.5 text-stone-500 hover:bg-stone-100 dark:text-stone-400 dark:hover:bg-[#1F1B18]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <form onSubmit={handleRunQuickScan} className="mt-4 space-y-3">
                <label htmlFor="quick-scan-field" className="sr-only">
                  Paste link or message
                </label>
                <textarea
                  id="quick-scan-field"
                  rows={3}
                  value={quickInput}
                  onChange={(e) => setQuickInput(e.target.value)}
                  placeholder="Paste a URL (e.g. http://paypa1-verify.xyz/otp) or message text..."
                  className="w-full rounded-md border border-stone-300 bg-stone-50 p-3 text-sm text-stone-900 placeholder:text-stone-400 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
                />

                {quickError && (
                  <p className="text-xs font-medium text-red-600 dark:text-red-400">
                    {quickError}
                  </p>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <button
                    type="button"
                    onClick={() =>
                      setQuickInput('http://paypa1-security-alert.xyz/verify-otp')
                    }
                    className="text-xs text-stone-500 underline hover:text-stone-800 dark:text-stone-400 dark:hover:text-stone-200"
                  >
                    Fill sample phishing URL
                  </button>
                  <button
                    type="submit"
                    className="rounded-md bg-[#E84A1A] px-5 py-2 text-xs font-medium text-white hover:bg-[#D13E12]"
                  >
                    Analyze Now
                  </button>
                </div>
              </form>

              {quickResult && (
                <div className="mt-5">
                  <VerdictPanel
                    result={quickResult}
                    elderMode={familySettings.elderMode}
                    onAskFamily={() => handleAskFamily(quickResult)}
                    onOpenPanic={() => {
                      setQuickScanOpen(false);
                      setSection('panic');
                    }}
                  />
                </div>
              )}
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Slide-over Historical Verdict Inspector */}
      <AnimatePresence>
        {selectedScan && (
          <div
            className="fixed inset-0 z-50 flex justify-end"
            role="dialog"
            aria-modal="true"
            aria-labelledby="drawer-scan-title"
          >
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.14 }}
              onClick={() => setSelectedScan(null)}
              className="fixed inset-0 bg-black/65"
            />
            <motion.div
              initial={{ x: 420 }}
              animate={{ x: 0 }}
              exit={{ x: 420 }}
              transition={{ duration: 0.18 }}
              className="relative z-10 h-full w-full max-w-xl overflow-y-auto border-l border-stone-200 bg-white p-6 dark:border-[#2E2824] dark:bg-[#14110F]"
            >
              <div className="flex items-start justify-between gap-3 border-b border-stone-200 pb-4 dark:border-[#241F1C]">
                <div className="min-w-0">
                  <p className="font-mono text-xs text-stone-500 dark:text-stone-400">
                    {selectedScan.id} · {selectedScan.category.toUpperCase()}
                  </p>
                  <h2
                    id="drawer-scan-title"
                    className="mt-1 break-all font-mono text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]"
                  >
                    {selectedScan.target}
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedScan(null)}
                  aria-label="Close inspection panel"
                  className="rounded-md p-1.5 text-stone-500 hover:bg-stone-100 dark:text-stone-400 dark:hover:bg-[#1F1B18]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="mt-5">
                <VerdictPanel
                  result={selectedScan}
                  elderMode={familySettings.elderMode}
                  onAskFamily={() => handleAskFamily(selectedScan)}
                  onOpenPanic={() => {
                    setSelectedScan(null);
                    setSection('panic');
                  }}
                />
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
