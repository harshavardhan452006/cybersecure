'use client';

import React, { useMemo, useState } from 'react';
import {
  ArrowUpDown,
  CheckCircle2,
  ChevronRight,
  Search,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import type {
  DeviceHealthCheck,
  FamilySettings,
  NavSection,
  QuarantineItem,
  ScanResult,
  Verdict,
} from '@/lib/types';
import { computeSecurityScore } from '@/lib/scanners';
import { PHISHING_LESSONS } from '@/lib/seed-data';
import { FindingsPolarChart, ThreatSurfaceRadar } from './ThreatCharts';

interface OverviewSectionProps {
  scans: ScanResult[];
  quarantine: QuarantineItem[];
  deviceChecks: DeviceHealthCheck[];
  familySettings: FamilySettings;
  onSelectScan: (scan: ScanResult) => void;
  onFixDeviceCheck: (checkId: string) => void;
  onUpdateFamily: (patch: Partial<FamilySettings>) => void;
  onNavigate: (section: NavSection) => void;
  onOpenQuickScan: () => void;
}

type OverviewTab = 'overview' | 'detections' | 'health' | 'family';

export function OverviewSection({
  scans,
  quarantine,
  deviceChecks,
  familySettings,
  onSelectScan,
  onFixDeviceCheck,
  onUpdateFamily,
  onNavigate,
  onOpenQuickScan,
}: OverviewSectionProps) {
  const [activeTab, setActiveTab] = useState<OverviewTab>('overview');
  const [sortBy, setSortBy] = useState<'risk' | 'recent'>('risk');
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'All' | Verdict>('All');
  const [quizAnswers, setQuizAnswers] = useState<Record<string, boolean>>({});
  const [guardianSaved, setGuardianSaved] = useState(false);

  const healthSummary = useMemo(
    () => computeSecurityScore(deviceChecks),
    [deviceChecks]
  );

  const activeQuarantineCount = quarantine.filter(
    (q) => q.status === 'Quarantined'
  ).length;
  const dangerousCount = scans.filter((s) => s.verdict === 'Dangerous').length;

  const radarAxes = useMemo(() => {
    const urlRisks = scans.filter((s) => s.category === 'url' || s.category === 'qr');
    const msgRisks = scans.filter((s) => s.category === 'message' || s.category === 'email');
    const fileRisks = scans.filter((s) => s.category === 'file');

    const avg = (items: ScanResult[], fallback: number) =>
      items.length
        ? Math.min(95, Math.round(items.reduce((a, b) => a + b.riskScore, 0) / items.length))
        : fallback;

    const urlRes = avg(urlRisks, 35);
    const msgRes = avg(msgRisks, 42);
    const fileRes = avg(fileRisks, 38);

    return [
      { label: 'Links & Phishing', observed: 86, expected: 95, residual: Math.max(18, Math.round(urlRes * 0.6)) },
      { label: 'Messages & Email', observed: 82, expected: 92, residual: Math.max(20, Math.round(msgRes * 0.65)) },
      { label: 'Files & Malware', observed: 91, expected: 96, residual: Math.max(15, Math.round(fileRes * 0.55)) },
      { label: 'Ransomware', observed: 88, expected: 95, residual: 22 },
      { label: 'Identity', observed: 76, expected: 90, residual: 34 },
      {
        label: 'Device Health',
        observed: healthSummary.score,
        expected: 95,
        residual: Math.max(12, 100 - healthSummary.score),
      },
    ];
  }, [scans, healthSummary.score]);

  const polarCategories = useMemo(() => {
    const linkCount = scans.filter((s) => s.category === 'url' || s.category === 'qr').length;
    const msgCount = scans.filter((s) => s.category === 'message' || s.category === 'email' || s.category === 'call').length;
    const fileCount = scans.filter((s) => s.category === 'file' || s.category === 'ransomware').length;
    const deviceIssues = deviceChecks.filter((c) => c.status !== 'pass').length;

    return [
      {
        label: 'Phishing & Links',
        count: linkCount,
        color: '#F59E0B',
        fill: 'rgba(245, 158, 11, 0.34)',
      },
      {
        label: 'Scam Messages',
        count: msgCount,
        color: '#EA580C',
        fill: 'rgba(234, 88, 12, 0.34)',
      },
      {
        label: 'Malware & Files',
        count: fileCount,
        color: '#DC2626',
        fill: 'rgba(220, 38, 38, 0.34)',
      },
      {
        label: 'Device Hygiene',
        count: Math.max(1, deviceIssues),
        color: '#A16207',
        fill: 'rgba(161, 98, 7, 0.28)',
      },
    ];
  }, [scans, deviceChecks]);

  const sortedEntities = useMemo(() => {
    const copy = [...scans];
    if (sortBy === 'risk') {
      copy.sort((a, b) => b.riskScore - a.riskScore);
    } else {
      copy.sort(
        (a, b) =>
          new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
      );
    }
    return copy.slice(0, 5);
  }, [scans, sortBy]);

  const filteredDetections = useMemo(() => {
    return scans.filter((s) => {
      const matchesVerdict =
        verdictFilter === 'All' || s.verdict === verdictFilter;
      const q = searchQuery.trim().toLowerCase();
      const matchesText =
        !q ||
        s.target.toLowerCase().includes(q) ||
        s.id.toLowerCase().includes(q) ||
        s.summary.toLowerCase().includes(q);
      return matchesVerdict && matchesText;
    });
  }, [scans, verdictFilter, searchQuery]);

  const latestScanLabel = scans[0]
    ? new Date(scans[0].timestamp).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
      })
    : 'None';

  return (
    <div className="space-y-4">
      {/* Top Incident/Shield Context Header Panel (mirrors reference layout) */}
      <section className="rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="max-w-md min-w-0">
            <h2 className="text-lg font-semibold tracking-tight text-stone-900 dark:text-[#F4EFEA]">
              Shield Status — Active Guard
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
              On-device protection inspecting links, messages, files, and ransomware behavior in plain language.
            </p>
          </div>

          {/* 4-column structured metadata row matching screenshot */}
          <div className="grid shrink-0 grid-cols-2 gap-x-6 gap-y-2.5 sm:grid-cols-4">
            <div>
              <p className="text-[11px] font-medium tracking-wider text-stone-500 uppercase whitespace-nowrap">
                Security Score
              </p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-stone-900 dark:text-[#F4EFEA] tabular-nums whitespace-nowrap">
                {healthSummary.score}/100 ({healthSummary.grade})
              </p>
            </div>
            <div>
              <p className="text-[11px] font-medium tracking-wider text-stone-500 uppercase whitespace-nowrap">
                Privacy Mode
              </p>
              <p className="mt-0.5 text-sm font-medium text-stone-800 dark:text-stone-200 whitespace-nowrap">
                {familySettings.cloudAiOptIn ? 'On-Device + AI' : 'On-Device Only'}
              </p>
            </div>
            <div>
              <p className="text-[11px] font-medium tracking-wider text-stone-500 uppercase whitespace-nowrap">
                Quarantine
              </p>
              <p className="mt-0.5 font-mono text-sm font-medium text-stone-800 dark:text-stone-200 tabular-nums whitespace-nowrap">
                {activeQuarantineCount} isolated
              </p>
            </div>
            <div>
              <p className="text-[11px] font-medium tracking-wider text-stone-500 uppercase whitespace-nowrap">
                Last Activity
              </p>
              <p className="mt-0.5 font-mono text-sm font-medium text-stone-800 dark:text-stone-200 tabular-nums whitespace-nowrap">
                {latestScanLabel}
              </p>
            </div>
          </div>
        </div>

        {/* Sub-navigation tabs matching reference's clean Overview / Detections / ... bar */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-stone-200 pt-3 dark:border-[#241F1C]">
          <div
            role="tablist"
            aria-label="Overview workspace sections"
            className="flex flex-wrap items-center gap-1"
          >
            {(
              [
                { id: 'overview', label: 'Overview' },
                { id: 'detections', label: `Detections (${scans.length})` },
                { id: 'health', label: 'Device Health' },
                { id: 'family', label: 'Family & Tips' },
              ] as const
            ).map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setActiveTab(tab.id)}
                  className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-stone-900 text-white dark:bg-[#F4EFEA] dark:text-[#110E0C]'
                      : 'text-stone-600 hover:bg-stone-100 hover:text-stone-900 dark:text-stone-400 dark:hover:bg-[#1E1A17] dark:hover:text-stone-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2 text-xs text-stone-500 dark:text-stone-400">
            <span className="font-mono tabular-nums">
              {dangerousCount} contained
            </span>
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={onOpenQuickScan}
              className="font-medium text-[#E84A1A] hover:underline whitespace-nowrap shrink-0"
            >
              Check a link or message
            </button>
          </div>
        </div>
      </section>

      {/* TAB 1: OVERVIEW (Exact visual structure of the uploaded screenshot) */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Left Top: Information key-value panel */}
          <section className="min-w-0 rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F] lg:col-span-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Protection Information
              </h3>
              <button
                type="button"
                onClick={() => setActiveTab('health')}
                className="text-xs font-medium text-[#E84A1A] hover:underline whitespace-nowrap shrink-0"
              >
                Review fixes
              </button>
            </div>

            <dl className="mt-3 divide-y divide-stone-200/80 text-xs dark:divide-[#241F1C]">
              <div className="flex items-center justify-between gap-3 py-2">
                <dt className="text-stone-500 dark:text-stone-400">Protection posture</dt>
                <dd className="font-medium text-stone-900 dark:text-stone-100 text-right">
                  {healthSummary.grade}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-2">
                <dt className="text-stone-500 dark:text-stone-400">Threats contained</dt>
                <dd className="font-mono font-medium text-stone-900 dark:text-stone-100 tabular-nums text-right">
                  {dangerousCount}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-2">
                <dt className="text-stone-500 dark:text-stone-400">Encrypted local vault</dt>
                <dd className="font-medium text-stone-900 dark:text-stone-100 text-right">
                  SQLCipher AES-256
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-2">
                <dt className="text-stone-500 dark:text-stone-400">Family Guardian</dt>
                <dd className="font-medium text-stone-900 dark:text-stone-100 text-right">
                  {familySettings.guardianEnabled ? 'Alert metadata only' : 'Off'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-2">
                <dt className="text-stone-500 dark:text-stone-400">Pending health fixes</dt>
                <dd className="font-mono font-medium text-[#E84A1A] tabular-nums text-right">
                  {healthSummary.prioritizedFixes.length}
                </dd>
              </div>
            </dl>

            {healthSummary.prioritizedFixes.length > 0 && (
              <div className="mt-3 flex items-center justify-between gap-3 rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-3 py-2">
                <div className="min-w-0">
                  <p className="truncate text-xs font-medium text-stone-900 dark:text-stone-100">
                    Top fix: {healthSummary.prioritizedFixes[0].title}
                  </p>
                  <p className="truncate text-[11px] text-stone-600 dark:text-stone-400">
                    {healthSummary.prioritizedFixes[0].plainExplanation}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    onFixDeviceCheck(healthSummary.prioritizedFixes[0].id)
                  }
                  className="rounded-md bg-[#E84A1A] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#D13E12] whitespace-nowrap shrink-0"
                >
                  Fix now
                </button>
              </div>
            )}
          </section>

          {/* Right Top: Threat Surface Map Radar */}
          <section className="min-w-0 rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F] lg:col-span-7">
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Threat Surface Map
            </h3>
            <div className="mt-1">
              <ThreatSurfaceRadar axes={radarAxes} />
            </div>
          </section>

          {/* Left Bottom: Findings Polar Wheel */}
          <section className="min-w-0 rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F] lg:col-span-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Findings
              </h3>
              <button
                type="button"
                onClick={() => onNavigate('links')}
                className="text-xs text-stone-500 hover:text-stone-900 dark:text-stone-400 dark:hover:text-stone-200 whitespace-nowrap shrink-0"
              >
                Open scanners
              </button>
            </div>
            <div className="mt-2">
              <FindingsPolarChart categories={polarCategories} />
            </div>
          </section>

          {/* Right Bottom: Entities / Recent Scans Data Grid */}
          <section className="min-w-0 rounded-lg border border-stone-200 bg-white p-4 dark:border-[#26211E] dark:bg-[#14110F] lg:col-span-7">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Recent Scanned Entities
              </h3>
              <button
                type="button"
                onClick={() =>
                  setSortBy((prev) => (prev === 'risk' ? 'recent' : 'risk'))
                }
                className="inline-flex items-center gap-1.5 text-xs text-stone-500 hover:text-stone-900 dark:text-stone-400 dark:hover:text-stone-200 whitespace-nowrap shrink-0"
              >
                <ArrowUpDown className="h-3.5 w-3.5" />
                Sort by: {sortBy === 'risk' ? 'Risk score' : 'Newest'}
              </button>
            </div>

            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-stone-200 text-[11px] font-medium uppercase tracking-wider text-stone-500 dark:border-[#241F1C]">
                    <th className="pb-2.5 pr-3">ID</th>
                    <th className="pb-2.5 pr-3">Type</th>
                    <th className="pb-2.5 pr-3 text-right">Risk</th>
                    <th className="pb-2.5 pr-3">Verdict</th>
                    <th className="pb-2.5">Target</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-200/70 dark:divide-[#201C19]">
                  {sortedEntities.map((item) => (
                    <tr
                      key={item.id}
                      onClick={() => onSelectScan(item)}
                      className="group cursor-pointer transition-colors hover:bg-stone-50 dark:hover:bg-[#1B1714]"
                    >
                      <td className="py-3 pr-3 font-mono text-stone-600 dark:text-stone-400 tabular-nums whitespace-nowrap">
                        {item.id}
                      </td>
                      <td className="py-3 pr-3 capitalize text-stone-800 dark:text-stone-200 whitespace-nowrap">
                        {item.category}
                      </td>
                      <td className="py-3 pr-3 text-right font-mono font-semibold text-stone-900 dark:text-stone-100 tabular-nums">
                        {item.riskScore}
                      </td>
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <span
                          className={`font-medium ${
                            item.verdict === 'Dangerous'
                              ? 'text-red-600 dark:text-red-400'
                              : item.verdict === 'Suspicious'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {item.verdict}
                        </span>
                      </td>
                      <td className="max-w-[220px] truncate py-3 font-mono text-stone-600 dark:text-stone-300">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate">{item.target}</span>
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-stone-400 opacity-0 transition-opacity group-hover:opacity-100" />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* TAB 2: DETECTIONS / ACTIVITY TIMELINE */}
      {activeTab === 'detections' && (
        <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-stone-400" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search scan history by link, file, or ID..."
                aria-label="Search scan history"
                className="w-full rounded-md border border-stone-300 bg-stone-50 py-2 pl-9 pr-3 text-sm text-stone-900 placeholder:text-stone-400 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1">
              {(['All', 'Dangerous', 'Suspicious', 'Safe'] as const).map((v) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => setVerdictFilter(v)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    verdictFilter === v
                      ? 'bg-[#E84A1A] text-white'
                      : 'border border-stone-200 text-stone-600 hover:bg-stone-100 dark:border-[#2C2622] dark:text-stone-400 dark:hover:bg-[#1E1A17]'
                  }`}
                >
                  {v}
                </button>
              ))}
            </div>
          </div>

          {filteredDetections.length === 0 ? (
            <div className="mt-6 rounded-md border border-dashed border-stone-300 p-8 text-center dark:border-[#2E2824]">
              <p className="text-sm font-medium text-stone-800 dark:text-stone-200">
                No scans match your current filter.
              </p>
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setVerdictFilter('All');
                }}
                className="mt-3 rounded-md bg-[#E84A1A] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#D13E12]"
              >
                Reset filters
              </button>
            </div>
          ) : (
            <div className="mt-4 divide-y divide-stone-200/80 dark:divide-[#241F1C]">
              {filteredDetections.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectScan(item)}
                  className="flex w-full items-start justify-between gap-4 py-3.5 text-left transition-colors hover:bg-stone-50 dark:hover:bg-[#1A1613] px-2 rounded-md"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-stone-500 dark:text-stone-400 font-mono tabular-nums">
                      <span>{item.id}</span>
                      <span aria-hidden="true">·</span>
                      <span className="capitalize font-sans">{item.category}</span>
                      <span aria-hidden="true">·</span>
                      <span
                        className={`font-sans font-semibold ${
                          item.verdict === 'Dangerous'
                            ? 'text-red-600 dark:text-red-400'
                            : item.verdict === 'Suspicious'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {item.verdict} ({item.riskScore}/100)
                      </span>
                    </div>
                    <p className="mt-1 truncate font-mono text-sm font-medium text-stone-900 dark:text-stone-100">
                      {item.target}
                    </p>
                    <p className="mt-0.5 text-xs text-stone-600 dark:text-stone-400">
                      {item.summary}
                    </p>
                  </div>
                  <span className="mt-1 text-xs font-medium text-[#E84A1A] whitespace-nowrap shrink-0">
                    Inspect
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>
      )}

      {/* TAB 3: DEVICE & NETWORK HEALTH (Module G) */}
      {activeTab === 'health' && (
        <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-stone-200 pb-4 dark:border-[#241F1C]">
            <div>
              <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Device &amp; Network Health Score
              </h3>
              <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
                Checks OS updates, firewall, disk encryption, public Wi-Fi risks, and risky browser extensions.
              </p>
            </div>
            <div className="text-right">
              <p className="font-mono text-3xl font-bold text-stone-900 dark:text-[#F4EFEA] tabular-nums">
                {healthSummary.score}
                <span className="text-base font-normal text-stone-500">/100</span>
              </p>
              <p className="text-xs font-medium text-[#E84A1A]">
                {healthSummary.passingCount} of {deviceChecks.length} checks passing
              </p>
            </div>
          </div>

          <div className="mt-4 divide-y divide-stone-200/80 dark:divide-[#241F1C]">
            {deviceChecks.map((check) => (
              <div
                key={check.id}
                className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex items-start gap-3">
                  {check.status === 'pass' ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Wrench className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                  )}
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="text-sm font-medium text-stone-900 dark:text-stone-100">
                        {check.title}
                      </p>
                      <span className="text-xs text-stone-500 dark:text-stone-400">
                        · {check.category}
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-stone-600 dark:text-stone-400">
                      {check.plainExplanation}
                    </p>
                  </div>
                </div>

                {check.status === 'pass' ? (
                  <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap shrink-0">
                    Healthy
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => onFixDeviceCheck(check.id)}
                    className="rounded-md bg-[#E84A1A] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#D13E12] whitespace-nowrap shrink-0"
                  >
                    {check.fixAction}
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* TAB 4: EDUCATION, PHISHING SIMULATIONS & FAMILY MODE (Module I) */}
      {activeTab === 'family' && (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Family Guardian & Elder Mode settings */}
          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F] lg:col-span-5">
            <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Family Guardian &amp; Elder Protection
            </h3>
            <p className="mt-1 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
              When a high-risk threat is blocked, notify a trusted family member with an alert summary only — never sharing private message text or files.
            </p>

            <div className="mt-4 space-y-4">
              <div>
                <label
                  htmlFor="guardian-name"
                  className="block text-xs font-medium text-stone-700 dark:text-stone-300"
                >
                  Trusted family contact name
                </label>
                <input
                  id="guardian-name"
                  type="text"
                  value={familySettings.guardianName}
                  onChange={(e) => {
                    setGuardianSaved(false);
                    onUpdateFamily({ guardianName: e.target.value });
                  }}
                  className="mt-1 w-full rounded-md border border-stone-300 bg-stone-50 px-3 py-2 text-sm text-stone-900 dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
                />
              </div>

              <div>
                <label
                  htmlFor="family-safeword"
                  className="block text-xs font-medium text-stone-700 dark:text-stone-300"
                >
                  Family Safe Word (against AI voice-clone scams)
                </label>
                <input
                  id="family-safeword"
                  type="text"
                  value={familySettings.safeWord}
                  onChange={(e) => {
                    setGuardianSaved(false);
                    onUpdateFamily({ safeWord: e.target.value });
                  }}
                  className="mt-1 w-full rounded-md border border-stone-300 bg-stone-50 px-3 py-2 font-mono text-sm text-stone-900 dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
                />
              </div>

              <label className="flex cursor-pointer items-center justify-between gap-3 rounded-md border border-stone-200 p-3 dark:border-[#26211E]">
                <div>
                  <p className="text-xs font-medium text-stone-900 dark:text-stone-100">
                    Elder Mode (Larger text &amp; Ask-Family button)
                  </p>
                  <p className="text-xs text-stone-500 dark:text-stone-400">
                    Scales typography and adds calm confirmation prompts.
                  </p>
                </div>
                <input
                  type="checkbox"
                  checked={familySettings.elderMode}
                  onChange={(e) => onUpdateFamily({ elderMode: e.target.checked })}
                  className="h-4 w-4 accent-[#E84A1A]"
                />
              </label>

              <label className="flex cursor-pointer items-center justify-between gap-3 rounded-md border border-stone-200 p-3 dark:border-[#26211E]">
                <div>
                  <p className="text-xs font-medium text-stone-900 dark:text-stone-100">
                    Opt-in Cloud AI Plain-Language &amp; OCR Assist
                  </p>
                  <p className="text-xs text-stone-500 dark:text-stone-400">
                    Off by default. Enables Gemini screenshot OCR &amp; extra guidance.
                  </p>
                </div>
                <input
                  type="checkbox"
                  checked={familySettings.cloudAiOptIn}
                  onChange={(e) =>
                    onUpdateFamily({ cloudAiOptIn: e.target.checked })
                  }
                  className="h-4 w-4 accent-[#E84A1A]"
                />
              </label>

              <button
                type="button"
                onClick={() => setGuardianSaved(true)}
                className="w-full rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12]"
              >
                {guardianSaved ? 'Family protection settings saved' : 'Save family settings'}
              </button>
            </div>
          </section>

          {/* Daily Phishing Practice Quiz */}
          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F] lg:col-span-7">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#E84A1A]" />
              <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                2-Minute Scam Spotting Practice
              </h3>
            </div>
            <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
              Harmless practice scenarios to help family members recognize real scam scripts before they happen.
            </p>

            <div className="mt-4 space-y-4">
              {PHISHING_LESSONS.map((lesson) => {
                const chosen = quizAnswers[lesson.id];
                const answered = chosen !== undefined;
                const correct = answered && chosen === lesson.isScam;

                return (
                  <div
                    key={lesson.id}
                    className="rounded-md border border-stone-200 p-4 dark:border-[#26211E]"
                  >
                    <p className="text-xs font-medium text-stone-500 dark:text-stone-400">
                      Channel: {lesson.channel}
                    </p>
                    <p className="mt-1.5 text-sm leading-relaxed text-stone-900 dark:text-stone-100">
                      &ldquo;{lesson.prompt}&rdquo;
                    </p>
                    <div className="mt-3 flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setQuizAnswers((prev) => ({ ...prev, [lesson.id]: true }))
                        }
                        className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                          chosen === true
                            ? 'bg-[#E84A1A] text-white'
                            : 'border border-stone-300 text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-300 dark:hover:bg-[#1F1B18]'
                        }`}
                      >
                        This is a Scam
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setQuizAnswers((prev) => ({ ...prev, [lesson.id]: false }))
                        }
                        className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                          chosen === false
                            ? 'bg-emerald-600 text-white'
                            : 'border border-stone-300 text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-300 dark:hover:bg-[#1F1B18]'
                        }`}
                      >
                        Looks Safe
                      </button>
                    </div>

                    {answered && (
                      <p
                        className={`mt-3 text-xs leading-relaxed ${
                          correct
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-700 dark:text-amber-400'
                        }`}
                      >
                        <strong>{correct ? 'Correct — ' : 'Watch out — '}</strong>
                        {lesson.explanation}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
