'use client';

import React, { useState } from 'react';
import { Check, Copy, FileCode2, Layers, Shield } from 'lucide-react';
import { ARCHITECTURE_DELIVERABLES } from '@/lib/seed-data';
import { ArchitectureSvgDiagram } from './ThreatCharts';

type BlueprintTab =
  | 'stack_diagram'
  | 'structure_schema'
  | 'stride_privacy'
  | 'roadmap_changelog';

export function ArchitectureBlueprintView() {
  const [tab, setTab] = useState<BlueprintTab>('stack_diagram');
  const [showMermaidCode, setShowMermaidCode] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <div className="space-y-5">
      {/* Header & Section 6 Deliverables Tabs */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Section 6 — Desktop Architecture &amp; Security Blueprint
            </h2>
            <p className="mt-1 text-sm text-stone-600 dark:text-stone-400">
              Complete engineering deliverables for CYBERSECURE AI (Windows-first Tauri v2 + Rust split-privilege desktop service, macOS &amp; Linux roadmap).
            </p>
          </div>
        </div>

        <div
          role="tablist"
          aria-label="Architecture deliverable sections"
          className="mt-4 flex flex-wrap items-center gap-1 border-t border-stone-200 pt-4 dark:border-[#241F1C]"
        >
          {(
            [
              { id: 'stack_diagram', label: '1 & 2. Tech Stack & System Diagram' },
              { id: 'structure_schema', label: '3 & 4. Folder Tree & SQLCipher Schema' },
              { id: 'stride_privacy', label: '5. STRIDE Threat Model & Compliance' },
              { id: 'roadmap_changelog', label: '6. Phased Roadmap, Changelog & TODO' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => setTab(item.id)}
              className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === item.id
                  ? 'bg-stone-900 text-white dark:bg-[#F4EFEA] dark:text-[#110E0C]'
                  : 'text-stone-600 hover:bg-stone-100 hover:text-stone-900 dark:text-stone-400 dark:hover:bg-[#1E1A17] dark:hover:text-stone-200'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </section>

      {/* DELIVERABLE 1 & 2: TECH STACK + MERMAID ARCHITECTURE DIAGRAM */}
      {tab === 'stack_diagram' && (
        <div className="space-y-5">
          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-[#E84A1A]" />
              <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Deliverable 1 — Final Tech Stack &amp; Engineering Justification
              </h3>
            </div>

            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-stone-200 text-[11px] font-medium uppercase tracking-wider text-stone-500 dark:border-[#241F1C]">
                    <th className="pb-2.5 pr-4">Layer</th>
                    <th className="pb-2.5 pr-4">Proposed Stack</th>
                    <th className="pb-2.5 pr-4">Why This Choice</th>
                    <th className="pb-2.5">Trade-offs &amp; OS Limits</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-200/70 dark:divide-[#201C19]">
                  {ARCHITECTURE_DELIVERABLES.techStack.map((row) => (
                    <tr key={row.layer} className="align-top">
                      <td className="py-3 pr-4 font-semibold text-stone-900 dark:text-stone-100 whitespace-nowrap">
                        {row.layer}
                      </td>
                      <td className="py-3 pr-4 font-mono text-[#E84A1A] min-w-[180px]">
                        {row.choice}
                      </td>
                      <td className="py-3 pr-4 leading-relaxed text-stone-700 dark:text-stone-300">
                        {row.justification}
                      </td>
                      <td className="py-3 leading-relaxed text-stone-500 dark:text-stone-400">
                        {row.tradeoff}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <div>
                <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                  Deliverable 2 — System Architecture Diagram (UI · Core Service · Scanners · DB · Opt-In Cloud)
                </h3>
                <p className="mt-0.5 text-xs text-stone-600 dark:text-stone-400">
                  Split-privilege model isolates the unprivileged Tauri UI from the Rust defensive daemon via a signed IPC boundary.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowMermaidCode((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-300 dark:hover:bg-[#1F1B18] whitespace-nowrap shrink-0"
                >
                  <FileCode2 className="h-3.5 w-3.5" />
                  {showMermaidCode ? 'Hide Mermaid Source' : 'View Mermaid Source'}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    handleCopy('mermaid', ARCHITECTURE_DELIVERABLES.mermaidDiagram)
                  }
                  className="inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#D13E12] whitespace-nowrap shrink-0"
                >
                  {copiedKey === 'mermaid' ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedKey === 'mermaid' ? 'Copied' : 'Copy Mermaid'}
                </button>
              </div>
            </div>

            <ArchitectureSvgDiagram />

            {showMermaidCode && (
              <pre className="mt-4 overflow-x-auto rounded-md border border-stone-200 bg-stone-950 p-4 font-mono text-xs leading-relaxed text-stone-200 dark:border-[#26211E]">
                <code>{ARCHITECTURE_DELIVERABLES.mermaidDiagram}</code>
              </pre>
            )}
          </section>
        </div>
      )}

      {/* DELIVERABLE 3 & 4: FOLDER STRUCTURE & SQLCIPHER SCHEMA */}
      {tab === 'structure_schema' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Deliverable 3 — Project Folder Structure
              </h3>
              <button
                type="button"
                onClick={() =>
                  handleCopy('tree', ARCHITECTURE_DELIVERABLES.folderStructure)
                }
                className="text-xs font-medium text-[#E84A1A] hover:underline"
              >
                {copiedKey === 'tree' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-md border border-stone-200 bg-stone-950 p-4 font-mono text-xs leading-relaxed text-stone-200 dark:border-[#26211E]">
              <code>{ARCHITECTURE_DELIVERABLES.folderStructure}</code>
            </pre>
          </section>

          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Deliverable 4 — SQLCipher Encrypted Schema
              </h3>
              <button
                type="button"
                onClick={() =>
                  handleCopy('sql', ARCHITECTURE_DELIVERABLES.sqlSchema)
                }
                className="text-xs font-medium text-[#E84A1A] hover:underline"
              >
                {copiedKey === 'sql' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-md border border-stone-200 bg-stone-950 p-4 font-mono text-xs leading-relaxed text-stone-200 dark:border-[#26211E]">
              <code>{ARCHITECTURE_DELIVERABLES.sqlSchema}</code>
            </pre>
          </section>
        </div>
      )}

      {/* DELIVERABLE 5: STRIDE THREAT MODEL & COMPLIANCE */}
      {tab === 'stride_privacy' && (
        <div className="space-y-5">
          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#E84A1A]" />
              <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Deliverable 5 — STRIDE Threat Model of CYBERSECURE AI Itself
              </h3>
            </div>

            <div className="mt-4 grid gap-3 md:grid-cols-2">
              {ARCHITECTURE_DELIVERABLES.strideThreatModel.map((item) => (
                <div
                  key={item.category}
                  className="rounded-md border border-stone-200 p-4 dark:border-[#26211E] dark:bg-[#181412]"
                >
                  <p className="text-xs font-semibold uppercase tracking-wider text-[#E84A1A]">
                    {item.category}
                  </p>
                  <p className="mt-1.5 text-xs font-medium text-stone-900 dark:text-stone-100">
                    Threat: {item.threat}
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
                    Mitigation: {item.mitigation}
                  </p>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
            <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Privacy Policy &amp; Compliance Notes (India DPDP Act 2023 &amp; GDPR)
            </h3>
            <ul className="mt-3 space-y-2.5 text-xs leading-relaxed text-stone-700 dark:text-stone-300">
              {ARCHITECTURE_DELIVERABLES.complianceNotes.map((note, idx) => (
                <li
                  key={idx}
                  className="rounded-md border border-stone-200/80 p-3 dark:border-[#26211E]"
                >
                  {note}
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}

      {/* DELIVERABLE 6: PHASED ROADMAP, CHANGELOG & TODO */}
      {tab === 'roadmap_changelog' && (
        <div className="space-y-5">
          <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
            <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Deliverable 6 — Phased Build Roadmap
            </h3>
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              {ARCHITECTURE_DELIVERABLES.roadmap.map((phase) => (
                <div
                  key={phase.phase}
                  className="rounded-md border border-stone-200 p-4 dark:border-[#26211E] dark:bg-[#181412]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="text-sm font-semibold text-stone-900 dark:text-stone-100">
                      {phase.phase}
                    </h4>
                    <span className="font-mono text-[11px] font-medium text-[#E84A1A] whitespace-nowrap">
                      {phase.status}
                    </span>
                  </div>
                  <ul className="mt-2.5 space-y-1.5 text-xs text-stone-600 dark:text-stone-400">
                    {phase.milestones.map((m, i) => (
                      <li key={i}>• {m}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </section>

          <div className="grid gap-5 md:grid-cols-2">
            <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
              <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Running CHANGELOG
              </h3>
              <ul className="mt-3 space-y-2 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
                {ARCHITECTURE_DELIVERABLES.changelog.map((entry, idx) => (
                  <li key={idx} className="font-mono">
                    {entry}
                  </li>
                ))}
              </ul>
            </section>

            <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
              <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Next Engineering TODOs
              </h3>
              <ul className="mt-3 space-y-2 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
                {ARCHITECTURE_DELIVERABLES.todoList.map((item, idx) => (
                  <li key={idx}>• {item}</li>
                ))}
              </ul>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
