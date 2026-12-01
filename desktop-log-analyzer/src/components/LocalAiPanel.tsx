import { useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Download,
  FolderOpen,
  HardDrive,
  Loader2,
  RefreshCw,
  Send,
  Square,
} from 'lucide-react';
import type {
  AiStatus,
  DiscoveredGgufModel,
  GgufModelPreset,
} from '../types';

interface LocalAiPanelProps {
  aiStatus: AiStatus;
  presets: GgufModelPreset[];
  discoveredModels: DiscoveredGgufModel[];
  downloadProgress: {
    presetId: string;
    percent: number;
    downloadedBytes: number;
    totalBytes: number;
  } | null;
  chatAnswer: string;
  chatStreaming: boolean;
  hasActiveScan: boolean;
  onBrowseGguf: () => void;
  onRefreshModels: () => void;
  onLoadModel: (path: string) => void;
  onDownloadPreset: (presetId: string) => void;
  onAskQuestion: (question: string) => void;
  onStopGeneration: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1_000_000_000) return `${(bytes / 1_000_000_000).toFixed(2)} GB`;
  if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(0)} MB`;
  return `${(bytes / 1024).toFixed(0)} KB`;
}

export function LocalAiPanel({
  aiStatus,
  presets,
  discoveredModels,
  downloadProgress,
  chatAnswer,
  chatStreaming,
  hasActiveScan,
  onBrowseGguf,
  onRefreshModels,
  onLoadModel,
  onDownloadPreset,
  onAskQuestion,
  onStopGeneration,
}: LocalAiPanelProps) {
  const [question, setQuestion] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!question.trim() || !aiStatus.loaded || aiStatus.generating) return;
    onAskQuestion(question.trim());
  };

  return (
    <div className="space-y-5">
      {/* Embedded Engine Status */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="rounded-lg bg-[#E84A1A]/15 p-2.5 text-[#E84A1A]">
              <Cpu className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
                Embedded In-Process GGUF Engine (100% Offline)
              </h2>
              <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
                Runs quantized GGUF models directly inside this Windows .exe using Rust Candle—no Ollama, LM Studio, or cloud API keys needed.
              </p>

              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                {aiStatus.loading ? (
                  <span className="inline-flex items-center gap-1.5 rounded bg-amber-500/15 px-2.5 py-1 font-medium text-amber-600 dark:text-amber-300">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    Loading GGUF weights into RAM...
                  </span>
                ) : aiStatus.loaded ? (
                  <span className="inline-flex items-center gap-1.5 rounded bg-emerald-500/15 px-2.5 py-1 font-medium text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Loaded: {aiStatus.modelName} ({aiStatus.architecture} ·{' '}
                    {aiStatus.vocabSize?.toLocaleString()} tokens)
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 rounded bg-stone-200 px-2.5 py-1 font-medium text-stone-700 dark:bg-[#231E1B] dark:text-stone-300">
                    No .gguf model loaded yet (rule engine still runs at 100%)
                  </span>
                )}
              </div>
              {aiStatus.lastError && (
                <p className="mt-2 text-xs text-red-500">{aiStatus.lastError}</p>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onBrowseGguf}
              disabled={aiStatus.loading}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#D13E12] disabled:opacity-50"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              Browse Local .gguf File
            </button>
            <button
              type="button"
              onClick={onRefreshModels}
              className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 px-3 py-2 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-300 dark:hover:bg-[#1E1A17]"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Rescan Laptop
            </button>
          </div>
        </div>
      </section>

      {/* Ask Local AI about current scan */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
          Ask Local AI About Your Scanned Logs
        </h3>
        <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
          Questions include only PII-masked summaries and top error samples from your current scan.
        </p>

        <form onSubmit={handleSubmit} className="mt-3 flex flex-wrap gap-2">
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder={
              aiStatus.loaded
                ? 'e.g. Which desktop app is crashing most and should I worry about any security alerts?'
                : 'Load or download a .gguf model below to enable local AI chat...'
            }
            disabled={!aiStatus.loaded}
            className="min-w-[260px] flex-1 rounded-md border border-stone-300 bg-stone-50 px-3 py-2 text-sm text-stone-900 placeholder:text-stone-400 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2723] dark:bg-[#0E0C0A] dark:text-[#F4EFEA]"
          />
          {chatStreaming ? (
            <button
              type="button"
              onClick={onStopGeneration}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-red-500/10 px-4 py-2 text-xs font-medium text-red-600 hover:bg-red-500/20 dark:text-red-300"
            >
              <Square className="h-3.5 w-3.5" />
              Stop
            </button>
          ) : (
            <button
              type="submit"
              disabled={!aiStatus.loaded || !question.trim() || aiStatus.generating}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12] disabled:opacity-45"
            >
              <Send className="h-3.5 w-3.5" />
              Ask Offline AI
            </button>
          )}
        </form>

        <div className="mt-2.5 flex flex-wrap gap-1.5">
          {[
            'Summarize the biggest risks in these logs in simple terms.',
            'Are any desktop apps crashing or leaking credentials?',
            'What are my top 3 next actions right now?',
          ].map((presetQ) => (
            <button
              key={presetQ}
              type="button"
              disabled={!aiStatus.loaded || aiStatus.generating || !hasActiveScan}
              onClick={() => {
                setQuestion(presetQ);
                onAskQuestion(presetQ);
              }}
              className="rounded border border-stone-200 px-2.5 py-1 text-[11px] text-stone-600 hover:border-[#E84A1A]/50 hover:text-[#E84A1A] disabled:opacity-40 dark:border-[#2C2622] dark:text-stone-400"
            >
              {presetQ}
            </button>
          ))}
        </div>

        {(chatAnswer || chatStreaming) && (
          <div className="mt-4 rounded-md border border-stone-200 bg-stone-50 p-4 text-sm leading-relaxed text-stone-800 whitespace-pre-wrap dark:border-[#2B2420] dark:bg-[#0E0C0A] dark:text-stone-100">
            {chatAnswer || 'Generating response locally on CPU...'}
          </div>
        )}
      </section>

      {/* Discovered GGUFs on laptop */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex items-center gap-2">
          <HardDrive className="h-4 w-4 text-[#E84A1A]" />
          <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
            Discovered Local .gguf Models on Your Laptop ({discoveredModels.length})
          </h3>
        </div>
        <p className="mt-1 text-xs text-stone-600 dark:text-stone-400">
          Automatically checks CyberSecure models, Downloads, Hugging Face cache, LM Studio, and Ollama GGUF blobs.
        </p>

        {discoveredModels.length === 0 ? (
          <p className="mt-3 rounded-md border border-dashed border-stone-300 p-4 text-xs text-stone-500 dark:border-[#2C2521] dark:text-stone-400">
            No local GGUF models detected yet. Browse for an existing .gguf file or download a verified lightweight preset below.
          </p>
        ) : (
          <div className="mt-3 space-y-2">
            {discoveredModels.map((m) => {
              const isCurrent = aiStatus.modelPath === m.path && aiStatus.loaded;
              return (
                <div
                  key={m.path}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-stone-200 p-3 dark:border-[#26211E] dark:bg-[#181412]"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-stone-900 dark:text-stone-100">
                        {m.name}
                      </span>
                      {m.architecture && (
                        <span className="rounded bg-[#E84A1A]/15 px-1.5 py-0.5 font-mono text-[10px] text-[#E84A1A]">
                          {m.architecture}
                        </span>
                      )}
                      {m.quantization && (
                        <span className="rounded bg-stone-200 px-1.5 py-0.5 font-mono text-[10px] text-stone-700 dark:bg-[#26211E] dark:text-stone-300">
                          {m.quantization}
                        </span>
                      )}
                      <span className="font-mono text-[11px] text-stone-500">
                        {formatBytes(m.sizeBytes)}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate font-mono text-[11px] text-stone-500 dark:text-stone-400">
                      {m.path}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={aiStatus.loading || isCurrent}
                    onClick={() => onLoadModel(m.path)}
                    className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                      isCurrent
                        ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-300'
                        : 'bg-stone-900 text-white hover:bg-[#E84A1A] dark:bg-[#2A2420] dark:hover:bg-[#E84A1A]'
                    }`}
                  >
                    {isCurrent ? 'Loaded' : 'Load Model'}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Curated Download Presets */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
          Curated Offline Model Presets (Optional One-Click Download)
        </h3>
        <div className="mt-3 grid gap-3 md:grid-cols-3">
          {presets.map((p) => {
            const dl =
              downloadProgress?.presetId === p.id ? downloadProgress : null;
            return (
              <div
                key={p.id}
                className="flex flex-col justify-between rounded-md border border-stone-200 p-4 dark:border-[#26211E] dark:bg-[#181412]"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-stone-900 dark:text-stone-100">
                      {p.name}
                    </span>
                    {p.recommended && (
                      <span className="rounded bg-[#E84A1A]/15 px-1.5 py-0.5 text-[10px] font-semibold text-[#E84A1A]">
                        Recommended
                      </span>
                    )}
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-stone-500">
                    {p.architecture} · {p.sizeLabel}
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
                    {p.description}
                  </p>
                </div>

                <div className="mt-4">
                  {dl ? (
                    <div className="space-y-1.5">
                      <div className="flex justify-between font-mono text-[11px] text-stone-500">
                        <span>Downloading...</span>
                        <span>{dl.percent.toFixed(1)}%</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-stone-200 dark:bg-[#2A231F]">
                        <div
                          className="h-full bg-[#E84A1A] transition-all"
                          style={{ width: `${dl.percent}%` }}
                        />
                      </div>
                    </div>
                  ) : (
                    <button
                      type="button"
                      disabled={Boolean(downloadProgress)}
                      onClick={() => onDownloadPreset(p.id)}
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-stone-300 px-3 py-2 text-xs font-medium text-stone-800 hover:border-[#E84A1A] hover:text-[#E84A1A] disabled:opacity-45 dark:border-[#342D28] dark:text-stone-200"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download to Laptop
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
