import { useCallback, useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { open, save } from '@tauri-apps/plugin-dialog';
import {
  Activity,
  Cpu,
  FileText,
  History,
  LayoutDashboard,
  Moon,
  Sun,
  UploadCloud,
} from 'lucide-react';
import type {
  AiStatus,
  AppSettings,
  DiscoveredGgufModel,
  GgufModelPreset,
  InitialContext,
  LiveAlertEvent,
  LiveFindingEvent,
  LogEntry,
  LogSourceInfo,
  ProtectionStatusSnapshot,
  SavedScanRun,
  ScanResponse,
  WhatsAppGuardStatus,
} from './types';
import {
  formatAlertTimestamp,
  resolveAlertSeverity,
  severityBadgeClass,
} from './components/LiveAlertCard';
import { OverviewPanel } from './components/OverviewPanel';
import { LogExplorerPanel } from './components/LogExplorerPanel';
import { SourcesAndGuardPanel } from './components/SourcesAndGuardPanel';
import { LocalAiPanel } from './components/LocalAiPanel';
import { HistoryAndSettingsPanel } from './components/HistoryAndSettingsPanel';

type NavTab = 'overview' | 'explorer' | 'sources' | 'local_ai' | 'history';

const DEFAULT_SETTINGS: AppSettings = {
  darkMode: true,
  elderMode: false,
  piiMasking: true,
  realtimeGuardEnabled: true,
  guardUserConfigured: true,
  minimizeToTray: true,
  autostartEnabled: false,
  explorerContextMenu: false,
  toastAlerts: true,
  selectedGgufPath: null,
  maxLinesPerFile: 2500,
  analystNote: '',
};

export function App() {
  const [tab, setTab] = useState<NavTab>('overview');
  const [isElevated, setIsElevated] = useState(false);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [dataDir, setDataDir] = useState('');
  const [sources, setSources] = useState<LogSourceInfo[]>([]);
  const [scan, setScan] = useState<ScanResponse | null>(null);
  const [scanning, setScanning] = useState(false);
  const [history, setHistory] = useState<SavedScanRun[]>([]);
  const [guardRunning, setGuardRunning] = useState(false);
  const [liveAlerts, setLiveAlerts] = useState<LiveAlertEvent[]>([]);
  const [liveEntries, setLiveEntries] = useState<LogEntry[]>([]);
  const [whatsappStatus, setWhatsappStatus] = useState<WhatsAppGuardStatus | null>(null);
  const [protectionStatus, setProtectionStatus] = useState<ProtectionStatusSnapshot | null>(null);
  const [bridgeToken, setBridgeToken] = useState<string>('');
  const [dragHover, setDragHover] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Local GGUF AI state
  const [aiStatus, setAiStatus] = useState<AiStatus>({
    loaded: false,
    loading: false,
    generating: false,
  });
  const [presets, setPresets] = useState<GgufModelPreset[]>([]);
  const [discoveredModels, setDiscoveredModels] = useState<
    DiscoveredGgufModel[]
  >([]);
  const [downloadProgress, setDownloadProgress] = useState<{
    presetId: string;
    percent: number;
    downloadedBytes: number;
    totalBytes: number;
  } | null>(null);
  const [streamingMap, setStreamingMap] = useState<Record<string, string>>({});
  const [activeAiTarget, setActiveAiTarget] = useState<{
    requestId: string;
    kind: 'finding' | 'overview' | 'chat';
    findingId: string | null;
  } | null>(null);
  const [overviewAiText, setOverviewAiText] = useState('');
  const [chatAnswer, setChatAnswer] = useState('');

  type AiReqMeta = {
    kind: 'finding' | 'overview' | 'chat';
    findingId: string | null;
  };
  const reqMetaRef = useRef<Record<string, AiReqMeta>>({});
  const pendingTokenRef = useRef<Record<string, string>>({});
  const pendingDoneRef = useRef<Record<string, string>>({});

  const flashNotice = useCallback((msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((cur) => (cur === msg ? null : cur));
    }, 5500);
  }, []);

  const refreshSources = useCallback(async () => {
    try {
      const list = await invoke<LogSourceInfo[]>('discover_log_sources');
      setSources(list);
    } catch (e) {
      flashNotice(`Source discovery failed: ${String(e)}`);
    }
  }, [flashNotice]);

  const refreshWhatsappStatus = useCallback(async () => {
    try {
      const st = await invoke<WhatsAppGuardStatus>('get_whatsapp_guard_status');
      setWhatsappStatus(st);
    } catch {
      // ignore
    }
  }, []);

  const refreshProtectionStatus = useCallback(async () => {
    try {
      const snap = await invoke<ProtectionStatusSnapshot>('get_protection_status');
      setProtectionStatus(snap);
    } catch {
      // ignore
    }
  }, []);

  const handleRegenerateBridgeToken = useCallback(async () => {
    try {
      const nextToken = await invoke<string>('regenerate_bridge_token');
      setBridgeToken(nextToken);
      flashNotice('Generated a new browser extension pairing token. Paste it into the Chrome/Edge extension popup.');
    } catch (e) {
      flashNotice(`Token regeneration failed: ${String(e)}`);
    }
  }, [flashNotice]);

  const refreshModels = useCallback(async () => {
    try {
      const [p, m] = await Promise.all([
        invoke<GgufModelPreset[]>('get_gguf_presets'),
        invoke<DiscoveredGgufModel[]>('scan_local_gguf_files'),
      ]);
      setPresets(p);
      setDiscoveredModels(m);
    } catch {
      // ignore
    }
  }, []);

  const runCustomPaths = useCallback(
    async (paths: string[]) => {
      if (!paths.length) return;
      setScanning(true);
      try {
        const res = await invoke<ScanResponse>('analyze_custom_paths', {
          paths,
        });
        setScan(res);
        setTab('overview');
        const runs = await invoke<SavedScanRun[]>('get_saved_runs');
        setHistory(runs);
        flashNotice(
          `Analyzed ${res.summary.entriesParsed.toLocaleString()} log entries (${res.summary.findingsCount} findings).`
        );
      } catch (e) {
        flashNotice(`Scan error: ${String(e)}`);
      } finally {
        setScanning(false);
      }
    },
    [flashNotice]
  );

  const runAutoScan = useCallback(
    async (withUac: boolean) => {
      setScanning(true);
      try {
        const res = await invoke<ScanResponse>('run_auto_scan', {
          includeProtectedUac: withUac,
        });
        setScan(res);
        setSources(res.sources);
        setIsElevated(res.summary.isAdminElevated);
        const runs = await invoke<SavedScanRun[]>('get_saved_runs');
        setHistory(runs);
        flashNotice(
          `Completed scan across ${res.summary.sourcesScanned} sources (${res.summary.entriesParsed.toLocaleString()} entries).`
        );
      } catch (e) {
        flashNotice(`Scan error: ${String(e)}`);
      } finally {
        setScanning(false);
      }
    },
    [flashNotice]
  );

  // Sync dark mode and elder mode classes
  useEffect(() => {
    const root = document.documentElement;
    if (settings.darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
    if (settings.elderMode) root.classList.add('elder-mode');
    else root.classList.remove('elder-mode');
  }, [settings.darkMode, settings.elderMode]);

  // Bootstrap initial context + Tauri event listeners
  useEffect(() => {
    let unlistenFns: Array<() => void> = [];

    (async () => {
      try {
        const ctx = await invoke<InitialContext>('get_initial_context');
        setIsElevated(ctx.isElevated);
        setSettings(ctx.settings);
        setHistory(ctx.history);
        setAiStatus(ctx.aiStatus);
        setGuardRunning(ctx.guardRunning);
        setDataDir(ctx.dataDir);
        if (ctx.whatsappStatus) {
          setWhatsappStatus(ctx.whatsappStatus);
        } else {
          await refreshWhatsappStatus();
        }
        if (ctx.protectionStatus) {
          setProtectionStatus(ctx.protectionStatus);
        } else {
          await refreshProtectionStatus();
        }
        if (ctx.bridgeToken) {
          setBridgeToken(ctx.bridgeToken);
        }

        await Promise.all([refreshSources(), refreshModels()]);

        if (ctx.initialTarget) {
          await runCustomPaths([ctx.initialTarget]);
        } else {
          await runAutoScan(false);
        }
      } catch (e) {
        flashNotice(`Initialization error: ${String(e)}`);
      }
    })();

    (async () => {
      const webview = getCurrentWebview();
      unlistenFns.push(
        await webview.onDragDropEvent((ev) => {
          if (ev.payload.type === 'enter' || ev.payload.type === 'over') {
            setDragHover(true);
          } else if (ev.payload.type === 'leave') {
            setDragHover(false);
          } else if (ev.payload.type === 'drop') {
            setDragHover(false);
            if (ev.payload.paths.length > 0) {
              runCustomPaths(ev.payload.paths);
            }
          }
        })
      );

      unlistenFns.push(
        await listen<LiveAlertEvent>('guard://alert', (ev) => {
          setLiveAlerts((prev) => {
            const incoming = ev.payload;
            if (prev.some((a) => a.id === incoming.id)) {
              return prev;
            }
            return [incoming, ...prev].slice(0, 60);
          });
        })
      );
      unlistenFns.push(
        await listen<WhatsAppGuardStatus>('guard://whatsapp-status', (ev) => {
          setWhatsappStatus(ev.payload);
        })
      );
      unlistenFns.push(
        await listen<ProtectionStatusSnapshot>('guard://protection-status', (ev) => {
          setProtectionStatus(ev.payload);
        })
      );
      unlistenFns.push(
        await listen<LiveFindingEvent>('guard://finding', (ev) => {
          const payload = ev.payload;
          setScan((cur) => {
            if (!cur) {
              return {
                summary: {
                  runId: payload.finding.runId || 'LIVE-GUARD',
                  createdAt: payload.finding.createdAt,
                  scopeLabel: 'Real-Time Live Guard',
                  isAdminElevated: false,
                  sourcesScanned: 0,
                  entriesParsed: payload.entries.length,
                  findingsCount: payload.findingsCount || 1,
                  dangerousCount: payload.dangerousCount,
                  suspiciousCount: payload.suspiciousCount,
                  safeCount: 0,
                  overallScore: payload.overallScore,
                  grade: payload.grade,
                  durationMs: 0,
                },
                sources: [],
                findings: [payload.finding],
                entries: payload.entries,
                correlations: [],
              };
            }
            const seenEntries = new Set(cur.entries.map((e) => e.id));
            const newEntries = payload.entries.filter((e) => !seenEntries.has(e.id));
            const nextFindings = [
              payload.finding,
              ...cur.findings.filter((f) => f.id !== payload.finding.id),
            ];
            return {
              ...cur,
              summary: {
                ...cur.summary,
                findingsCount: payload.findingsCount || nextFindings.length,
                dangerousCount: payload.dangerousCount,
                suspiciousCount: payload.suspiciousCount,
                overallScore: payload.overallScore,
                grade: payload.grade,
              },
              findings: nextFindings,
              entries: [...newEntries, ...cur.entries].slice(0, 4500),
            };
          });
        })
      );
      unlistenFns.push(
        await listen<LogEntry[]>('guard://entries', (ev) => {
          setLiveEntries((prev) => [...ev.payload, ...prev].slice(0, 120));
        })
      );
      unlistenFns.push(
        await listen<AiStatus>('ai://status', (ev) => {
          setAiStatus(ev.payload);
        })
      );
      unlistenFns.push(
        await listen<{
          presetId: string;
          percent: number;
          downloadedBytes: number;
          totalBytes: number;
        }>('ai://download-progress', (ev) => {
          setDownloadProgress(ev.payload);
        })
      );
      unlistenFns.push(
        await listen<{ requestId: string; token: string }>('ai://token', (ev) => {
          const { requestId, token } = ev.payload;
          const meta = reqMetaRef.current[requestId];
          if (!meta) {
            pendingTokenRef.current[requestId] =
              (pendingTokenRef.current[requestId] || '') + token;
            return;
          }
          if (meta.kind === 'finding' && meta.findingId) {
            const fid = meta.findingId;
            setStreamingMap((prev) => ({
              ...prev,
              [fid]: (prev[fid] || '') + token,
            }));
          } else if (meta.kind === 'overview') {
            setOverviewAiText((prev) => prev + token);
          } else {
            setChatAnswer((prev) => prev + token);
          }
        })
      );
      unlistenFns.push(
        await listen<{
          requestId: string;
          text: string;
          error: string | null;
        }>('ai://done', (ev) => {
          const { requestId, text, error } = ev.payload;
          if (error) {
            flashNotice(`Local AI error: ${error}`);
          }
          const meta = reqMetaRef.current[requestId];
          if (!meta) {
            if (text) pendingDoneRef.current[requestId] = text;
            return;
          }
          if (meta.kind === 'finding' && meta.findingId && text) {
            const fid = meta.findingId;
            setScan((cur) =>
              cur
                ? {
                    ...cur,
                    findings: cur.findings.map((f) =>
                      f.id === fid ? { ...f, aiExplanation: text } : f
                    ),
                  }
                : cur
            );
          } else if (meta.kind === 'overview' && text) {
            setOverviewAiText(text);
          } else if (meta.kind === 'chat' && text) {
            setChatAnswer(text);
          }
          delete reqMetaRef.current[requestId];
          setActiveAiTarget((cur) =>
            cur && cur.requestId === requestId ? null : cur
          );
        })
      );
      unlistenFns.push(
        await listen('tray://trigger-scan', () => {
          runAutoScan(false);
        })
      );
      unlistenFns.push(
        await listen<boolean>('tray://guard-toggled', (ev) => {
          setGuardRunning(ev.payload);
        })
      );
    })();

    return () => {
      unlistenFns.forEach((fn) => fn());
    };
  }, [
    flashNotice,
    refreshModels,
    refreshProtectionStatus,
    refreshSources,
    refreshWhatsappStatus,
    runAutoScan,
    runCustomPaths,
  ]);

  const handleSaveSettings = async (next: AppSettings) => {
    try {
      const saved = await invoke<AppSettings>('update_settings', {
        newSettings: next,
      });
      setSettings(saved);
      setGuardRunning(saved.realtimeGuardEnabled);
      flashNotice('Settings saved locally.');
    } catch (e) {
      flashNotice(`Failed updating settings: ${String(e)}`);
    }
  };

  const handleToggleGuard = async (enabled: boolean) => {
    try {
      const running = await invoke<boolean>('toggle_realtime_guard', {
        enabled,
      });
      setGuardRunning(running);
      setSettings((s) => ({ ...s, realtimeGuardEnabled: running }));
      flashNotice(
        running
          ? 'Real-Time Guard started (watching AppData, LocalAppData, Temp & Windows Events).'
          : 'Real-Time Guard paused.'
      );
    } catch (e) {
      flashNotice(`Guard toggle error: ${String(e)}`);
    }
  };

  const handlePickFiles = async () => {
    const selected = await open({
      multiple: true,
      directory: false,
      title: 'Select Windows or Desktop App Log Files',
      filters: [
        {
          name: 'Log & Event Files',
          extensions: ['evtx', 'log', 'txt', 'json', 'jsonl', 'csv', 'xml', 'wer'],
        },
      ],
    });
    if (Array.isArray(selected) && selected.length > 0) {
      runCustomPaths(selected);
    } else if (typeof selected === 'string') {
      runCustomPaths([selected]);
    }
  };

  const handlePickFolder = async () => {
    const selected = await open({
      multiple: false,
      directory: true,
      title: 'Select Desktop App Log Folder',
    });
    if (typeof selected === 'string') {
      runCustomPaths([selected]);
    }
  };

  const handleExport = async (format: 'json' | 'csv' | 'html') => {
    const ext = format;
    const outPath = await save({
      defaultPath: `cybersecure-log-report.${ext}`,
      filters: [{ name: format.toUpperCase(), extensions: [ext] }],
    });
    if (!outPath) return;
    try {
      await invoke<string>('export_scan_report', {
        format,
        maskPii: settings.piiMasking,
        outPath,
      });
      flashNotice(`Exported ${format.toUpperCase()} report to ${outPath}`);
    } catch (e) {
      flashNotice(`Export failed: ${String(e)}`);
    }
  };

  const handleBrowseGguf = async () => {
    const selected = await open({
      multiple: false,
      directory: false,
      title: 'Select Local .gguf Language Model',
      filters: [{ name: 'GGUF Models', extensions: ['gguf'] }],
    });
    if (typeof selected === 'string') {
      handleLoadModel(selected);
    }
  };

  const handleLoadModel = async (path: string) => {
    try {
      flashNotice('Loading GGUF model weights into RAM...');
      const status = await invoke<AiStatus>('load_gguf_model', { path });
      setAiStatus(status);
      flashNotice(`Local AI model loaded: ${status.modelName}`);
    } catch (e) {
      flashNotice(`Failed loading model: ${String(e)}`);
    }
  };

  const handleDownloadPreset = async (presetId: string) => {
    try {
      setDownloadProgress({
        presetId,
        percent: 0,
        downloadedBytes: 0,
        totalBytes: 1,
      });
      const model = await invoke<DiscoveredGgufModel>('download_gguf_preset', {
        presetId,
      });
      setDownloadProgress(null);
      await refreshModels();
      flashNotice(`Downloaded ${model.name}. Loading into local engine...`);
      await handleLoadModel(model.path);
    } catch (e) {
      setDownloadProgress(null);
      flashNotice(`Download error: ${String(e)}`);
    }
  };

  const registerAiRequest = (reqId: string, meta: AiReqMeta) => {
    const earlyTokens = pendingTokenRef.current[reqId];
    const earlyDone = pendingDoneRef.current[reqId];
    delete pendingTokenRef.current[reqId];
    delete pendingDoneRef.current[reqId];

    if (earlyDone !== undefined) {
      if (meta.kind === 'finding' && meta.findingId) {
        const fid = meta.findingId;
        setScan((cur) =>
          cur
            ? {
                ...cur,
                findings: cur.findings.map((f) =>
                  f.id === fid ? { ...f, aiExplanation: earlyDone } : f
                ),
              }
            : cur
        );
      } else if (meta.kind === 'overview') {
        setOverviewAiText(earlyDone);
      } else {
        setChatAnswer(earlyDone);
      }
      return;
    }

    reqMetaRef.current[reqId] = meta;
    setActiveAiTarget({ requestId: reqId, ...meta });
    if (earlyTokens) {
      if (meta.kind === 'finding' && meta.findingId) {
        const fid = meta.findingId;
        setStreamingMap((prev) => ({
          ...prev,
          [fid]: (prev[fid] || '') + earlyTokens,
        }));
      } else if (meta.kind === 'overview') {
        setOverviewAiText((prev) => prev + earlyTokens);
      } else {
        setChatAnswer((prev) => prev + earlyTokens);
      }
    }
  };

  const handleExplainWithAi = async (findingId: string) => {
    try {
      setStreamingMap((prev) => ({ ...prev, [findingId]: '' }));
      const reqId = await invoke<string>('explain_finding_with_ai', {
        findingId,
        customQuestion: null,
      });
      registerAiRequest(reqId, { kind: 'finding', findingId });
    } catch (e) {
      flashNotice(`Local AI error: ${String(e)}`);
    }
  };

  const handleExplainOverview = async (customFocus?: string) => {
    try {
      setOverviewAiText('');
      const reqId = await invoke<string>('explain_overview_with_ai', {
        customFocus: customFocus ?? null,
      });
      registerAiRequest(reqId, { kind: 'overview', findingId: null });
    } catch (e) {
      flashNotice(`Local AI error: ${String(e)}`);
    }
  };

  const handleAskQuestion = async (question: string) => {
    try {
      setChatAnswer('');
      const reqId = await invoke<string>('ask_ai_about_logs', { question });
      registerAiRequest(reqId, { kind: 'chat', findingId: null });
    } catch (e) {
      flashNotice(`Local AI error: ${String(e)}`);
    }
  };

  const handleStopAi = async () => {
    await invoke('stop_ai_generation');
  };

  const navItems: Array<{
    id: NavTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: number;
  }> = [
    {
      id: 'overview',
      label: 'Analyzer Overview',
      icon: LayoutDashboard,
      badge: scan ? scan.summary.findingsCount : undefined,
    },
    {
      id: 'explorer',
      label: 'Log Explorer',
      icon: FileText,
      badge: scan ? scan.entries.length : undefined,
    },
    {
      id: 'sources',
      label: 'Sources & Live Guard',
      icon: Activity,
      badge: liveAlerts.length > 0 ? liveAlerts.length : undefined,
    },
    {
      id: 'local_ai',
      label: 'Local AI (.gguf)',
      icon: Cpu,
    },
    {
      id: 'history',
      label: 'History & Settings',
      icon: History,
    },
  ];

  return (
    <div className="relative flex h-screen w-screen overflow-hidden bg-[#F5F3F0] text-[#171412] dark:bg-[#0B0908] dark:text-[#F4EFEA]">
      {/* Drag-and-drop overlay */}
      {dragHover && (
        <div className="pointer-events-none absolute inset-0 z-50 flex items-center justify-center border-4 border-dashed border-[#E84A1A] bg-[#0B0908]/85 backdrop-blur-xs">
          <div className="rounded-xl border border-[#E84A1A]/50 bg-[#14110F] px-8 py-6 text-center text-[#F4EFEA]">
            <UploadCloud className="mx-auto h-10 w-10 text-[#E84A1A]" />
            <p className="mt-2 text-base font-semibold">
              Drop Windows or Desktop App Logs to Analyze
            </p>
            <p className="mt-1 text-xs text-stone-400">
              Supports .evtx, .log, .txt, .json, .jsonl, .csv, .xml, .wer, and folders
            </p>
          </div>
        </div>
      )}

      {/* Left Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col justify-between border-r border-stone-200 bg-white dark:border-[#241F1C] dark:bg-[#110E0C]">
        <div>
          <div className="flex items-center gap-3 border-b border-stone-200 px-4 py-4 dark:border-[#241F1C]">
            <img
              src="/logo.png"
              alt="CYBERSECURE LogGuard"
              className="h-9 w-9 shrink-0 rounded-lg object-cover ring-1 ring-[#E84A1A]/45"
            />
            <div>
              <div className="text-xs font-bold tracking-[0.18em] text-stone-900 dark:text-[#F4EFEA]">
                CYBER · SECURE
              </div>
              <div className="text-[10px] text-stone-500">
                Windows LogGuard .exe
              </div>
            </div>
          </div>

          <nav className="space-y-1 p-3">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  className={`flex w-full items-center justify-between rounded-md px-3 py-2 text-xs font-medium transition-colors ${
                    active
                      ? 'bg-[#E84A1A] text-white'
                      : 'text-stone-600 hover:bg-stone-100 hover:text-stone-900 dark:text-stone-400 dark:hover:bg-[#1D1916] dark:hover:text-stone-100'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </span>
                  {item.badge !== undefined && (
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                        active
                          ? 'bg-black/20 text-white'
                          : 'bg-stone-200 text-stone-700 dark:bg-[#231E1B] dark:text-stone-300'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-2 border-t border-stone-200 p-3 dark:border-[#241F1C]">
          <div className="rounded-md border border-stone-200 bg-stone-50 p-2.5 text-[11px] dark:border-[#241F1C] dark:bg-[#161210]">
            <div className="flex items-center justify-between">
              <span className="text-stone-500">Local GGUF AI</span>
              <span
                className={`h-2 w-2 rounded-full ${
                  aiStatus.loaded ? 'bg-emerald-500' : 'bg-stone-400'
                }`}
              />
            </div>
            <div className="mt-0.5 truncate font-medium text-stone-800 dark:text-stone-200">
              {aiStatus.loaded ? aiStatus.modelName : 'Not loaded (optional)'}
            </div>
          </div>

          <button
            type="button"
            onClick={() =>
              handleSaveSettings({ ...settings, darkMode: !settings.darkMode })
            }
            className="flex w-full items-center justify-center gap-2 rounded-md border border-stone-300 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#2D2622] dark:text-stone-300 dark:hover:bg-[#1D1916]"
          >
            {settings.darkMode ? (
              <>
                <Sun className="h-3.5 w-3.5 text-[#E84A1A]" />
                Light Mode
              </>
            ) : (
              <>
                <Moon className="h-3.5 w-3.5 text-[#E84A1A]" />
                Obsidian Dark
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="relative flex-1 overflow-y-auto">
        <div
          className={`pointer-events-none absolute inset-x-0 top-0 h-44 ${
            settings.darkMode ? 'dark-ember-ambient' : 'light-ember-ambient'
          }`}
        />

        <div className="relative mx-auto max-w-6xl p-6">
          {liveAlerts.length > 0 && (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-500/45 bg-red-500/10 px-4 py-3 text-xs">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2 font-semibold text-red-600 dark:text-red-300">
                  <span className="rounded bg-red-600 px-1.5 py-0.5 text-[10px] font-bold uppercase text-white">
                    Live Alert
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${severityBadgeClass(
                      resolveAlertSeverity(liveAlerts[0])
                    )}`}
                  >
                    {resolveAlertSeverity(liveAlerts[0])} severity
                  </span>
                  <span>
                    ({liveAlerts.length} detected) — [{liveAlerts[0].sourceApp}] {liveAlerts[0].title}
                  </span>
                  <span className="font-mono text-[10px] font-normal text-stone-500 dark:text-stone-400">
                    {formatAlertTimestamp(liveAlerts[0].timestamp)}
                  </span>
                </div>
                {liveAlerts[0].detectedUrls && liveAlerts[0].detectedUrls.length > 0 && (
                  <div className="mt-1 flex flex-wrap items-center gap-1.5">
                    <span className="text-[10px] font-semibold uppercase text-red-500">
                      Detected URL (not opened):
                    </span>
                    <code className="select-all break-all rounded bg-stone-950/90 px-1.5 py-0.5 font-mono text-[11px] text-amber-300">
                      {liveAlerts[0].detectedUrls[0]}
                    </code>
                  </div>
                )}
                <div className="mt-0.5 text-stone-700 dark:text-stone-300">
                  {liveAlerts[0].reason || liveAlerts[0].summary}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {aiStatus.loaded && liveAlerts[0].findingId && (
                  <button
                    type="button"
                    disabled={aiStatus.generating}
                    onClick={() => {
                      setTab('overview');
                      handleExplainWithAi(liveAlerts[0].findingId!);
                    }}
                    className="rounded bg-[#E84A1A] px-2.5 py-1 text-[11px] font-medium text-white hover:bg-[#D13E12] disabled:opacity-50"
                  >
                    Explain Alert with Local AI
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setTab('sources')}
                  className="rounded bg-red-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-red-700"
                >
                  Open Live Feed
                </button>
                <button
                  type="button"
                  onClick={() => setLiveAlerts([])}
                  className="rounded border border-stone-400/40 px-2 py-1 text-[11px] text-stone-600 hover:text-stone-900 dark:text-stone-300"
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          {notice && (
            <div className="mb-4 rounded-md border border-[#E84A1A]/40 bg-[#E84A1A]/10 px-4 py-2.5 text-xs font-medium text-stone-900 dark:text-[#F4EFEA]">
              {notice}
            </div>
          )}

          {tab === 'overview' && (
            <OverviewPanel
              scan={scan}
              scanning={scanning}
              isElevated={isElevated}
              maskPii={settings.piiMasking}
              elderMode={settings.elderMode}
              aiStatus={aiStatus}
              streamingMap={streamingMap}
              activeAiFindingId={activeAiTarget?.kind === 'finding' ? activeAiTarget.findingId : null}
              overviewAiText={overviewAiText}
              overviewAiStreaming={activeAiTarget?.kind === 'overview'}
              guardRunning={guardRunning}
              liveAlerts={liveAlerts}
              liveEntries={liveEntries}
              whatsappStatus={whatsappStatus}
              protectionStatus={protectionStatus}
              onDismissLiveAlerts={() => setLiveAlerts([])}
              onRunAutoScan={runAutoScan}
              onPickFiles={handlePickFiles}
              onPickFolder={handlePickFolder}
              onExport={handleExport}
              onExplainWithAi={handleExplainWithAi}
              onExplainOverview={handleExplainOverview}
              onStopAi={handleStopAi}
              onGoToAiSetup={() => setTab('local_ai')}
            />
          )}

          {tab === 'explorer' && (
            <LogExplorerPanel
              entries={scan?.entries ?? []}
              maskPii={settings.piiMasking}
              onToggleMaskPii={(v) =>
                handleSaveSettings({ ...settings, piiMasking: v })
              }
            />
          )}

          {tab === 'sources' && (
            <SourcesAndGuardPanel
              sources={sources}
              guardRunning={guardRunning}
              liveAlerts={liveAlerts}
              liveEntries={liveEntries}
              maskPii={settings.piiMasking}
              aiStatus={aiStatus}
              whatsappStatus={whatsappStatus}
              protectionStatus={protectionStatus}
              bridgeToken={bridgeToken}
              onRefreshSources={refreshSources}
              onRefreshWhatsappStatus={refreshWhatsappStatus}
              onRefreshProtectionStatus={refreshProtectionStatus}
              onRegenerateBridgeToken={handleRegenerateBridgeToken}
              onDismissLiveAlerts={() => setLiveAlerts([])}
              onExplainWithAi={(findingId) => {
                setTab('overview');
                handleExplainWithAi(findingId);
              }}
              onToggleGuard={handleToggleGuard}
              onInspectSourcePath={(p) => runCustomPaths([p])}
            />
          )}

          {tab === 'local_ai' && (
            <LocalAiPanel
              aiStatus={aiStatus}
              presets={presets}
              discoveredModels={discoveredModels}
              downloadProgress={downloadProgress}
              chatAnswer={chatAnswer}
              chatStreaming={
                Boolean(activeAiTarget && activeAiTarget.kind === 'chat')
              }
              hasActiveScan={Boolean(scan)}
              onBrowseGguf={handleBrowseGguf}
              onRefreshModels={refreshModels}
              onLoadModel={handleLoadModel}
              onDownloadPreset={handleDownloadPreset}
              onAskQuestion={handleAskQuestion}
              onStopGeneration={handleStopAi}
            />
          )}

          {tab === 'history' && (
            <HistoryAndSettingsPanel
              history={history}
              settings={settings}
              dataDir={dataDir}
              onLoadRunFindings={(runId) =>
                invoke('load_saved_run', { runId })
              }
              onClearHistory={async () => {
                await invoke('clear_scan_history');
                setHistory([]);
                flashNotice('Local scan history erased.');
              }}
              onSaveSettings={handleSaveSettings}
            />
          )}
        </div>
      </main>
    </div>
  );
}
export default App;
