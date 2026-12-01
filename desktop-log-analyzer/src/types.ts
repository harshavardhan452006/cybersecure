export type LogLevel =
  | 'critical'
  | 'error'
  | 'warning'
  | 'info'
  | 'debug'
  | 'audit_failure'
  | 'audit_success';

export type Verdict = 'Safe' | 'Suspicious' | 'Dangerous';
export type Severity = 'low' | 'medium' | 'high';

export interface LogSourceInfo {
  id: string;
  appName: string;
  category: 'windows_event' | 'app_log' | 'wer_crash' | 'custom' | string;
  path: string;
  format: string;
  fileCount: number;
  totalBytes: number;
  latestModified: string;
  accessible: boolean;
  requiresAdmin: boolean;
}

export interface LogEntry {
  id: string;
  sourceApp: string;
  sourcePath: string;
  sourceKind: string;
  timestamp: string;
  timestampEpochMs: number;
  level: LogLevel;
  eventId?: number | null;
  processName?: string | null;
  pid?: number | null;
  category: string;
  message: string;
  maskedMessage: string;
  rawPreview: string;
  lineNumber: number;
}

export interface RedFlag {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  explanation: string;
}

export interface Finding {
  id: string;
  runId: string;
  createdAt: string;
  title: string;
  category:
    | 'link'
    | 'qr'
    | 'download'
    | 'security'
    | 'crash'
    | 'anomaly'
    | 'secret_leak'
    | 'correlation'
    | string;
  sourceApp: string;
  sourceKind?: string | null;
  verdict: Verdict;
  riskScore: number;
  confidence: number;
  whatWeFound: string;
  whyItMatters: string;
  nextSteps: string[];
  redFlags: RedFlag[];
  evidenceEntryIds: string[];
  occurrenceCount: number;
  firstSeen: string;
  lastSeen: string;
  aiExplanation?: string | null;
  severity?: Severity | null;
  detectedUrls?: string[];
}

export interface TimelineCorrelation {
  id: string;
  windowStart: string;
  windowEnd: string;
  appsInvolved: string[];
  summary: string;
  severity: Severity;
  findingIds: string[];
}

export interface ScanSummary {
  runId: string;
  createdAt: string;
  scopeLabel: string;
  isAdminElevated: boolean;
  sourcesScanned: number;
  entriesParsed: number;
  findingsCount: number;
  dangerousCount: number;
  suspiciousCount: number;
  safeCount: number;
  overallScore: number;
  grade: string;
  durationMs: number;
}

export interface ScanResponse {
  summary: ScanSummary;
  sources: LogSourceInfo[];
  findings: Finding[];
  entries: LogEntry[];
  correlations: TimelineCorrelation[];
}

export interface AppSettings {
  darkMode: boolean;
  elderMode: boolean;
  piiMasking: boolean;
  realtimeGuardEnabled: boolean;
  guardUserConfigured?: boolean;
  minimizeToTray: boolean;
  autostartEnabled: boolean;
  explorerContextMenu: boolean;
  toastAlerts: boolean;
  selectedGgufPath: string | null;
  maxLinesPerFile: number;
  analystNote: string;
}

export interface LiveAlertEvent {
  id: string;
  timestamp: string;
  sourceApp: string;
  sourceKind?: string | null;
  sourcePath: string;
  category?: string;
  findingId?: string;
  title: string;
  verdict: Verdict;
  riskScore: number;
  summary: string;
  severity?: Severity | null;
  detectedUrls?: string[];
  reason?: string;
  preClick?: boolean;
  isTruncatedPreview?: boolean;
}

export interface WhatsAppGuardStatus {
  dbAvailable: boolean;
  dbStatus: string;
  dbPath: string;
  windowsNotificationsEnabled: boolean | null;
  whatsappNotificationsEnabled: boolean | null;
  whatsappPackageDetected: boolean;
  notificationsInspected: number;
  missingPreviewCount: number;
  truncatedPreviewCount: number;
  alertsGenerated: number;
  deduplicatedCount: number;
  lastCheckedAt: string | null;
  statusMessage: string;
  smsPackageDetected?: boolean;
  smsNotificationsEnabled?: boolean | null;
  smsHandlerDetected?: boolean;
  smsNotificationsInspected?: number;
  smsMissingPreviewCount?: number;
  smsTruncatedPreviewCount?: number;
  smsStatusMessage?: string;
}

export type SourceMonitorState =
  | 'active'
  | 'standby'
  | 'disabled'
  | 'unavailable'
  | 'disconnected';

export interface SourceMonitorStatus {
  id: string;
  name: string;
  channel: 'windows_notifications' | 'browser_extension' | string;
  state: SourceMonitorState | string;
  statusLabel: string;
  detail: string;
  inspectedCount: number;
  threatsDetected: number;
  lastInspectedAt: string | null;
  missingPreviewCount: number;
  truncatedPreviewCount: number;
}

export interface ExtensionStatus {
  connected: boolean;
  bridgeListening: boolean;
  bridgeUrl: string;
  bridgeError?: string | null;
  browsersSeen: string[];
  extensionVersion?: string | null;
  lastHeartbeatAt: string | null;
  whatsappWebTabActive: boolean;
  gmailTabActive: boolean;
  blockedClicksCount: number;
}

export interface DiagnosticLogEntry {
  timestamp: string;
  stage: string;
  source: string;
  status: string;
  detail: string;
}

export interface ProtectionStatusSnapshot {
  whatsappDesktop: SourceMonitorStatus;
  whatsappWeb: SourceMonitorStatus;
  gmail: SourceMonitorStatus;
  smsPhoneLink: SourceMonitorStatus;
  extension: ExtensionStatus;
  dbStatus: string;
  dbAvailable: boolean;
  windowsNotificationsEnabled: boolean | null;
  deduplicatedCount: number;
  updatedAt: string;
  diagnostics?: DiagnosticLogEntry[];
}

export interface LiveFindingEvent {
  finding: Finding;
  entries: LogEntry[];
  findingsCount: number;
  dangerousCount: number;
  suspiciousCount: number;
  overallScore: number;
  grade: string;
}

export interface DiscoveredGgufModel {
  name: string;
  path: string;
  sizeBytes: number;
  source: string;
  architecture?: string | null;
  quantization?: string | null;
  contextLength?: number | null;
}

export interface GgufModelPreset {
  id: string;
  name: string;
  filename: string;
  architecture: string;
  sizeLabel: string;
  approxBytes: number;
  downloadUrl: string;
  description: string;
  recommended: boolean;
}

export interface AiStatus {
  loaded: boolean;
  loading: boolean;
  generating: boolean;
  modelName?: string | null;
  modelPath?: string | null;
  architecture?: string | null;
  vocabSize?: number | null;
  lastError?: string | null;
}

export interface SavedScanRun {
  runId: string;
  createdAt: string;
  scopeLabel: string;
  sourcesScanned: number;
  entriesParsed: number;
  findingsCount: number;
  dangerousCount: number;
  suspiciousCount: number;
  overallScore: number;
  grade: string;
}

export interface InitialContext {
  isElevated: boolean;
  settings: AppSettings;
  initialTarget?: string | null;
  history: SavedScanRun[];
  aiStatus: AiStatus;
  guardRunning: boolean;
  dataDir: string;
  whatsappStatus?: WhatsAppGuardStatus;
  protectionStatus?: ProtectionStatusSnapshot;
  bridgeToken?: string;
}
