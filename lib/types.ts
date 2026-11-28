export type Verdict = 'Safe' | 'Suspicious' | 'Dangerous';

export type ScanCategory =
  | 'url'
  | 'qr'
  | 'message'
  | 'email'
  | 'file'
  | 'ransomware'
  | 'call'
  | 'identity';

export type NavSection =
  | 'overview'
  | 'links'
  | 'messages'
  | 'files'
  | 'ransomware'
  | 'calls_identity'
  | 'panic'
  | 'architecture';

export interface RedFlag {
  id: string;
  title: string;
  severity: 'low' | 'medium' | 'high';
  explanation: string;
}

export interface ScanResult {
  id: string;
  timestamp: string;
  category: ScanCategory;
  target: string;
  verdict: Verdict;
  riskScore: number; // 0 (safe) to 100 (high danger)
  confidence: number; // 0 to 100
  summary: string; // Plain-language "What we found"
  whyItMatters: string; // Plain-language "Why this matters"
  nextSteps: string[]; // Calm, actionable steps
  redFlags: RedFlag[];
  source: 'on-device' | 'on-device + ai';
  metadata?: Record<string, string | number | boolean>;
  status?: 'Contained' | 'Reviewed' | 'Quarantined' | 'Monitoring' | 'Cleared';
}

export interface QuarantineItem {
  id: string;
  fileName: string;
  originalPath: string;
  sha256: string;
  sizeBytes: number;
  detectedAt: string;
  reason: string;
  verdict: Verdict;
  riskScore: number;
  status: 'Quarantined' | 'Restored' | 'Deleted';
  isTestSample?: boolean;
}

export interface ProtectedFolder {
  id: string;
  path: string;
  label: string;
  enabled: boolean;
  canaryActive: boolean;
  canaryFile: string;
  allowedApps: string[];
  lastBackupAt: string;
  versionCount: number;
}

export interface RansomwareBehaviorEvent {
  filePath: string;
  operation: 'modify' | 'rename' | 'delete' | 'write_high_entropy' | 'command';
  entropy?: number;
  processName: string;
  isCanary?: boolean;
  commandLine?: string;
}

export interface ProcessAlert {
  id: string;
  timestamp: string;
  parentProcess: string;
  childProcess: string;
  behavior: string;
  verdict: Verdict;
  actionTaken: 'Suspended' | 'Blocked' | 'Flagged';
}

export interface DeviceHealthCheck {
  id: string;
  title: string;
  category: 'Updates' | 'Firewall' | 'Encryption' | 'Network' | 'Browser';
  status: 'pass' | 'warn' | 'fail';
  weight: number;
  plainExplanation: string;
  fixAction: string;
}

export interface ScamScript {
  id: string;
  title: string;
  category: string;
  commonOpening: string;
  redFlags: string[];
  howToRespond: string[];
}

export interface PhishingLesson {
  id: string;
  prompt: string;
  channel: 'SMS' | 'Email' | 'WhatsApp' | 'Phone Call';
  isScam: boolean;
  explanation: string;
}

export interface CountryEmergencyInfo {
  code: string;
  name: string;
  cyberHelpline: string;
  portalUrl: string;
  portalLabel: string;
  bankFreezeAdvice: string;
}

export interface FamilySettings {
  guardianEnabled: boolean;
  guardianName: string;
  guardianContact: string;
  safeWord: string;
  elderMode: boolean;
  cloudAiOptIn: boolean;
  shareAlertsOnlyNoContent: boolean;
}
