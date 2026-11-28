import type {
  CountryEmergencyInfo,
  DeviceHealthCheck,
  FamilySettings,
  PhishingLesson,
  ProcessAlert,
  ProtectedFolder,
  QuarantineItem,
  ScanResult,
  ScamScript,
} from './types';

export const INITIAL_SCANS: ScanResult[] = [
  {
    id: 'INC-2042',
    timestamp: '2026-11-27T20:14:00.000Z',
    category: 'url',
    target: 'http://paypa1-account-verify.xyz/otp',
    verdict: 'Dangerous',
    riskScore: 92,
    confidence: 96,
    summary:
      'Blocked lookalike phishing link pretending to be PayPal using a swapped digit ("1" instead of "l").',
    whyItMatters:
      'Fake sign-in pages capture your password and one-time code in real time to take over your financial account.',
    nextSteps: [
      'Do not open this link or reply to the sender.',
      'Open paypal.com directly in your browser if you want to check your account.',
      'Family Guardian alert was queued (metadata only — link text withheld unless you choose to share).',
    ],
    redFlags: [
      {
        id: 'homoglyph-paypal',
        title: 'Lookalike domain impersonating "paypal"',
        severity: 'high',
        explanation:
          'Uses "paypa1" with the number 1 instead of the letter l on a high-abuse .xyz domain.',
      },
      {
        id: 'no-https',
        title: 'Unencrypted connection (HTTP)',
        severity: 'medium',
        explanation: 'No TLS padlock encryption present on the target link.',
      },
    ],
    source: 'on-device',
    status: 'Contained',
    metadata: {
      domain: 'paypa1-account-verify.xyz',
      origin: 'Clipboard Guard',
      protocol: 'HTTP (Insecure)',
    },
  },
  {
    id: 'EML-1988',
    timestamp: '2026-11-27T18:40:00.000Z',
    category: 'email',
    target: 'URGENT: KYC suspended — verify PAN within 2 hours',
    verdict: 'Dangerous',
    riskScore: 84,
    confidence: 94,
    summary:
      'Spoofed bank KYC email failed SPF and DMARC checks and redirects replies to an external domain.',
    whyItMatters:
      'Scammers create artificial 2-hour deadlines so you submit banking credentials or OTPs without verifying.',
    nextSteps: [
      'Delete the email and do not click the embedded KYC button.',
      'Check KYC status only inside your bank’s official mobile app.',
    ],
    redFlags: [
      {
        id: 'dmarc-fail',
        title: 'Domain authentication failed (DMARC Fail)',
        severity: 'high',
        explanation:
          'The sending mail server is not authorized by the claimed bank.',
      },
      {
        id: 'urgency-pressure',
        title: 'Creates artificial 2-hour panic deadline',
        severity: 'medium',
        explanation: 'Threatens immediate account freeze to rush your decision.',
      },
    ],
    source: 'on-device',
    status: 'Contained',
    metadata: {
      origin: 'Message & Header Analyzer',
      headersAnalyzed: true,
    },
  },
  {
    id: 'FIL-1971',
    timestamp: '2026-11-27T15:22:00.000Z',
    category: 'file',
    target: 'Courier_Receipt_8821.pdf.exe',
    verdict: 'Dangerous',
    riskScore: 95,
    confidence: 98,
    summary:
      'Disguised Windows executable posing as a PDF receipt was moved safely to Quarantine.',
    whyItMatters:
      'Double extensions (.pdf.exe) trick users into running programs when Windows hides known file extensions.',
    nextSteps: [
      'Keep the file in Quarantine or permanently delete it.',
      'Never run executable attachments received from delivery messages.',
    ],
    redFlags: [
      {
        id: 'double-extension',
        title: 'Disguised double file extension (.pdf.exe)',
        severity: 'high',
        explanation: 'File masquerades as a PDF document while actually being an executable.',
      },
    ],
    source: 'on-device',
    status: 'Quarantined',
    metadata: {
      origin: 'Downloads Watcher',
      sizeBytes: 184320,
    },
  },
  {
    id: 'MSG-1960',
    timestamp: '2026-11-27T11:05:00.000Z',
    category: 'message',
    target: 'bit.ly/3xParcelFee — India Post address confirm',
    verdict: 'Suspicious',
    riskScore: 48,
    confidence: 82,
    summary:
      'Shortened link combined with delivery fee request. Likely a fake courier smishing attempt.',
    whyItMatters:
      'Short links hide where your browser will go, and postal services do not ask for small card fees over SMS.',
    nextSteps: [
      'Track parcels only using the official tracking number on indiapost.gov.in.',
    ],
    redFlags: [
      {
        id: 'shortener',
        title: 'Shortened link hides final destination',
        severity: 'medium',
        explanation: 'Uses bit.ly to obscure the actual destination domain.',
      },
    ],
    source: 'on-device',
    status: 'Monitoring',
    metadata: {
      origin: 'Message Box',
    },
  },
  {
    id: 'URL-1944',
    timestamp: '2026-11-27T09:12:00.000Z',
    category: 'url',
    target: 'https://www.incometax.gov.in/iec/foportal/',
    verdict: 'Safe',
    riskScore: 0,
    confidence: 95,
    summary:
      'Official Indian government portal over HTTPS with no lookalike characters.',
    whyItMatters:
      'Verified .gov.in domain structure with valid TLS transport.',
    nextSteps: ['Safe to proceed normally.'],
    redFlags: [],
    source: 'on-device',
    status: 'Cleared',
    metadata: {
      domain: 'www.incometax.gov.in',
      origin: 'Quick Scan',
    },
  },
];

export const INITIAL_QUARANTINE: QuarantineItem[] = [
  {
    id: 'QRN-401',
    fileName: 'Courier_Receipt_8821.pdf.exe',
    originalPath: 'C:\\Users\\Family\\Downloads\\Courier_Receipt_8821.pdf.exe',
    sha256: '8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4',
    sizeBytes: 184320,
    detectedAt: '2026-11-27T15:22:00.000Z',
    reason: 'Double extension (.pdf.exe) + unsigned executable header',
    verdict: 'Dangerous',
    riskScore: 95,
    status: 'Quarantined',
  },
  {
    id: 'QRN-392',
    fileName: 'Bonus_Salary_Sheet.xlsm',
    originalPath: 'C:\\Users\\Family\\Downloads\\Bonus_Salary_Sheet.xlsm',
    sha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
    sizeBytes: 62410,
    detectedAt: '2026-11-26T17:08:00.000Z',
    reason: 'Auto-running Office macro (Workbook_Open -> WScript.Shell)',
    verdict: 'Dangerous',
    riskScore: 86,
    status: 'Quarantined',
  },
];

export const INITIAL_PROTECTED_FOLDERS: ProtectedFolder[] = [
  {
    id: 'fld-docs',
    path: 'C:\\Users\\Family\\Documents',
    label: 'Documents',
    enabled: true,
    canaryActive: true,
    canaryFile: '.~cs_canary_tax_2026.docx',
    allowedApps: ['Microsoft Word', 'LibreOffice', 'Adobe Acrobat', 'Explorer'],
    lastBackupAt: 'Today, 09:00 AM',
    versionCount: 14,
  },
  {
    id: 'fld-pics',
    path: 'C:\\Users\\Family\\Pictures',
    label: 'Family Photos',
    enabled: true,
    canaryActive: true,
    canaryFile: '.~cs_canary_album_01.jpg',
    allowedApps: ['Windows Photos', 'Explorer', 'CyberSecure Backup'],
    lastBackupAt: 'Today, 09:00 AM',
    versionCount: 22,
  },
  {
    id: 'fld-desktop',
    path: 'C:\\Users\\Family\\Desktop',
    label: 'Desktop',
    enabled: true,
    canaryActive: true,
    canaryFile: '.~cs_canary_notes.txt',
    allowedApps: ['Explorer', 'VS Code', 'Notepad'],
    lastBackupAt: 'Yesterday, 08:30 PM',
    versionCount: 9,
  },
  {
    id: 'fld-sandbox',
    path: 'C:\\Users\\Family\\CyberSecure_Sandbox',
    label: 'Safe Test Sandbox',
    enabled: true,
    canaryActive: true,
    canaryFile: '00_canary_budget.docx',
    allowedApps: ['CyberSecure Shield'],
    lastBackupAt: 'Snapshot ready',
    versionCount: 3,
  },
];

export const INITIAL_PROCESS_ALERTS: ProcessAlert[] = [
  {
    id: 'PRC-104',
    timestamp: 'Today, 14:18',
    parentProcess: 'WINWORD.EXE',
    childProcess: 'powershell.exe -enc ...',
    behavior: 'Office document attempted to launch hidden PowerShell command',
    verdict: 'Dangerous',
    actionTaken: 'Blocked',
  },
  {
    id: 'PRC-098',
    timestamp: 'Yesterday, 19:42',
    parentProcess: 'chrome.exe',
    childProcess: 'Extension: Free PDF Converter Pro',
    behavior: 'Newly installed extension requested read access to all banking tabs',
    verdict: 'Suspicious',
    actionTaken: 'Flagged',
  },
];

export const INITIAL_DEVICE_CHECKS: DeviceHealthCheck[] = [
  {
    id: 'chk-defender',
    title: 'Real-Time Antivirus & Shield',
    category: 'Firewall',
    status: 'pass',
    weight: 20,
    plainExplanation: 'Windows Defender and CyberSecure File Watcher are active.',
    fixAction: 'Protected',
  },
  {
    id: 'chk-firewall',
    title: 'Host Firewall Active',
    category: 'Firewall',
    status: 'pass',
    weight: 18,
    plainExplanation: 'Incoming unsolicited network connections are blocked.',
    fixAction: 'Protected',
  },
  {
    id: 'chk-os-update',
    title: 'OS & Browser Security Updates',
    category: 'Updates',
    status: 'warn',
    weight: 18,
    plainExplanation: '1 Windows cumulative security patch and Chrome update are waiting for a restart.',
    fixAction: 'Mark updates installed',
  },
  {
    id: 'chk-encryption',
    title: 'Full Disk Encryption (BitLocker / FileVault)',
    category: 'Encryption',
    status: 'pass',
    weight: 16,
    plainExplanation: 'Drive encryption keeps your data safe if your laptop is lost or stolen.',
    fixAction: 'Protected',
  },
  {
    id: 'chk-wifi',
    title: 'Network & Wi-Fi Safety',
    category: 'Network',
    status: 'pass',
    weight: 14,
    plainExplanation: 'Connected to WPA3 encrypted home network — no open public Wi-Fi risks.',
    fixAction: 'Protected',
  },
  {
    id: 'chk-browser',
    title: 'Browser Extension Hygiene',
    category: 'Browser',
    status: 'fail',
    weight: 14,
    plainExplanation: '1 browser extension ("Free PDF Converter Pro") has broad read-all-sites permission.',
    fixAction: 'Disable risky extension',
  },
];

export const SCAM_SCRIPT_LIBRARY: ScamScript[] = [
  {
    id: 'script-digital-arrest',
    title: 'Police / CBI / "Digital Arrest" Video Call',
    category: 'Government Impersonation',
    commonOpening:
      '"A FedEx parcel in your name contained illegal items. Stay on this Skype/WhatsApp video call — you are under digital arrest."',
    redFlags: [
      'Demands you stay on camera and forbids telling family.',
      'Shows fake police station backdrops or forged Supreme Court arrest warrants.',
      'Asks you to transfer savings to a "safe RBI verification account."',
    ],
    howToRespond: [
      'Hang up immediately — Indian law has NO concept of "digital arrest".',
      'Never transfer money for "verification" or "clearing your Aadhaar".',
      'Report the caller number on sancharsaathi.gov.in (Chakshu) or dial 1930.',
    ],
  },
  {
    id: 'script-kyc-bank',
    title: 'Bank Account Blocked / Urgent KYC Update',
    category: 'Banking & UPI Scam',
    commonOpening:
      '"Dear customer, your SBI/HDFC account will be frozen tonight. Share the 6-digit OTP or install QuickSupport to complete KYC."',
    redFlags: [
      'Creates panic with a same-day account freeze threat.',
      'Asks for an OTP, card CVV, or screen-sharing app (AnyDesk / TeamViewer).',
      'Sends a UPI "Collect Request" claiming you must enter your PIN to receive a refund.',
    ],
    howToRespond: [
      'End the call and never read out an OTP or install remote-control apps.',
      'Remember: Entering your UPI PIN ONLY sends money out — never to receive money.',
      'Call the official helpline printed on the back of your debit/credit card.',
    ],
  },
  {
    id: 'script-voice-clone',
    title: 'AI Voice-Clone Family Emergency',
    category: 'Family & Elder Target',
    commonOpening:
      '"Mom/Dad, I had an accident and lost my phone! Please UPI ₹40,000 right now to this hospital number — don’t tell anyone!"',
    redFlags: [
      'Calls from an unknown number with a panicked voice sounding like a child or grandchild.',
      'Refuses to answer personal questions or insists on immediate transfer.',
    ],
    howToRespond: [
      'Ask for your agreed Family Safe Word immediately.',
      'Hang up and call your relative directly on their normal saved phone number.',
    ],
  },
  {
    id: 'script-tech-support',
    title: 'Fake Microsoft / Virus Pop-up Tech Support',
    category: 'Remote Support Scam',
    commonOpening:
      '"Your Windows computer is infected with a trojan! Call our toll-free helpline and install AnyDesk so our technician can clean it."',
    redFlags: [
      'Loud full-screen browser alarm telling you not to close the window.',
      'Caller opens Windows Event Viewer to falsely claim normal warnings are hackers.',
      'Asks for payment via gift cards or bank transfer.',
    ],
    howToRespond: [
      'Close the browser tab (press Alt+F4 or Ctrl+W) — Microsoft never shows phone numbers in pop-ups.',
      'Never grant remote screen control to an unsolicited caller.',
    ],
  },
];

export const PHISHING_LESSONS: PhishingLesson[] = [
  {
    id: 'quiz-1',
    channel: 'SMS',
    prompt:
      'Electricity Dept: Your power will be disconnected at 9:30 PM tonight because last month bill was not updated. Call 98210-XXXXX immediately.',
    isScam: true,
    explanation:
      'Classic utility disconnection scam! Real electricity boards never ask you to call a personal 10-digit mobile number or install remote apps to pay bills.',
  },
  {
    id: 'quiz-2',
    channel: 'Email',
    prompt:
      'From: no-reply@accounts.google.com — Security alert: New sign-in on Windows. If this was you, no action is needed. Review activity inside your Google Account settings.',
    isScam: false,
    explanation:
      'Legitimate security notifications come from the exact official domain, do not ask for passwords/OTPs, and let you review activity directly in your account.',
  },
  {
    id: 'quiz-3',
    channel: 'WhatsApp',
    prompt:
      'Buyer on OLX: "I have sent ₹15,000 advance! Scan this QR code and enter your UPI PIN to receive the money into your bank account."',
    isScam: true,
    explanation:
      'Scam! You NEVER scan a QR code or enter your UPI PIN to RECEIVE money. Entering your PIN always debits money from your account.',
  },
];

export const COUNTRY_EMERGENCY_GUIDE: CountryEmergencyInfo[] = [
  {
    code: 'IN',
    name: 'India (Default)',
    cyberHelpline: '1930 (24×7 National Cyber Crime Helpline)',
    portalUrl: 'https://cybercrime.gov.in',
    portalLabel: 'cybercrime.gov.in (NCRP Portal)',
    bankFreezeAdvice:
      'Call 1930 within the first "Golden Hour" to freeze the scammer’s beneficiary account via CFCFRMS, and call your bank’s 24×7 fraud desk to block cards & UPI.',
  },
  {
    code: 'US',
    name: 'United States',
    cyberHelpline: 'FBI IC3 & FTC IdentityTheft.gov',
    portalUrl: 'https://www.ic3.gov',
    portalLabel: 'ic3.gov & reportfraud.ftc.gov',
    bankFreezeAdvice:
      'Contact your bank’s fraud department immediately to dispute unauthorized wire/ACH/card transfers and place a credit freeze with Equifax, Experian, and TransUnion.',
  },
  {
    code: 'UK',
    name: 'United Kingdom',
    cyberHelpline: '159 (Stop Scams UK) / 0300 123 2040',
    portalUrl: 'https://www.actionfraud.police.uk',
    portalLabel: 'actionfraud.police.uk',
    bankFreezeAdvice:
      'Dial 159 to reach your UK bank’s verified fraud team safely and request an immediate card and Faster Payments freeze.',
  },
  {
    code: 'EU',
    name: 'European Union',
    cyberHelpline: 'National CERT / Local Police Non-Emergency',
    portalUrl: 'https://www.europol.europa.eu/report-a-crime',
    portalLabel: 'europol.europa.eu/report-a-crime',
    bankFreezeAdvice:
      'Freeze cards via your banking app immediately, request a SEPA recall if a transfer was sent, and file a police report for reimbursement documentation.',
  },
];

export const DEFAULT_FAMILY_SETTINGS: FamilySettings = {
  guardianEnabled: true,
  guardianName: 'Priya Sharma (Trusted Family)',
  guardianContact: '+91 98XXX-XX412',
  safeWord: 'MANGO-LANTERN',
  elderMode: false,
  cloudAiOptIn: false,
  shareAlertsOnlyNoContent: true,
};

// Section 6 Architecture Deliverables (1 through 6)
export const ARCHITECTURE_DELIVERABLES = {
  techStack: [
    {
      layer: 'Desktop Shell',
      choice: 'Tauri v2 (Rust backend + OS WebView)',
      justification:
        'Under 15 MB installer vs ~150 MB for Electron, memory-safe Rust core, strict capability-based IPC allow-list, native Windows/macOS/Linux system tray, and drastically smaller attack surface. Electron remains fallback only if deep custom Chromium hooks are required.',
      tradeoff:
        'Relies on system WebView2 (pre-installed on Win 10/11); requires testing minor CSS differences across WebKitGTK (Linux) and WKWebView (macOS).',
    },
    {
      layer: 'User Interface',
      choice: 'React 19 + TypeScript + Tailwind CSS v4',
      justification:
        'Accessible semantic controls, zero-latency client filtering, Elder Mode root font scaling, high-contrast Light/Dark themes, and shared component library between desktop dashboard, tray quick-scan popover, and browser extension.',
      tradeoff: 'Strict CSP + DOMPurify/React escaping enforced so untrusted email/URL snippets can never execute script.',
    },
    {
      layer: 'Core Defensive Engine',
      choice: 'Rust Split-Privilege Service (Windows Service / launchd / systemd)',
      justification:
        'High-speed SHA-256 hashing, real-time filesystem watcher (ReadDirectoryChangesW / FSEvents / fanotify), YARA-X static scanning, Shannon entropy calculator, process-tree monitor, and canary honeypot watcher separated from the unprivileged UI process.',
      tradeoff:
        'Controlled Folder Access & process suspension require an elevated local service + EV Code Signing certificate on Windows to avoid SmartScreen warnings.',
    },
    {
      layer: 'On-Device ML & Optional LLM',
      choice: 'ONNX Runtime (quantized DeBERTa/DistilBERT) + Opt-In Gemini API',
      justification:
        '100% offline-first URL & scam text classification preserves privacy. Only when a user explicitly enables Cloud Plain-Language Assist does a minimized, PII-redacted snippet call the server-side Gemini proxy.',
      tradeoff: 'Quantized ONNX models add ~35–60 MB optional download after onboarding.',
    },
    {
      layer: 'Local Encrypted Storage',
      choice: 'SQLite + SQLCipher (AES-256-CBC) with OS Keychain / Windows DPAPI',
      justification:
        'All scan history, quarantine metadata, family safe-word, and audit logs remain encrypted at rest; master key is sealed inside Windows Credential Manager / DPAPI (Keychain on macOS, Secret Service on Linux).',
      tradeoff: 'No cloud sync by default — protects user privacy and simplifies GDPR / India DPDP compliance.',
    },
    {
      layer: 'Threat Intelligence & Optional API',
      choice: 'Lightweight Edge/Node Proxy + Hash/Prefix-Only Lookups',
      justification:
        'Protects third-party API keys (Google Safe Browsing, VirusTotal, URLhaus, OpenPhish) behind rate-limited proxy; HaveIBeenPwned uses strict 5-char SHA-1 k-anonymity so full passwords never leave the device.',
      tradeoff: 'Requires transparent opt-in consent before sending any URL host or file hash off-device.',
    },
  ],
  mermaidDiagram: `flowchart TB
  subgraph UserLayer["Desktop UI & Entry Points (Unprivileged Process)"]
    UI["Tauri WebView UI\\n(React + TS + Tailwind\\nDashboard / Tray / Elder Mode)"]
    EXT["Browser Extension\\n(Chrome / Edge / Firefox\\nPre-load URL Guard)"]
    CTX["OS Right-Click Shell Menu\\n('Scan with CYBERSECURE AI')"]
  end

  subgraph IPC["Hardened IPC & Capability Boundary"]
    CMD["Tauri Command Allow-List\\n(Typed Schema + Mutual Auth Pipe)"]
    NM["Native Messaging Host\\n(Signed Local Socket)"]
  end

  subgraph CoreService["Rust Core Security Service (Least-Privilege Split Daemon)"]
    URL["Link & QR Scanner\\nHomoglyphs · Redirects · TLS"]
    MSG["Message & Email Engine\\nONNX NLP · OCR · SPF/DKIM/DMARC"]
    FIL["File & Malware Scanner\\nSHA-256 · Magic Bytes · YARA-X"]
    RNW["Ransomware & Activity Guard\\nCanaries · Entropy · Process Tree"]
    QRN["Quarantine Vault\\n(XOR/AES Isolated Container)"]
    BKP["Versioned Backup Engine\\n(Encrypted Local / External Drive)"]
  end

  subgraph LocalStore["Encrypted On-Device Storage"]
    DB[("SQLite + SQLCipher\\nAES-256 At Rest")]
    KEY["OS Keychain / Windows DPAPI\\n(Master Key & OAuth Tokens)"]
  end

  subgraph OptInCloud["Opt-In Privacy Proxy (Off by Default · Minimal/Hashed Only)"]
    PROXY["Rate-Limited Reputation API\\n(Key Isolation + PII Scrubbing)"]
    TI["Google Safe Browsing · URLhaus\\nVirusTotal (Hash Only) · OpenPhish"]
    HIBP["HaveIBeenPwned\\n(5-Char SHA-1 k-Anonymity)"]
    LLM["Optional Gemini Explainability\\n(Plain-Language Red Flags)"]
  end

  UI <--> CMD
  EXT <--> NM
  CTX --> CMD
  CMD <--> CoreService
  NM <--> URL

  CoreService <--> DB
  DB --- KEY
  FIL --> QRN
  RNW --> BKP

  URL -. "Opt-in Host/Hash" .-> PROXY
  FIL -. "Opt-in SHA-256" .-> PROXY
  MSG -. "Opt-in Redacted Text" .-> LLM
  CoreService -. "5-Char Prefix Only" .-> HIBP
  PROXY --> TI`,
  folderStructure: `cybersecure-ai/
├── apps/
│   ├── desktop-ui/                 # React + TypeScript + Tailwind UI (Dashboard, Tray, Elder Mode)
│   │   ├── src/components/         # Overview, Scanners, Quarantine, Ransomware, Panic Wizard
│   │   └── src/hooks/              # Tauri IPC typed bindings & state stores
│   ├── src-tauri/                  # Tauri v2 Rust shell + capability ACLs + tray menu
│   │   ├── capabilities/           # Strict per-window IPC permission manifests
│   │   └── src/ipc.rs              # Signed named-pipe client to core service
│   └── browser-extension/          # Manifest V3 pre-navigation warning + Native Messaging
├── crates/
│   ├── cs-core-service/            # Privileged Rust daemon (Windows Service / launchd / systemd)
│   ├── cs-url-engine/              # Punycode, homoglyphs, Levenshtein brand lookalikes, TLS
│   ├── cs-msg-engine/              # Local ONNX classifier, OCR bridge, SPF/DKIM/DMARC parser
│   ├── cs-file-engine/             # Real-time watcher, SHA-256, magic-byte & YARA-X rules
│   ├── cs-ransomware-guard/        # Canary tripwires, entropy spike detector, process suspension
│   ├── cs-quarantine-vault/        # Non-executable encrypted quarantine container + restore log
│   └── cs-storage/                 # SQLCipher migrations + DPAPI/Keychain secret wrapper
├── services/
│   └── reputation-proxy/           # Optional Node/FastAPI edge proxy (key protection, rate limit)
├── fixtures/
│   ├── eicar.com.txt               # Harmless EICAR antivirus test string
│   ├── phishing_samples.json       # Synthetic scam SMS/email fixtures
│   └── sandbox_ransom_sim/         # Harmless sandbox-only file rename/entropy test runner
└── docs/
    ├── THREAT_MODEL_STRIDE.md
    ├── PRIVACY_GDPR_DPDP.md
    ├── CHANGELOG.md
    └── TODO.md`,
  sqlSchema: `-- Encrypted at rest via SQLCipher (PRAGMA cipher_page_size = 4096; PBKDF2 256k iters)
CREATE TABLE scan_events (
  id              TEXT PRIMARY KEY,
  created_at      TEXT NOT NULL,
  category        TEXT NOT NULL CHECK (category IN ('url','qr','message','email','file','ransomware','call','identity')),
  target_preview  TEXT NOT NULL,          -- Truncated/redacted; full message never logged unless user saves
  target_sha256   TEXT,                   -- Hash for dedupe & opt-in reputation check
  verdict         TEXT NOT NULL CHECK (verdict IN ('Safe','Suspicious','Dangerous')),
  risk_score      INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  confidence      INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  plain_summary   TEXT NOT NULL,
  why_it_matters  TEXT NOT NULL,
  next_steps_json TEXT NOT NULL,
  red_flags_json  TEXT NOT NULL,
  analysis_source TEXT NOT NULL DEFAULT 'on-device'
);

CREATE TABLE quarantine_items (
  id              TEXT PRIMARY KEY,
  original_name   TEXT NOT NULL,
  original_path   TEXT NOT NULL,
  vault_blob_path TEXT NOT NULL,          -- AES-256-GCM sealed non-executable blob
  sha256          TEXT NOT NULL,
  size_bytes      INTEGER NOT NULL,
  detected_at     TEXT NOT NULL,
  detection_rule  TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('Quarantined','Restored','Deleted'))
);

CREATE TABLE protected_folders (
  id              TEXT PRIMARY KEY,
  folder_path     TEXT UNIQUE NOT NULL,
  canary_filename TEXT NOT NULL,
  allowed_apps    TEXT NOT NULL,          -- JSON array of signed executable paths
  enabled         INTEGER NOT NULL DEFAULT 1,
  last_backup_at  TEXT
);

CREATE TABLE family_guardian_config (
  id                      INTEGER PRIMARY KEY CHECK (id = 1),
  guardian_name           TEXT,
  guardian_contact_enc    TEXT,           -- Encrypted via OS DPAPI / Keychain
  safe_word_hash          TEXT,           -- Argon2id hash (never stored plaintext on disk)
  elder_mode              INTEGER NOT NULL DEFAULT 0,
  cloud_lookup_opt_in     INTEGER NOT NULL DEFAULT 0,
  alert_metadata_only     INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE device_health_snapshots (
  id              TEXT PRIMARY KEY,
  captured_at     TEXT NOT NULL,
  security_score  INTEGER NOT NULL,
  checks_json     TEXT NOT NULL
);`,
  strideThreatModel: [
    {
      category: 'Spoofing',
      threat: 'Malicious local process impersonates the UI or browser extension to disable protection or restore quarantined malware.',
      mitigation: 'Named pipe / Unix domain socket verifies peer PID + Authenticode/codesign signature; Quarantine Restore requires explicit OS biometric/PIN confirmation (Windows Hello / Touch ID).',
    },
    {
      category: 'Tampering',
      threat: 'Ransomware modifies SQLite rules, deletes canary definitions, or alters updater binaries.',
      mitigation: 'Core daemon runs under protected service ACL; SQLCipher authenticated encryption detects DB tampering; updates verified via Ed25519 detached signatures + TUF metadata.',
    },
    {
      category: 'Repudiation',
      threat: 'Unclear audit trail when a file is restored from quarantine or when Family Guardian alerts fire.',
      mitigation: 'Append-only hash-chained local audit log records every quarantine action, folder allow-list edit, and opt-in cloud lookup timestamp.',
    },
    {
      category: 'Information Disclosure',
      threat: 'Private SMS/emails, personal files, or passwords accidentally leaked to third-party APIs or logs.',
      mitigation: 'On-device analysis is default; cloud lookups are strictly opt-in, transmit hashes/5-char SHA-1 prefixes only, strip PII before optional LLM calls, and never log raw passwords or message bodies.',
    },
    {
      category: 'Denial of Service',
      threat: 'Zip bombs, deeply nested archives, or alert-flooding exhaust CPU/RAM and cause user alert fatigue.',
      mitigation: 'Hard scanner memory/time caps (max 50 MB decompressed, 2s static timeout), bounded worker queues, and intelligent alert deduplication.',
    },
    {
      category: 'Elevation of Privilege',
      threat: 'WebView XSS or parser bug in YARA/OCR gains SYSTEM/root privileges.',
      mitigation: 'Split-privilege architecture: UI runs completely unprivileged with strict CSP; file parsers run in OS-sandboxed worker processes (AppContainer / seccomp) with zero network access.',
    },
  ],
  roadmap: [
    {
      phase: 'Phase 1 — MVP (Weeks 1–6)',
      status: 'Active in Preview',
      milestones: [
        'URL & QR lookalike/homoglyph scanner + redirect inspection',
        'Message & Email header (SPF/DKIM/DMARC) scam analyzer + opt-in Gemini OCR/explainability',
        'Static file scanner (EICAR, double extensions, YARA rules) + Quarantine Vault',
        'Device Security Score (0–100) + calm 3-level explainable verdicts + Light/Dark & Elder Mode',
      ],
    },
    {
      phase: 'Phase 2 — Real-Time & Ransomware Shield (Weeks 7–12)',
      status: 'Prototype Built',
      milestones: [
        'Rust real-time Downloads/Desktop/Documents/USB watcher',
        'Controlled Folder Access allow-list + hidden canary honeypot tripwires',
        'Behavioral entropy/mass-rename detector + process auto-suspend + versioned encrypted backups',
        'Manifest V3 browser extension + HIBP k-anonymity breach checks',
      ],
    },
    {
      phase: 'Phase 3 — Family, Calls & Recovery (Weeks 13–18)',
      status: 'Prototype Built',
      milestones: [
        'Scam Call Helper, community number lookup, scam script library & Family Safe Word',
        'Panic / "I think I got scammed" recovery wizard (India 1930 / cybercrime.gov.in + global) & PDF export',
        'Family Guardian alert relay (metadata only) + Elder Mode + daily phishing simulations',
        'Read-only Gmail/Outlook OAuth inbox triage + local encrypted vault',
      ],
    },
    {
      phase: 'Phase 4 — Ecosystem & Cross-Platform (Weeks 19–24)',
      status: 'Planned',
      milestones: [
        'Signed Windows MSI/MSIX (EV cert), macOS notarized DMG, Linux AppImage/deb',
        'TUF-verified delta auto-updates & signed YARA rule packs',
        'Privacy-preserving community scam feed & optional SMB family/team console',
      ],
    },
  ],
  complianceNotes: [
    'India DPDP Act 2023: Explicit granular opt-in consent before any cloud lookup or LLM assist; zero-retention processing; one-click erasure of all local scan history.',
    'GDPR (EU): Data minimization by design (on-device default, k-anonymity 5-char SHA-1 prefixes, metadata-only Family Guardian alerts), transparent privacy notice, and portable incident exports.',
    'OS & Signing Trade-offs: Windows Controlled Folder Access and right-click shell extensions require a signed installer (EV Code Signing) and split Windows Service; macOS real-time file scanning requires Endpoint Security / Full Disk Access permission.',
  ],
  changelog: [
    'v0.1.0 — Delivered Section 6 Architecture Blueprint (Deliverables 1–6: Tech Stack, Mermaid Diagram, Folder Tree, SQLCipher Schema, STRIDE Threat Model, Phased Roadmap).',
    'v0.2.0 — Built interactive CYBERSECURE AI dashboard matching dark obsidian-vermilion reference with real URL/QR, Message/Email header, EICAR File & Quarantine, Sandboxed Ransomware Simulator, Scam Call Helper, k-Anonymity Breach Check, Panic Recovery (India 1930), Elder Mode, and Light/Dark themes.',
  ],
  todoList: [
    'Scaffold Tauri v2 Rust workspace (crates/cs-core-service) once architecture is approved',
    'Wire Windows ReadDirectoryChangesW real-time watcher & EV code signing pipeline',
    'Package Chrome/Edge/Firefox Manifest V3 companion extension with Native Messaging host',
    'Add offline ONNX quantized phishing classifier bundle for air-gapped environments',
  ],
};
