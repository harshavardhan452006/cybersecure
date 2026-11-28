import type {
  DeviceHealthCheck,
  RansomwareBehaviorEvent,
  RedFlag,
  ScanResult,
  Verdict,
} from './types';

export const EICAR_TEST_STRING =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

const PROTECTED_BRANDS = [
  'paypal',
  'google',
  'microsoft',
  'apple',
  'amazon',
  'netflix',
  'sbi',
  'hdfcbank',
  'icicibank',
  'axisbank',
  'paytm',
  'phonepe',
  'npci',
  'whatsapp',
  'facebook',
  'instagram',
  'dhl',
  'fedex',
  'incometax',
  'uidai',
  'epfindia',
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'cutt.ly',
  'shorturl.at',
  'rebrand.ly',
]);

const HIGH_RISK_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'work',
  'zip',
  'mov',
  'buzz',
  'icu',
  'rest',
]);

const RISKY_FILE_EXTENSIONS = new Set([
  'exe',
  'scr',
  'js',
  'jse',
  'vbs',
  'vbe',
  'iso',
  'img',
  'lnk',
  'ps1',
  'bat',
  'cmd',
  'hta',
  'msi',
  'pif',
  'com',
  'docm',
  'xlsm',
  'pptm',
]);

const SAFE_DOCUMENT_EXTENSIONS = new Set([
  'pdf',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'txt',
  'jpg',
  'jpeg',
  'png',
  'csv',
]);

function createId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 7).toUpperCase();
  return `${prefix}-${Date.now().toString(36).slice(-4).toUpperCase()}${rand}`;
}

export function normalizeHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/4/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/[а]/g, 'a') // Cyrillic a
    .replace(/[е]/g, 'e') // Cyrillic e
    .replace(/[о]/g, 'o') // Cyrillic o
    .replace(/[р]/g, 'p') // Cyrillic p
    .replace(/[с]/g, 'c') // Cyrillic c
    .replace(/[х]/g, 'x'); // Cyrillic x
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    Array(n + 1).fill(0)
  );
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

export function verdictFromScore(score: number): Verdict {
  if (score >= 60) return 'Dangerous';
  if (score >= 25) return 'Suspicious';
  return 'Safe';
}

export function analyzeUrl(rawInput: string, isFromQr = false): ScanResult {
  const trimmed = rawInput.trim();
  const normalizedInput = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  const redFlags: RedFlag[] = [];
  let riskScore = 0;

  let parsed: URL;
  try {
    parsed = new URL(normalizedInput);
  } catch {
    return {
      id: createId('URL'),
      timestamp: new Date().toISOString(),
      category: isFromQr ? 'qr' : 'url',
      target: trimmed || '(empty)',
      verdict: 'Suspicious',
      riskScore: 40,
      confidence: 70,
      summary: 'This does not look like a standard web address.',
      whyItMatters:
        'Malformed links are sometimes used to confuse browsers or hide where a link actually goes.',
      nextSteps: [
        'Double-check the spelling of the link before clicking.',
        'If this arrived in an unexpected message, visit the official website directly instead.',
      ],
      redFlags: [
        {
          id: 'malformed-url',
          title: 'Invalid or unusual link format',
          severity: 'medium',
          explanation: 'Could not parse a valid domain name from the text provided.',
        },
      ],
      source: 'on-device',
      status: 'Reviewed',
    };
  }

  const host = parsed.hostname.toLowerCase();
  const labels = host.split('.');
  const tld = labels[labels.length - 1] || '';
  const rootLabel = labels.length >= 2 ? labels[labels.length - 2] : host;
  const fullPath = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const hasExplicitHttp = /^http:\/\//i.test(trimmed);

  // 1. Plain HTTP without encryption
  if (hasExplicitHttp) {
    riskScore += 20;
    redFlags.push({
      id: 'no-https',
      title: 'Unencrypted connection (HTTP)',
      severity: 'medium',
      explanation:
        'This link does not use HTTPS encryption. Anything you type on this page could be read or tampered with.',
    });
  }

  // 2. IP address literal
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    riskScore += 45;
    redFlags.push({
      id: 'ip-host',
      title: 'Direct IP address instead of a domain name',
      severity: 'high',
      explanation:
        'Legitimate banks and services use recognizable domain names, not raw numeric IP addresses.',
    });
  }

  // 3. Punycode / Internationalized homograph attack
  if (host.includes('xn--') || /[^\x00-\x7F]/.test(trimmed)) {
    riskScore += 45;
    redFlags.push({
      id: 'punycode',
      title: 'Lookalike international characters detected (IDN homograph)',
      severity: 'high',
      explanation:
        'This address uses special characters that mimic normal English letters to impersonate a trusted brand.',
    });
  }

  // 4. Shortened URL
  if (URL_SHORTENERS.has(host)) {
    riskScore += 28;
    redFlags.push({
      id: 'shortener',
      title: 'Shortened link hides final destination',
      severity: 'medium',
      explanation:
        `The service "${host}" redirects to another website. Attackers use short links to disguise phishing pages.`,
    });
  }

  // 5. Credential @ trick
  if (trimmed.includes('@') && parsed.username) {
    riskScore += 50;
    redFlags.push({
      id: 'at-trick',
      title: 'Deceptive "@" redirect trick in URL',
      severity: 'high',
      explanation:
        'Browsers ignore text before the "@" symbol in a web address, which scammers exploit to make a fake link look trusted.',
    });
  }

  // 6. High-risk TLD
  if (HIGH_RISK_TLDS.has(tld)) {
    riskScore += 22;
    redFlags.push({
      id: 'risky-tld',
      title: `Uncommon high-abuse domain ending (.${tld})`,
      severity: 'medium',
      explanation:
        `The ".${tld}" domain ending is frequently abused in temporary phishing and scam campaigns.`,
    });
  }

  // 7. Homoglyph / typosquat / brand impersonation check
  const normalizedHost = normalizeHomoglyphs(host);
  const normalizedRoot = normalizeHomoglyphs(rootLabel);
  for (const brand of PROTECTED_BRANDS) {
    const exactOfficial =
      rootLabel === brand &&
      (tld === 'com' || tld === 'in' || tld === 'org' || host.endsWith('.co.in') || host.endsWith('.gov.in'));

    if (exactOfficial) continue;

    // Lookalike via homoglyph substitution (e.g., paypa1 -> paypal, rnicrosoft -> microsoft)
    const homoglyphMatch =
      normalizedRoot.includes(brand) && !rootLabel.includes(brand);

    // Lookalike via edit distance (e.g., paypall, googel, microosft)
    const distance = levenshteinDistance(rootLabel, brand);
    const typoMatch =
      rootLabel.length >= 4 &&
      brand.length >= 4 &&
      distance === 1 &&
      rootLabel !== brand;

    // Brand stuffed into hyphenated/unrelated domain or subdomain (e.g., paypal-verify-account.xyz or sbi.login-kyc.top)
    const brandStuffed =
      (rootLabel.includes(brand) && rootLabel !== brand) ||
      (labels.length > 2 &&
        labels.slice(0, -2).some((sub) => normalizeHomoglyphs(sub).includes(brand)) &&
        rootLabel !== brand);

    if (homoglyphMatch || typoMatch) {
      riskScore += 55;
      redFlags.push({
        id: `homoglyph-${brand}`,
        title: `Lookalike domain impersonating "${brand}"`,
        severity: 'high',
        explanation:
          `"${host}" swaps or alters characters to visually imitate ${brand}. This is a classic phishing trick.`,
      });
      break;
    } else if (brandStuffed) {
      riskScore += 45;
      redFlags.push({
        id: `brand-spoof-${brand}`,
        title: `Unofficial website using "${brand}" in its address`,
        severity: 'high',
        explanation:
          `Even though "${brand}" appears in the link, the actual site owner is "${rootLabel}.${tld}", not the official brand.`,
      });
      break;
    }
  }

  // 8. Phishing lures in path/query
  const lureWords = [
    'verify',
    'otp',
    'kyc',
    'login',
    'signin',
    'password',
    'suspended',
    'unlock',
    'refund',
    'claim',
    'wallet',
    'update-bank',
  ];
  const matchedLures = lureWords.filter((w) => fullPath.includes(w) || host.includes(w));
  if (matchedLures.length >= 2) {
    riskScore += 25;
    redFlags.push({
      id: 'lure-keywords',
      title: 'Urgent account or verification words in link',
      severity: 'medium',
      explanation:
        `The address includes high-pressure terms (${matchedLures.slice(0, 3).join(', ')}) commonly used in credential-stealing pages.`,
    });
  } else if (matchedLures.length === 1 && riskScore > 0) {
    riskScore += 12;
  }

  // 9. Excessive subdomains
  if (labels.length >= 5) {
    riskScore += 18;
    redFlags.push({
      id: 'deep-subdomains',
      title: 'Unusually long chain of subdomains',
      severity: 'medium',
      explanation:
        'Attackers stack multiple dots to push the real website name off small phone screens.',
    });
  }

  riskScore = Math.min(100, riskScore);
  const verdict = verdictFromScore(riskScore);
  const confidence =
    verdict === 'Dangerous' ? 94 : verdict === 'Suspicious' ? 81 : 90;

  const summary =
    verdict === 'Dangerous'
      ? `Do not open this link. "${host}" shows strong signs of a phishing or impersonation site.`
      : verdict === 'Suspicious'
        ? `Be cautious with "${host}". It has warning signs that deserve verification before you click.`
        : `No phishing tricks or lookalike patterns were found in "${host}".`;

  const whyItMatters =
    verdict === 'Dangerous'
      ? 'Fake lookalike sites are designed to steal your passwords, OTPs, or banking details the moment you type them.'
      : verdict === 'Suspicious'
        ? 'Shortened or unencrypted links can hide where you are actually being sent.'
        : 'The address uses a normal structure and does not impersonate known brands. Still double-check you expected this link.';

  const nextSteps =
    verdict === 'Dangerous'
      ? [
          'Close the message and do not click the link or enter any personal details.',
          'If you think your bank or service contacted you, open their official app or type their website address yourself.',
          'If you already entered a password or OTP, open the Panic Recovery flow immediately.',
        ]
      : verdict === 'Suspicious'
        ? [
            'Verify who sent this link using a separate, trusted channel (such as calling them back on a saved number).',
            'Never enter an OTP, PIN, or password after clicking an unexpected link.',
          ]
        : [
            'Proceed normally if you recognize the sender.',
            'Check for the padlock icon in your browser before signing in to any account.',
          ];

  return {
    id: createId(isFromQr ? 'QR' : 'URL'),
    timestamp: new Date().toISOString(),
    category: isFromQr ? 'qr' : 'url',
    target: trimmed,
    verdict,
    riskScore,
    confidence,
    summary,
    whyItMatters,
    nextSteps,
    redFlags,
    source: 'on-device',
    status: verdict === 'Dangerous' ? 'Contained' : verdict === 'Suspicious' ? 'Monitoring' : 'Cleared',
    metadata: {
      domain: host,
      protocol: hasExplicitHttp ? 'HTTP (Insecure)' : 'HTTPS',
      tld: `.${tld}`,
      flagCount: redFlags.length,
    },
  };
}

export function analyzeMessage(
  text: string,
  rawHeaders?: string
): ScanResult {
  const content = text.trim();
  const lower = content.toLowerCase();
  const redFlags: RedFlag[] = [];
  let riskScore = 0;

  const rules: Array<{
    id: string;
    regex: RegExp;
    weight: number;
    severity: 'low' | 'medium' | 'high';
    title: string;
    explanation: string;
  }> = [
    {
      id: 'otp-credential',
      regex: /\b(otp|one[- ]time password|cvv|pin|mpin|password|passcode|seed phrase|recovery phrase)\b/i,
      weight: 38,
      severity: 'high',
      title: 'Requests a secret code (OTP, PIN, or password)',
      explanation:
        'Real banks, delivery companies, and government officers will NEVER ask you to share an OTP, PIN, CVV, or password.',
    },
    {
      id: 'urgency-pressure',
      regex: /\b(urgent|immediately|within \d+ (hours?|mins?|minutes?)|account (will be )?(blocked|suspended|frozen|closed)|last warning|final notice|action required|expires today)\b/i,
      weight: 26,
      severity: 'medium',
      title: 'Creates artificial panic or time pressure',
      explanation:
        'Scammers rush you with deadlines or threats of account closure so you act before thinking or asking family.',
    },
    {
      id: 'impersonation',
      regex: /\b(kyc|pan card|aadhaar|income tax|customs|fedex|dhl|india post|police|cbi|cyber cell|digital arrest|rbi|sbi|hdfc|icici|electricity bill|power disconnect)\b/i,
      weight: 25,
      severity: 'medium',
      title: 'Claims to be a bank, utility, courier, or government authority',
      explanation:
        'Impersonating trusted institutions is the #1 way scammers gain compliance.',
    },
    {
      id: 'payment-giftcard',
      regex: /\b(gift card|google play card|itunes card|steam card|wire transfer|crypto|bitcoin|usdt|upi collect|approve collect|processing fee|customs duty|pay fine|refund link)\b/i,
      weight: 36,
      severity: 'high',
      title: 'Demands unusual payment or "refund" approval',
      explanation:
        'You never need to pay a fee, buy a gift card, or approve a UPI collect request to receive money or resolve a legal notice.',
    },
    {
      id: 'remote-access',
      regex: /\b(anydesk|teamviewer|quicksupport|rustdesk|screen share|download app to verify)\b/i,
      weight: 45,
      severity: 'high',
      title: 'Asks you to install a remote screen-control app',
      explanation:
        'Apps like AnyDesk or TeamViewer give a stranger complete control over your computer or phone, including banking apps.',
    },
    {
      id: 'too-good-prize',
      regex: /\b(you('ve| have)? won|lottery|jackpot|lucky winner|unclaimed prize|guaranteed return|double your money|part[- ]time job.*\d{3,})\b/i,
      weight: 30,
      severity: 'medium',
      title: 'Unrealistic prize, lottery, or easy-money promise',
      explanation:
        'Unsolicited prizes and high-paying "like/review" task offers are classic advance-fee scam setups.',
    },
  ];

  for (const rule of rules) {
    if (rule.regex.test(content)) {
      riskScore += rule.weight;
      redFlags.push({
        id: rule.id,
        title: rule.title,
        severity: rule.severity,
        explanation: rule.explanation,
      });
    }
  }

  // Extract embedded URLs and cross-check them
  const urlMatches = content.match(/(?:https?:\/\/|www\.)[^\s<>"']+/gi) || [];
  let embeddedDangerousUrl = false;
  for (const rawUrl of urlMatches.slice(0, 3)) {
    const urlRes = analyzeUrl(rawUrl);
    if (urlRes.verdict === 'Dangerous') {
      embeddedDangerousUrl = true;
      riskScore += 40;
      redFlags.push({
        id: 'embedded-dangerous-url',
        title: `Dangerous link embedded (${rawUrl.slice(0, 42)})`,
        severity: 'high',
        explanation: urlRes.summary,
      });
    } else if (urlRes.verdict === 'Suspicious') {
      riskScore += 18;
      redFlags.push({
        id: 'embedded-suspicious-url',
        title: `Suspicious link embedded (${rawUrl.slice(0, 42)})`,
        severity: 'medium',
        explanation: urlRes.summary,
      });
    }
  }

  // Email header analysis (SPF / DKIM / DMARC / Reply-To mismatch)
  let headerChecked = false;
  if (rawHeaders && rawHeaders.trim().length > 0) {
    headerChecked = true;
    const h = rawHeaders;
    if (/spf=(fail|softfail|temperror)/i.test(h)) {
      riskScore += 32;
      redFlags.push({
        id: 'spf-fail',
        title: 'Email authentication failed (SPF Fail)',
        severity: 'high',
        explanation:
          'The server that sent this email is not authorized to send mail on behalf of the claimed domain.',
      });
    }
    if (/dkim=(fail|neutral|none)/i.test(h)) {
      riskScore += 22;
      redFlags.push({
        id: 'dkim-fail',
        title: 'Email digital signature missing or invalid (DKIM)',
        severity: 'medium',
        explanation:
          'The email could not be cryptographically verified as authentic from the sender.',
      });
    }
    if (/dmarc=(fail|quarantine|reject)/i.test(h)) {
      riskScore += 32;
      redFlags.push({
        id: 'dmarc-fail',
        title: 'Domain protection check failed (DMARC Fail)',
        severity: 'high',
        explanation:
          'The sender domain explicitly marks this message as unauthenticated or spoofed.',
      });
    }

    const fromMatch = h.match(/^From:.*@([a-z0-9.-]+)/im);
    const replyToMatch = h.match(/^Reply-To:.*@([a-z0-9.-]+)/im);
    if (
      fromMatch &&
      replyToMatch &&
      fromMatch[1].toLowerCase() !== replyToMatch[1].toLowerCase()
    ) {
      riskScore += 28;
      redFlags.push({
        id: 'reply-to-mismatch',
        title: 'Reply-To address goes to a different domain',
        severity: 'high',
        explanation: `The email appears to come from "${fromMatch[1]}", but any reply goes to "${replyToMatch[1]}".`,
      });
    }
  }

  // Escalate if multiple medium flags combine (e.g. urgency + bank impersonation)
  if (redFlags.length >= 3 && riskScore < 65) {
    riskScore = 68;
  }

  // Mild heuristic for benign conversational text
  if (lower.length < 4 && !headerChecked) {
    riskScore = 0;
  }

  riskScore = Math.min(100, riskScore);
  const verdict = verdictFromScore(riskScore);
  const confidence =
    verdict === 'Dangerous' ? 93 : verdict === 'Suspicious' ? 79 : 88;

  const summary =
    verdict === 'Dangerous'
      ? 'High-confidence scam or phishing message detected. Do not reply, pay, or click links.'
      : verdict === 'Suspicious'
        ? 'This message contains warning signs often seen in scams. Pause and verify independently.'
        : 'No common scam patterns, pressure tactics, or spoofing markers were detected.';

  const whyItMatters =
    verdict === 'Dangerous'
      ? embeddedDangerousUrl
        ? 'This message combines psychological pressure with a dangerous link designed to steal credentials or money.'
        : 'The wording matches known social-engineering scripts used to trick people into handing over money, OTPs, or device access.'
      : verdict === 'Suspicious'
        ? 'Scammers often start with a polite or slightly urgent message before asking for money or codes.'
        : 'The text reads like normal communication. Always remain careful if someone later asks for money or codes.';

  const nextSteps =
    verdict === 'Dangerous'
      ? [
          'Do not click any links, scan QR codes, or call phone numbers listed inside this message.',
          'Block and report the sender inside WhatsApp, SMS, or your email app.',
          'If you are unsure whether it is real, ask a trusted family member or call the official number on the back of your bank card.',
        ]
      : verdict === 'Suspicious'
        ? [
            'Verify the request by contacting the person or company through an official number you already know.',
            'Never share an OTP or approve a payment request to "receive" money.',
          ]
        : [
            'No immediate threat found. Stay cautious if follow-up messages ask for personal codes or transfers.',
          ];

  return {
    id: createId(headerChecked ? 'EML' : 'MSG'),
    timestamp: new Date().toISOString(),
    category: headerChecked ? 'email' : 'message',
    target: content.slice(0, 72) + (content.length > 72 ? '…' : ''),
    verdict,
    riskScore,
    confidence,
    summary,
    whyItMatters,
    nextSteps,
    redFlags,
    source: 'on-device',
    status: verdict === 'Dangerous' ? 'Contained' : verdict === 'Suspicious' ? 'Monitoring' : 'Cleared',
    metadata: {
      linksFound: urlMatches.length,
      headersAnalyzed: headerChecked,
      redFlagCount: redFlags.length,
    },
  };
}

export function calculateShannonEntropy(text: string): number {
  if (!text.length) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = text.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function analyzeFileContent(
  fileName: string,
  contentText: string,
  sizeBytes: number
): ScanResult {
  const redFlags: RedFlag[] = [];
  let riskScore = 0;
  const lowerName = fileName.toLowerCase().trim();
  const parts = lowerName.split('.');
  const ext = parts.length > 1 ? parts[parts.length - 1] : '';
  const prevExt = parts.length > 2 ? parts[parts.length - 2] : '';

  // 1. EICAR harmless standard antivirus test signature
  const isEicar = contentText.includes(EICAR_TEST_STRING);
  if (isEicar) {
    riskScore = 98;
    redFlags.push({
      id: 'eicar-signature',
      title: 'Standard EICAR antivirus test signature detected',
      severity: 'high',
      explanation:
        'This file contains the harmless industry-standard EICAR test string used to verify that malware detection and quarantine work properly.',
    });
  }

  // 2. Double extension masquerading (e.g. Invoice_2026.pdf.exe)
  if (
    parts.length >= 3 &&
    SAFE_DOCUMENT_EXTENSIONS.has(prevExt) &&
    RISKY_FILE_EXTENSIONS.has(ext)
  ) {
    riskScore += 65;
    redFlags.push({
      id: 'double-extension',
      title: `Disguised double file extension (.${prevExt}.${ext})`,
      severity: 'high',
      explanation:
        `This file pretends to be a harmless ".${prevExt}" document, but it is actually an executable ".${ext}" program.`,
    });
  } else if (RISKY_FILE_EXTENSIONS.has(ext)) {
    riskScore += 35;
    redFlags.push({
      id: 'risky-extension',
      title: `High-risk runnable file type (.${ext})`,
      severity: 'medium',
      explanation:
        `Files ending in ".${ext}" can run code or macros on your computer. Only open them if you completely trust where they came from.`,
    });
  }

  // 3. Static YARA-style heuristic rules (defensive detection patterns)
  const yaraRules: Array<{
    id: string;
    pattern: RegExp;
    weight: number;
    title: string;
    explanation: string;
  }> = [
    {
      id: 'yara-encoded-powershell',
      pattern: /(powershell(\.exe)?\s+.*(-enc|-encodedcommand|bypass|hidden|iex|invoke-expression))/i,
      weight: 55,
      title: 'Hidden or encoded PowerShell script command',
      explanation:
        'This file tries to run obscured system commands silently in the background — a technique heavily used by malware.',
    },
    {
      id: 'yara-office-macro',
      pattern: /(Sub\s+AutoOpen|Document_Open|Workbook_Open|CreateObject\s*\(\s*["']WScript\.Shell)/i,
      weight: 50,
      title: 'Auto-running Office macro script detected',
      explanation:
        'Contains macro code designed to execute automatically as soon as a document is opened.',
    },
    {
      id: 'yara-shadow-delete',
      pattern: /(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit.*recoveryenabled\s+no)/i,
      weight: 65,
      title: 'Attempts to erase Windows recovery backups',
      explanation:
        'Matches known ransomware behavior that deletes system restore points before locking files.',
    },
    {
      id: 'yara-ransom-note',
      pattern: /(your files have been encrypted|decrypt your files|send bitcoin|onion.*decryptor)/i,
      weight: 55,
      title: 'Ransom-note language detected',
      explanation:
        'File contents match phrasing commonly dropped by ransomware attacks.',
    },
  ];

  for (const rule of yaraRules) {
    if (rule.pattern.test(contentText)) {
      riskScore += rule.weight;
      redFlags.push({
        id: rule.id,
        title: rule.title,
        severity: 'high',
        explanation: rule.explanation,
      });
    }
  }

  // 4. Magic header mismatch (e.g. Windows MZ executable renamed to .pdf or .jpg)
  if (
    (ext === 'pdf' && contentText.startsWith('MZ')) ||
    (ext === 'jpg' && contentText.startsWith('MZ')) ||
    (ext === 'png' && contentText.startsWith('MZ'))
  ) {
    riskScore += 60;
    redFlags.push({
      id: 'magic-mismatch',
      title: 'File content does not match its extension',
      severity: 'high',
      explanation: `Named as a ".${ext}" file, but its internal header ("MZ") belongs to a Windows executable program.`,
    });
  }

  const entropy = calculateShannonEntropy(contentText.slice(0, 8192));
  if (entropy > 6.8 && sizeBytes > 512 && RISKY_FILE_EXTENSIONS.has(ext)) {
    riskScore += 18;
    redFlags.push({
      id: 'high-entropy',
      title: `High file entropy (${entropy} bits/char)`,
      severity: 'medium',
      explanation:
        'Packed or heavily obfuscated code often looks statistically random to hide from basic antivirus checks.',
    });
  }

  riskScore = Math.min(100, riskScore);
  const verdict = verdictFromScore(riskScore);
  const confidence = isEicar
    ? 99
    : verdict === 'Dangerous'
      ? 92
      : verdict === 'Suspicious'
        ? 78
        : 91;

  return {
    id: createId('FIL'),
    timestamp: new Date().toISOString(),
    category: 'file',
    target: fileName,
    verdict,
    riskScore,
    confidence,
    summary: isEicar
      ? 'Harmless EICAR test threat detected! Your scanner and quarantine pipeline are working as expected.'
      : verdict === 'Dangerous'
        ? `Do not open "${fileName}". Static inspection found high-risk malware indicators.`
        : verdict === 'Suspicious'
          ? `"${fileName}" is a file type that can run code. Only open it if you directly expected it.`
          : `"${fileName}" passed local signature, extension, and script inspection.`,
    whyItMatters:
      verdict === 'Dangerous'
        ? 'Opening disguised executables or auto-run scripts can let attackers steal files or lock your computer.'
        : verdict === 'Suspicious'
          ? 'Runnable files and macro documents require extra caution compared to plain images or PDFs.'
          : 'No known malicious signatures, disguised extensions, or embedded scripts were found on-device.',
    nextSteps:
      verdict === 'Dangerous'
        ? [
            'Move this file to Quarantine so it cannot be opened accidentally.',
            'Delete the email or chat message where this file arrived.',
          ]
        : verdict === 'Suspicious'
          ? [
              'Confirm with the sender that they intentionally sent this exact file.',
              'If you did not expect a runnable file, quarantine or delete it.',
            ]
          : [
              'Safe to keep. Keep automatic backups enabled for important documents.',
            ],
    redFlags,
    source: 'on-device',
    status: verdict === 'Dangerous' ? 'Contained' : verdict === 'Suspicious' ? 'Monitoring' : 'Cleared',
    metadata: {
      sizeBytes,
      extension: ext ? `.${ext}` : 'none',
      entropy,
      isEicar,
    },
  };
}

export function evaluateRansomwareBurst(
  events: RansomwareBehaviorEvent[]
): ScanResult & { shouldAutoSuspend: boolean; offendingProcess: string | null } {
  const redFlags: RedFlag[] = [];
  let riskScore = 0;
  let offendingProcess: string | null = null;

  const canaryTouched = events.find((e) => e.isCanary);
  if (canaryTouched) {
    riskScore += 60;
    offendingProcess = canaryTouched.processName;
    redFlags.push({
      id: 'canary-tripwire',
      title: `Honeypot canary file touched (${canaryTouched.filePath})`,
      severity: 'high',
      explanation:
        `A hidden decoy file placed inside your protected folder was modified by "${canaryTouched.processName}". Normal apps never touch canary files.`,
    });
  }

  const highEntropyWrites = events.filter(
    (e) => e.operation === 'write_high_entropy' || (e.entropy !== undefined && e.entropy >= 7.2)
  );
  if (highEntropyWrites.length >= 3) {
    riskScore += 40;
    offendingProcess = offendingProcess || highEntropyWrites[0].processName;
    redFlags.push({
      id: 'high-entropy-burst',
      title: `Rapid encrypted writes across ${highEntropyWrites.length} files`,
      severity: 'high',
      explanation:
        'Multiple files were rewritten with high-entropy (encrypted-looking) data within seconds.',
    });
  }

  const massRenames = events.filter((e) => e.operation === 'rename');
  if (massRenames.length >= 3) {
    riskScore += 30;
    offendingProcess = offendingProcess || massRenames[0].processName;
    redFlags.push({
      id: 'mass-rename',
      title: `Mass file renaming burst (${massRenames.length} files)`,
      severity: 'high',
      explanation:
        'Rapidly renaming documents to unfamiliar extensions is a primary signature of active ransomware.',
    });
  }

  const shadowDelete = events.find(
    (e) =>
      e.operation === 'command' &&
      e.commandLine &&
      /(vssadmin|wbadmin|shadowcopy)/i.test(e.commandLine)
  );
  if (shadowDelete) {
    riskScore += 55;
    offendingProcess = offendingProcess || shadowDelete.processName;
    redFlags.push({
      id: 'shadow-copy-tamper',
      title: 'Attempted deletion of system recovery backups',
      severity: 'high',
      explanation: `Process "${shadowDelete.processName}" attempted "${shadowDelete.commandLine}" to prevent file recovery.`,
    });
  }

  riskScore = Math.min(100, riskScore);
  const verdict = verdictFromScore(riskScore);
  const shouldAutoSuspend = verdict === 'Dangerous';

  return {
    id: createId('RNW'),
    timestamp: new Date().toISOString(),
    category: 'ransomware',
    target: offendingProcess
      ? `${offendingProcess} (Sandbox Guard)`
      : 'Protected Folder Monitor',
    verdict,
    riskScore,
    confidence: shouldAutoSuspend ? 97 : 85,
    shouldAutoSuspend,
    offendingProcess,
    summary: shouldAutoSuspend
      ? `Ransomware-like behavior blocked! "${offendingProcess}" was auto-suspended before leaving the sandbox.`
      : 'No mass encryption or unauthorized folder modifications detected.',
    whyItMatters: shouldAutoSuspend
      ? 'Catching rapid encryption and canary tripwires in the first second stops ransomware from locking your photos and documents.'
      : 'Controlled Folder Access and canary tripwires are actively watching your protected directories.',
    nextSteps: shouldAutoSuspend
      ? [
          'Keep the suspicious process suspended and do not re-enable it.',
          'Restore affected files from your versioned local backup snapshot.',
          'Run a full recovery check if this happened outside a test simulation.',
        ]
      : ['Keep an external drive or encrypted backup connected weekly.'],
    redFlags,
    source: 'on-device',
    status: shouldAutoSuspend ? 'Contained' : 'Cleared',
  };
}

const KNOWN_DEMO_SCAM_NUMBERS: Record<string, { label: string; reports: number }> = {
  '+911409822104': { label: 'Fake KYC / Bank Freeze Impersonator', reports: 142 },
  '+918800192411': { label: 'Customs / FedEx Parcel Scam', reports: 89 },
  '+18005550199': { label: 'Fake Tech Support / AnyDesk Scam', reports: 214 },
  '+442079460912': { label: 'Tax Authority Arrest Threat Scam', reports: 67 },
};

export function analyzeScamCall(
  transcript: string,
  phoneNumber?: string
): ScanResult {
  const cleanedPhone = (phoneNumber || '').replace(/[\s()-]/g, '');
  const base = analyzeMessage(transcript);
  const redFlags = [...base.redFlags];
  let riskScore = base.riskScore;

  const matchedNumber = cleanedPhone ? KNOWN_DEMO_SCAM_NUMBERS[cleanedPhone] : undefined;
  if (matchedNumber) {
    riskScore += 55;
    redFlags.unshift({
      id: 'community-scam-number',
      title: `Reported scam number (${matchedNumber.reports} community reports)`,
      severity: 'high',
      explanation: `This caller ID has been reported as: ${matchedNumber.label}.`,
    });
  }

  if (/\b(don't tell anyone|stay on the line|skype|video call.*police|warrant|money laundering|drugs in parcel|arrested)\b/i.test(transcript)) {
    riskScore += 45;
    redFlags.push({
      id: 'digital-arrest-isolation',
      title: 'Isolation or "Digital Arrest" coercion tactic',
      severity: 'high',
      explanation:
        'Real police and courts NEVER conduct "digital arrests" over WhatsApp/Skype or demand money transfers to clear your name.',
    });
  }

  if (/\b(mom|dad|grandma|grandpa|bail|accident|hospital|send money urgently|lost my phone)\b/i.test(transcript)) {
    riskScore += 32;
    redFlags.push({
      id: 'voice-clone-family',
      title: 'Possible AI voice-clone / family emergency scam',
      severity: 'high',
      explanation:
        'Scammers can clone a relative’s voice from short social-media clips. Hang up and ask for your Family Safe Word on their real number.',
    });
  }

  riskScore = Math.min(100, riskScore);
  const verdict = verdictFromScore(riskScore);

  return {
    ...base,
    id: createId('CAL'),
    category: 'call',
    target: phoneNumber?.trim()
      ? `${phoneNumber.trim()} · ${transcript.slice(0, 42)}`
      : transcript.slice(0, 64),
    verdict,
    riskScore,
    confidence: verdict === 'Dangerous' ? 94 : verdict === 'Suspicious' ? 80 : 86,
    summary:
      verdict === 'Dangerous'
        ? 'This call matches a known phone scam script. Hang up immediately — do not transfer money or share codes.'
        : verdict === 'Suspicious'
          ? 'This call has pressure or impersonation signs. Hang up and verify independently.'
          : 'No common phone scam scripts detected in what you described.',
    nextSteps:
      verdict === 'Dangerous'
        ? [
            'Hang up right away. Real officers and banks will never forbid you from hanging up or calling family.',
            'If they claimed to be a family member, call that relative on their saved number and ask for your Family Safe Word.',
            'Block the number and report it on Chakshu (sancharsaathi.gov.in) or call 1930 if money was sent.',
          ]
        : base.nextSteps,
    redFlags,
    status: verdict === 'Dangerous' ? 'Contained' : verdict === 'Suspicious' ? 'Monitoring' : 'Cleared',
  };
}

export function computeSecurityScore(checks: DeviceHealthCheck[]): {
  score: number;
  grade: 'Strong' | 'Fair' | 'Needs Attention';
  passingCount: number;
  prioritizedFixes: DeviceHealthCheck[];
} {
  const totalWeight = checks.reduce((sum, c) => sum + c.weight, 0);
  if (totalWeight === 0) {
    return { score: 100, grade: 'Strong', passingCount: 0, prioritizedFixes: [] };
  }
  const earned = checks.reduce((sum, c) => {
    if (c.status === 'pass') return sum + c.weight;
    if (c.status === 'warn') return sum + c.weight * 0.5;
    return sum;
  }, 0);
  const score = Math.round((earned / totalWeight) * 100);
  const grade =
    score >= 80 ? 'Strong' : score >= 55 ? 'Fair' : 'Needs Attention';
  const passingCount = checks.filter((c) => c.status === 'pass').length;
  const prioritizedFixes = checks
    .filter((c) => c.status !== 'pass')
    .sort((a, b) => {
      const sevRank = (s: DeviceHealthCheck['status']) => (s === 'fail' ? 2 : 1);
      return sevRank(b.status) - sevRank(a.status) || b.weight - a.weight;
    });

  return { score, grade, passingCount, prioritizedFixes };
}

export function splitSha1ForKAnonymity(sha1Hex: string): {
  prefix: string;
  suffix: string;
} {
  const clean = sha1Hex.trim().toUpperCase();
  if (!/^[0-9A-F]{40}$/.test(clean)) {
    throw new Error('Expected a valid 40-character hexadecimal SHA-1 hash.');
  }
  return {
    prefix: clean.slice(0, 5),
    suffix: clean.slice(5),
  };
}

export function evaluatePasswordStrength(password: string): {
  score: number;
  label: 'Weak' | 'Fair' | 'Strong';
  tips: string[];
} {
  const tips: string[] = [];
  let score = 0;
  if (password.length >= 12) score += 35;
  else if (password.length >= 8) score += 18;
  else tips.push('Use at least 12 characters (a 4-word passphrase is easiest to remember).');

  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 20;
  else tips.push('Mix uppercase and lowercase letters.');

  if (/\d/.test(password)) score += 15;
  else tips.push('Add at least one number.');

  if (/[^A-Za-z0-9]/.test(password)) score += 20;
  else tips.push('Add a symbol like !, #, or -.');

  if (!/(password|123456|qwerty|admin|welcome|india123)/i.test(password)) {
    score += 10;
  } else {
    score = Math.min(score, 25);
    tips.unshift('Avoid common words or keyboard patterns that attackers guess first.');
  }

  score = Math.min(100, score);
  const label = score >= 80 ? 'Strong' : score >= 45 ? 'Fair' : 'Weak';
  return { score, label, tips };
}
