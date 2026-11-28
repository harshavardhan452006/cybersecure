import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EICAR_TEST_STRING,
  analyzeFileContent,
  analyzeMessage,
  analyzeScamCall,
  analyzeUrl,
  computeSecurityScore,
  evaluatePasswordStrength,
  evaluateRansomwareBurst,
  splitSha1ForKAnonymity,
} from './scanners';

test('URL scanner flags homoglyph lookalike paypa1 domain as Dangerous', () => {
  const result = analyzeUrl('http://paypa1-security-alert.xyz/verify-otp');
  assert.equal(result.verdict, 'Dangerous');
  assert.ok(result.riskScore >= 60);
  assert.ok(result.redFlags.some((f) => f.id.includes('homoglyph') || f.id.includes('brand-spoof')));
});

test('URL scanner flags shortened link as Suspicious', () => {
  const result = analyzeUrl('https://bit.ly/3xFakeOffer');
  assert.equal(result.verdict, 'Suspicious');
  assert.ok(result.redFlags.some((f) => f.id === 'shortener'));
});

test('URL scanner marks official trusted domain as Safe', () => {
  const result = analyzeUrl('https://www.google.com/search?q=weather');
  assert.equal(result.verdict, 'Safe');
  assert.equal(result.riskScore, 0);
});

test('Message scanner catches urgency, OTP request, and bank impersonation', () => {
  const result = analyzeMessage(
    'URGENT: Your SBI KYC is expired! Account will be blocked within 2 hours. Share OTP immediately at http://sbi-kyc-update.xyz/login'
  );
  assert.equal(result.verdict, 'Dangerous');
  assert.ok(result.redFlags.some((f) => f.id === 'otp-credential'));
  assert.ok(result.redFlags.some((f) => f.id === 'urgency-pressure'));
});

test('Message scanner detects SPF/DMARC failure and Reply-To mismatch in email headers', () => {
  const headers = [
    'From: "HDFC Security" <alerts@hdfcbank.com>',
    'Reply-To: <collect-kyc@fastmail-drop.xyz>',
    'Authentication-Results: mx.mail.local; spf=fail; dkim=fail; dmarc=fail',
  ].join('\n');

  const result = analyzeMessage('Please review your attached statement.', headers);
  assert.equal(result.category, 'email');
  assert.equal(result.verdict, 'Dangerous');
  assert.ok(result.redFlags.some((f) => f.id === 'spf-fail'));
  assert.ok(result.redFlags.some((f) => f.id === 'reply-to-mismatch'));
});

test('Message scanner marks normal personal message as Safe', () => {
  const result = analyzeMessage('Hey! Are we still meeting for dinner at 7 PM tonight?');
  assert.equal(result.verdict, 'Safe');
  assert.equal(result.redFlags.length, 0);
});

test('File scanner detects harmless EICAR test signature as Dangerous', () => {
  const result = analyzeFileContent('eicar_test.txt', EICAR_TEST_STRING, EICAR_TEST_STRING.length);
  assert.equal(result.verdict, 'Dangerous');
  assert.ok(result.redFlags.some((f) => f.id === 'eicar-signature'));
  assert.equal(result.metadata?.isEicar, true);
});

test('File scanner detects double extension and encoded PowerShell', () => {
  const result = analyzeFileContent(
    'Tax_Invoice_2026.pdf.exe',
    'powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA',
    4096
  );
  assert.equal(result.verdict, 'Dangerous');
  assert.ok(result.redFlags.some((f) => f.id === 'double-extension'));
  assert.ok(result.redFlags.some((f) => f.id === 'yara-encoded-powershell'));
});

test('Ransomware behavioral detector catches canary touch and rapid high-entropy burst', () => {
  const result = evaluateRansomwareBurst([
    {
      filePath: 'Sandbox/00_canary_budget.docx',
      operation: 'modify',
      processName: 'sim_locker_harmless.exe',
      isCanary: true,
    },
    {
      filePath: 'Sandbox/photo1.jpg.locked',
      operation: 'write_high_entropy',
      entropy: 7.92,
      processName: 'sim_locker_harmless.exe',
    },
    {
      filePath: 'Sandbox/photo2.jpg.locked',
      operation: 'write_high_entropy',
      entropy: 7.95,
      processName: 'sim_locker_harmless.exe',
    },
    {
      filePath: 'Sandbox/photo3.jpg.locked',
      operation: 'write_high_entropy',
      entropy: 7.91,
      processName: 'sim_locker_harmless.exe',
    },
  ]);

  assert.equal(result.verdict, 'Dangerous');
  assert.equal(result.shouldAutoSuspend, true);
  assert.equal(result.offendingProcess, 'sim_locker_harmless.exe');
});

test('Scam call analyzer flags Digital Arrest and community-reported scam number', () => {
  const result = analyzeScamCall(
    'Caller claimed to be CBI police saying drugs in parcel and put me under digital arrest on Skype video call.',
    '+91 8800-192411'
  );
  assert.equal(result.verdict, 'Dangerous');
  assert.ok(result.redFlags.some((f) => f.id === 'digital-arrest-isolation'));
  assert.ok(result.redFlags.some((f) => f.id === 'community-scam-number'));
});

test('Security score engine computes weighted score and prioritizes failing checks', () => {
  const summary = computeSecurityScore([
    {
      id: '1',
      title: 'Firewall',
      category: 'Firewall',
      status: 'pass',
      weight: 30,
      plainExplanation: 'Active',
      fixAction: 'None',
    },
    {
      id: '2',
      title: 'OS Updates',
      category: 'Updates',
      status: 'warn',
      weight: 20,
      plainExplanation: '1 update pending',
      fixAction: 'Install update',
    },
    {
      id: '3',
      title: 'Disk Encryption',
      category: 'Encryption',
      status: 'fail',
      weight: 50,
      plainExplanation: 'Off',
      fixAction: 'Turn on BitLocker',
    },
  ]);

  assert.equal(summary.score, 40);
  assert.equal(summary.grade, 'Needs Attention');
  assert.equal(summary.prioritizedFixes[0].id, '3');
});

test('k-Anonymity SHA-1 splitter sends only 5-char prefix and password audit rejects weak passwords', () => {
  const sampleSha1 = '5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8';
  const split = splitSha1ForKAnonymity(sampleSha1);
  assert.equal(split.prefix, '5BAA6');
  assert.equal(split.suffix.length, 35);

  const weak = evaluatePasswordStrength('password123');
  assert.equal(weak.label, 'Weak');

  const strong = evaluatePasswordStrength('Cedar!River#842-Lantern');
  assert.equal(strong.label, 'Strong');
});
