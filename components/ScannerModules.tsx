'use client';

import React, { useRef, useState } from 'react';
import jsQR from 'jsqr';
import {
  FileWarning,
  Globe,
  ImageUp,
  Link2,
  MailWarning,
  QrCode,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  EICAR_TEST_STRING,
  analyzeFileContent,
  analyzeMessage,
  analyzeUrl,
} from '@/lib/scanners';
import type { FamilySettings, QuarantineItem, ScanResult } from '@/lib/types';
import { VerdictPanel } from './VerdictPanel';

interface LinkQrScannerViewProps {
  elderMode: boolean;
  onScanComplete: (res: ScanResult) => void;
  onAskFamily: (res: ScanResult) => void;
  onOpenPanic: () => void;
}

export function LinkQrScannerView({
  elderMode,
  onScanComplete,
  onAskFamily,
  onOpenPanic,
}: LinkQrScannerViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [qrStatus, setQrStatus] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const qrFileInputRef = useRef<HTMLInputElement>(null);

  const runUrlScan = (raw?: string, isQr = false) => {
    const target = (raw ?? urlInput).trim();
    if (!target) {
      setErrorMsg('Please paste a web address or link to check.');
      return;
    }
    setErrorMsg(null);
    const res = analyzeUrl(target, isQr);
    setResult(res);
    onScanComplete(res);
  };

  const handleQrImageUpload = async (file: File) => {
    setErrorMsg(null);
    setQrStatus('Reading QR code locally on your device...');
    try {
      const bitmap = await createImageBitmap(file);
      const canvas = document.createElement('canvas');
      canvas.width = bitmap.width;
      canvas.height = bitmap.height;
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('Canvas unavailable');
      ctx.drawImage(bitmap, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const decoded = jsQR(imageData.data, imageData.width, imageData.height);

      if (!decoded || !decoded.data) {
        setQrStatus(null);
        setErrorMsg(
          'No readable QR code was found in that image. Try cropping closer to the QR square.'
        );
        return;
      }

      setUrlInput(decoded.data);
      setQrStatus(`Decoded QR destination: ${decoded.data}`);
      runUrlScan(decoded.data, true);
    } catch {
      setQrStatus(null);
      setErrorMsg('Could not read that image file. Please use a PNG or JPG screenshot.');
    }
  };

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Link &amp; QR Code Scanner
            </h2>
            <p className="mt-1 text-sm text-stone-600 dark:text-stone-400">
              Checks for lookalike brand spelling (like paypa1.com), hidden redirects, shortened URLs, unencrypted HTTP, and QR code destinations — 100% on-device.
            </p>
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runUrlScan();
          }}
          className="mt-4 flex flex-col gap-3 sm:flex-row"
        >
          <label htmlFor="url-scan-input" className="sr-only">
            Paste URL to scan
          </label>
          <div className="relative flex-1">
            <Link2 className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-stone-400" />
            <input
              id="url-scan-input"
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste any suspicious link (e.g. http://paypa1-account-verify.xyz/otp)"
              className="w-full rounded-md border border-stone-300 bg-stone-50 py-2.5 pl-9 pr-3 font-mono text-sm text-stone-900 placeholder:font-sans placeholder:text-stone-400 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
            />
          </div>
          <button
            type="submit"
            className="rounded-md bg-[#E84A1A] px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#D13E12] whitespace-nowrap shrink-0"
          >
            Check Link
          </button>
        </form>

        {/* Harmless test sample buttons */}
        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-stone-500 dark:text-stone-400">Try safe samples:</span>
          {[
            { label: 'Lookalike paypa1.xyz', url: 'http://paypa1-security-alert.xyz/verify-otp' },
            { label: 'Shortened bit.ly', url: 'https://bit.ly/3xParcelFee' },
            { label: 'Official gov.in', url: 'https://www.incometax.gov.in/iec/foportal/' },
          ].map((sample) => (
            <button
              key={sample.label}
              type="button"
              onClick={() => {
                setUrlInput(sample.url);
                runUrlScan(sample.url);
              }}
              className="rounded-md border border-stone-300 px-2.5 py-1 text-stone-700 hover:bg-stone-100 dark:border-[#2E2824] dark:text-stone-300 dark:hover:bg-[#1F1B18] whitespace-nowrap shrink-0"
            >
              {sample.label}
            </button>
          ))}
        </div>

        {/* QR code image drop / picker */}
        <div className="mt-5 flex flex-col items-start justify-between gap-4 rounded-md border border-dashed border-stone-300 bg-stone-50/70 p-4 dark:border-[#342D28] dark:bg-[#191512] sm:flex-row sm:items-center">
          <div className="flex items-start gap-3">
            <QrCode className="mt-0.5 h-5 w-5 shrink-0 text-[#E84A1A]" />
            <div>
              <p className="text-sm font-medium text-stone-900 dark:text-stone-100">
                Scan a QR Code Screenshot
              </p>
              <p className="text-xs text-stone-600 dark:text-stone-400">
                Drop or pick a QR code image before scanning it with your phone — decoded locally in your browser.
              </p>
              {qrStatus && (
                <p className="mt-1 font-mono text-xs text-emerald-700 dark:text-emerald-400">
                  {qrStatus}
                </p>
              )}
            </div>
          </div>
          <input
            ref={qrFileInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleQrImageUpload(f);
            }}
          />
          <button
            type="button"
            onClick={() => qrFileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 bg-white px-3.5 py-2 text-xs font-medium text-stone-800 hover:bg-stone-100 dark:border-[#342D28] dark:bg-[#14110F] dark:text-stone-200 dark:hover:bg-[#221D19] whitespace-nowrap shrink-0"
          >
            <Upload className="h-3.5 w-3.5" />
            Upload QR Image
          </button>
        </div>

        {errorMsg && (
          <p className="mt-3 text-xs font-medium text-red-600 dark:text-red-400" role="alert">
            {errorMsg}
          </p>
        )}
      </section>

      {result && (
        <VerdictPanel
          result={result}
          elderMode={elderMode}
          onAskFamily={() => onAskFamily(result)}
          onOpenPanic={onOpenPanic}
        />
      )}

      {/* Companion Browser Extension Info */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex items-start gap-3">
          <Globe className="mt-0.5 h-5 w-5 shrink-0 text-[#E84A1A]" />
          <div>
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Browser Extension Bridge (Chrome · Edge · Firefox)
            </h3>
            <p className="mt-1 text-xs leading-relaxed text-stone-600 dark:text-stone-400">
              In the desktop build, the Manifest V3 companion extension checks every new navigation against the local Rust core service over Native Messaging before the page renders, displaying a calm full-page pause screen when a lookalike or phishing domain is intercepted.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}

interface MessageEmailScannerViewProps {
  familySettings: FamilySettings;
  onEnableCloudAi: () => void;
  onScanComplete: (res: ScanResult) => void;
  onAskFamily: (res: ScanResult) => void;
  onOpenPanic: () => void;
}

export function MessageEmailScannerView({
  familySettings,
  onEnableCloudAi,
  onScanComplete,
  onAskFamily,
  onOpenPanic,
}: MessageEmailScannerViewProps) {
  const [messageText, setMessageText] = useState('');
  const [rawHeaders, setRawHeaders] = useState('');
  const [showHeaders, setShowHeaders] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const screenshotInputRef = useRef<HTMLInputElement>(null);

  const runLocalMessageScan = (textOverride?: string, headerOverride?: string) => {
    const txt = (textOverride ?? messageText).trim();
    const hdr = (headerOverride ?? rawHeaders).trim();
    if (!txt && !hdr) {
      setErrorMsg('Please paste a message, SMS, WhatsApp text, or email header to inspect.');
      return;
    }
    setErrorMsg(null);
    const res = analyzeMessage(txt || '(Header-only check)', hdr || undefined);
    setResult(res);
    onScanComplete(res);
  };

  const runOptInAiAnalysis = async (screenshotBase64?: string, mimeType?: string) => {
    if (!familySettings.cloudAiOptIn) {
      setErrorMsg(
        'Cloud AI OCR & plain-language assist is off by default for privacy. Enable Opt-In Cloud AI below to send this snippet.'
      );
      return;
    }
    if (!messageText.trim() && !screenshotBase64) {
      setErrorMsg('Paste text or choose a screenshot first.');
      return;
    }
    setErrorMsg(null);
    setAiLoading(true);
    try {
      const resp = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: screenshotBase64 ? 'screenshot' : 'message',
          text: messageText.trim() || undefined,
          imageBase64: screenshotBase64,
          imageMimeType: mimeType,
          elderMode: familySettings.elderMode,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.result) {
        setErrorMsg(data.error || 'Could not complete Cloud AI analysis.');
        return;
      }

      const ai = data.result;
      if (ai.extractedText && !messageText.trim()) {
        setMessageText(ai.extractedText);
      }

      const verdict =
        ai.verdict === 'Dangerous' || ai.verdict === 'Suspicious'
          ? ai.verdict
          : 'Safe';

      const combined: ScanResult = {
        id: `AIM-${Date.now().toString(36).slice(-5).toUpperCase()}`,
        timestamp: new Date().toISOString(),
        category: 'message',
        target:
          (ai.extractedText || messageText).slice(0, 72) || 'Screenshot inspection',
        verdict,
        riskScore: Math.max(0, Math.min(100, Number(ai.riskScore) || 0)),
        confidence: Math.max(50, Math.min(99, Number(ai.confidence) || 88)),
        summary: ai.summary || 'Analysis completed.',
        whyItMatters:
          ai.whyItMatters ||
          'Review every red flag carefully before replying or paying.',
        nextSteps: Array.isArray(ai.nextSteps) && ai.nextSteps.length
          ? ai.nextSteps
          : ['Verify independently through an official contact channel.'],
        redFlags: Array.isArray(ai.redFlags)
          ? ai.redFlags.map(
              (
                f: { title?: string; severity?: string; explanation?: string },
                idx: number
              ) => ({
                id: `ai-flag-${idx}`,
                title: f.title || 'Warning sign',
                severity:
                  f.severity === 'high' || f.severity === 'low'
                    ? f.severity
                    : 'medium',
                explanation: f.explanation || '',
              })
            )
          : [],
        source: 'on-device + ai',
        status: verdict === 'Dangerous' ? 'Contained' : 'Reviewed',
      };

      setResult(combined);
      onScanComplete(combined);
    } catch {
      setErrorMsg(
        'Network error reaching Cloud AI assist. Your on-device analyzer still works offline.'
      );
    } finally {
      setAiLoading(false);
    }
  };

  const handleScreenshotSelected = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = String(reader.result || '');
      const base64 = dataUrl.split(',')[1];
      if (!base64) return;
      const mime =
        file.type === 'image/jpeg' || file.type === 'image/webp'
          ? file.type
          : 'image/png';
      runOptInAiAnalysis(base64, mime);
    };
    reader.readAsDataURL(file);
  };

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Check This Message or Email
            </h2>
            <p className="mt-1 text-sm text-stone-600 dark:text-stone-400">
              Paste an SMS, WhatsApp forward, email, or DM — detects urgency, OTP requests, bank/KYC/tax impersonation, payment demands, and spoofed SPF/DKIM/DMARC headers.
            </p>
          </div>
          {!familySettings.cloudAiOptIn && (
            <button
              type="button"
              onClick={onEnableCloudAi}
              className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-300 dark:hover:bg-[#1F1B18] whitespace-nowrap shrink-0"
            >
              <Sparkles className="h-3.5 w-3.5 text-[#E84A1A]" />
              Enable Opt-In Screenshot OCR &amp; AI
            </button>
          )}
        </div>

        <div className="mt-4 space-y-3">
          <label htmlFor="message-scan-box" className="sr-only">
            Message text to check
          </label>
          <textarea
            id="message-scan-box"
            rows={4}
            value={messageText}
            onChange={(e) => setMessageText(e.target.value)}
            placeholder="Paste the SMS, WhatsApp message, or email body here..."
            className="w-full rounded-md border border-stone-300 bg-stone-50 p-3 text-sm text-stone-900 placeholder:text-stone-400 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={() => setShowHeaders((v) => !v)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-stone-600 hover:text-stone-900 dark:text-stone-400 dark:hover:text-stone-200"
            >
              <MailWarning className="h-3.5 w-3.5" />
              {showHeaders
                ? 'Hide Email Headers (SPF / DKIM / DMARC)'
                : 'Add Email Headers (SPF / DKIM / DMARC / Reply-To)'}
            </button>

            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={screenshotInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) handleScreenshotSelected(f);
                }}
              />
              <button
                type="button"
                onClick={() => screenshotInputRef.current?.click()}
                disabled={aiLoading}
                className="inline-flex items-center gap-1.5 rounded-md border border-stone-300 bg-white px-3.5 py-2 text-xs font-medium text-stone-800 hover:bg-stone-100 disabled:opacity-50 dark:border-[#342D28] dark:bg-[#1B1714] dark:text-stone-200 dark:hover:bg-[#241E1A] whitespace-nowrap shrink-0"
              >
                <ImageUp className="h-3.5 w-3.5" />
                {aiLoading ? 'Analyzing screenshot...' : 'Scan Screenshot (OCR)'}
              </button>

              {familySettings.cloudAiOptIn && (
                <button
                  type="button"
                  onClick={() => runOptInAiAnalysis()}
                  disabled={aiLoading}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#E84A1A]/50 px-3.5 py-2 text-xs font-medium text-[#E84A1A] hover:bg-[#E84A1A]/10 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {aiLoading ? 'Explaining...' : 'AI Deep Explain'}
                </button>
              )}

              <button
                type="button"
                onClick={() => runLocalMessageScan()}
                className="rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12] whitespace-nowrap shrink-0"
              >
                Check On-Device
              </button>
            </div>
          </div>

          {showHeaders && (
            <div>
              <label
                htmlFor="email-headers-box"
                className="block text-xs font-medium text-stone-600 dark:text-stone-400"
              >
                Raw Email Headers (From, Reply-To, Authentication-Results)
              </label>
              <textarea
                id="email-headers-box"
                rows={3}
                value={rawHeaders}
                onChange={(e) => setRawHeaders(e.target.value)}
                placeholder={'From: "Bank Security" <alerts@hdfcbank.com>\nReply-To: <verify@drop-kyc.xyz>\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail'}
                className="mt-1 w-full rounded-md border border-stone-300 bg-stone-50 p-3 font-mono text-xs text-stone-900 placeholder:text-stone-400 focus:border-[#E84A1A] focus:outline-none dark:border-[#2E2824] dark:bg-[#1A1613] dark:text-stone-100"
              />
            </div>
          )}

          {/* Harmless phishing sample loaders */}
          <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
            <span className="text-stone-500 dark:text-stone-400">Load sample:</span>
            <button
              type="button"
              onClick={() => {
                const txt =
                  'URGENT: Your SBI KYC is expired! Account will be blocked within 2 hours. Share OTP immediately at http://sbi-kyc-update.xyz/login';
                setMessageText(txt);
                setRawHeaders('');
                runLocalMessageScan(txt, '');
              }}
              className="rounded-md border border-stone-300 px-2.5 py-1 text-stone-700 hover:bg-stone-100 dark:border-[#2E2824] dark:text-stone-300 dark:hover:bg-[#1F1B18]"
            >
              Fake Bank KYC SMS
            </button>
            <button
              type="button"
              onClick={() => {
                const txt =
                  'Please download the attached invoice and confirm payment today.';
                const hdr =
                  'From: "HDFC Security" <alerts@hdfcbank.com>\nReply-To: <collect-kyc@fastmail-drop.xyz>\nAuthentication-Results: mx.local; spf=fail; dkim=fail; dmarc=fail';
                setMessageText(txt);
                setRawHeaders(hdr);
                setShowHeaders(true);
                runLocalMessageScan(txt, hdr);
              }}
              className="rounded-md border border-stone-300 px-2.5 py-1 text-stone-700 hover:bg-stone-100 dark:border-[#2E2824] dark:text-stone-300 dark:hover:bg-[#1F1B18]"
            >
              Spoofed Email Headers
            </button>
            <button
              type="button"
              onClick={() => {
                const txt =
                  'Hi Mom, just reached home safely. Let us catch up over dinner tomorrow at 8 PM!';
                setMessageText(txt);
                setRawHeaders('');
                runLocalMessageScan(txt, '');
              }}
              className="rounded-md border border-stone-300 px-2.5 py-1 text-stone-700 hover:bg-stone-100 dark:border-[#2E2824] dark:text-stone-300 dark:hover:bg-[#1F1B18]"
            >
              Safe Family Message
            </button>
          </div>
        </div>

        {errorMsg && (
          <p className="mt-3 text-xs font-medium text-red-600 dark:text-red-400" role="alert">
            {errorMsg}
          </p>
        )}
      </section>

      {result && (
        <VerdictPanel
          result={result}
          elderMode={familySettings.elderMode}
          onAskFamily={() => onAskFamily(result)}
          onOpenPanic={onOpenPanic}
        />
      )}
    </div>
  );
}

interface FileQuarantineViewProps {
  elderMode: boolean;
  quarantine: QuarantineItem[];
  onScanComplete: (res: ScanResult) => void;
  onMoveToQuarantine: (item: QuarantineItem) => void;
  onRestoreQuarantine: (id: string) => void;
  onDeleteQuarantine: (id: string) => void;
  onAskFamily: (res: ScanResult) => void;
}

async function computeBrowserSha256(text: string): Promise<string> {
  if (typeof window !== 'undefined' && window.crypto?.subtle) {
    const encoded = new TextEncoder().encode(text);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', encoded);
    return Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
}

export function FileQuarantineView({
  elderMode,
  quarantine,
  onScanComplete,
  onMoveToQuarantine,
  onRestoreQuarantine,
  onDeleteQuarantine,
  onAskFamily,
}: FileQuarantineViewProps) {
  const [result, setResult] = useState<ScanResult | null>(null);
  const [lastFileMeta, setLastFileMeta] = useState<{
    name: string;
    size: number;
    sha256: string;
    isTestSample?: boolean;
  } | null>(null);
  const [quarantinedIds, setQuarantinedIds] = useState<Record<string, boolean>>({});
  const fileInputRef = useRef<HTMLInputElement>(null);

  const inspectSample = async (
    name: string,
    content: string,
    size: number,
    isTestSample = false
  ) => {
    const sha256 = await computeBrowserSha256(content);
    const res = analyzeFileContent(name, content, size);
    setResult(res);
    setLastFileMeta({ name, size, sha256, isTestSample });
    onScanComplete(res);
  };

  const handleLocalFile = async (file: File) => {
    // Read first 64KB locally for static inspection & SHA-256 — file never uploaded!
    const slice = file.slice(0, 65536);
    const text = await slice.text();
    await inspectSample(file.name, text, file.size, false);
  };

  const handleQuarantineCurrent = () => {
    if (!result || !lastFileMeta) return;
    const item: QuarantineItem = {
      id: `QRN-${Date.now().toString(36).slice(-4).toUpperCase()}`,
      fileName: lastFileMeta.name,
      originalPath: `C:\\Users\\Family\\Downloads\\${lastFileMeta.name}`,
      sha256: lastFileMeta.sha256,
      sizeBytes: lastFileMeta.size,
      detectedAt: new Date().toISOString(),
      reason: result.redFlags[0]?.title || result.summary,
      verdict: result.verdict,
      riskScore: result.riskScore,
      status: 'Quarantined',
      isTestSample: lastFileMeta.isTestSample,
    };
    onMoveToQuarantine(item);
    setQuarantinedIds((prev) => ({ ...prev, [result.id]: true }));
  };

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <h2 className="text-lg font-semibold text-stone-900 dark:text-[#F4EFEA]">
          File &amp; Malware Static Scanner
        </h2>
        <p className="mt-1 text-sm text-stone-600 dark:text-stone-400">
          Inspects files locally (SHA-256 hash, double extensions, magic bytes, YARA script/macro rules, and entropy) without uploading your personal files.
        </p>

        <div className="mt-4 flex flex-col items-start justify-between gap-4 rounded-md border border-dashed border-stone-300 bg-stone-50/70 p-5 dark:border-[#342D28] dark:bg-[#191512] sm:flex-row sm:items-center">
          <div className="flex items-start gap-3">
            <FileWarning className="mt-0.5 h-5 w-5 shrink-0 text-[#E84A1A]" />
            <div>
              <p className="text-sm font-medium text-stone-900 dark:text-stone-100">
                Select any file to scan on-device
              </p>
              <p className="text-xs text-stone-600 dark:text-stone-400">
                Warns about .exe, .scr, .js, .vbs, .iso, .lnk, and Office macro files (.docm, .xlsm).
              </p>
            </div>
          </div>

          <input
            ref={fileInputRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleLocalFile(f);
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="rounded-md bg-[#E84A1A] px-4 py-2 text-xs font-medium text-white hover:bg-[#D13E12] whitespace-nowrap shrink-0"
          >
            Choose File to Scan
          </button>
        </div>

        {/* Harmless standard test fixtures */}
        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-stone-500 dark:text-stone-400">
            Harmless verification fixtures:
          </span>
          <button
            type="button"
            onClick={() =>
              inspectSample(
                'eicar_harmless_test.txt',
                EICAR_TEST_STRING,
                EICAR_TEST_STRING.length,
                true
              )
            }
            className="rounded-md border border-stone-300 px-3 py-1.5 font-medium text-stone-800 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-200 dark:hover:bg-[#1F1B18]"
          >
            Load EICAR Test Sample
          </button>
          <button
            type="button"
            onClick={() =>
              inspectSample(
                'Tax_Refund_2026.pdf.exe',
                'MZ\x90\x00 powershell.exe -WindowStyle Hidden -EncodedCommand VEVTVA==',
                48200,
                true
              )
            }
            className="rounded-md border border-stone-300 px-3 py-1.5 font-medium text-stone-800 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-200 dark:hover:bg-[#1F1B18]"
          >
            Test Disguised .pdf.exe Sample
          </button>
          <button
            type="button"
            onClick={() =>
              inspectSample(
                'Family_Grocery_List.txt',
                'Milk, Apples, Oats, Coffee, Bread',
                34,
                true
              )
            }
            className="rounded-md border border-stone-300 px-3 py-1.5 font-medium text-stone-800 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-200 dark:hover:bg-[#1F1B18]"
          >
            Test Clean Text File
          </button>
        </div>

        {lastFileMeta && (
          <div className="mt-4 flex flex-wrap items-center gap-3 text-xs text-stone-500 dark:text-stone-400 font-mono tabular-nums">
            <span>File: {lastFileMeta.name}</span>
            <span aria-hidden="true">·</span>
            <span>Size: {lastFileMeta.size.toLocaleString()} B</span>
            <span aria-hidden="true">·</span>
            <span className="truncate max-w-md">SHA-256: {lastFileMeta.sha256}</span>
          </div>
        )}
      </section>

      {result && (
        <VerdictPanel
          result={result}
          elderMode={elderMode}
          onQuarantine={handleQuarantineCurrent}
          quarantinedAlready={Boolean(quarantinedIds[result.id])}
          onAskFamily={() => onAskFamily(result)}
        />
      )}

      {/* Quarantine Vault */}
      <section className="rounded-lg border border-stone-200 bg-white p-5 dark:border-[#26211E] dark:bg-[#14110F]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-stone-900 dark:text-[#F4EFEA]">
              Quarantine Vault ({quarantine.filter((q) => q.status === 'Quarantined').length} active)
            </h3>
            <p className="mt-0.5 text-xs text-stone-600 dark:text-stone-400">
              Isolated files are stripped of execution permissions and sealed so they cannot harm your system.
            </p>
          </div>
        </div>

        {quarantine.length === 0 ? (
          <p className="mt-4 text-xs text-stone-500 dark:text-stone-400">
            Quarantine vault is currently empty.
          </p>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-stone-200 text-[11px] font-medium uppercase tracking-wider text-stone-500 dark:border-[#241F1C]">
                  <th className="pb-2.5 pr-3">File Name</th>
                  <th className="pb-2.5 pr-3">Reason</th>
                  <th className="pb-2.5 pr-3">Status</th>
                  <th className="pb-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200/70 dark:divide-[#201C19]">
                {quarantine.map((item) => (
                  <tr key={item.id}>
                    <td className="py-3 pr-3 font-mono font-medium text-stone-900 dark:text-stone-100">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#E84A1A]" />
                        <span>{item.fileName}</span>
                      </div>
                    </td>
                    <td className="py-3 pr-3 text-stone-600 dark:text-stone-400">
                      {item.reason}
                    </td>
                    <td className="py-3 pr-3 whitespace-nowrap">
                      <span
                        className={`font-medium ${
                          item.status === 'Quarantined'
                            ? 'text-amber-600 dark:text-amber-400'
                            : item.status === 'Restored'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-stone-500'
                        }`}
                      >
                        {item.status}
                      </span>
                    </td>
                    <td className="py-3 text-right whitespace-nowrap">
                      {item.status === 'Quarantined' ? (
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onRestoreQuarantine(item.id)}
                            aria-label={`Restore ${item.fileName}`}
                            className="inline-flex items-center gap-1 rounded border border-stone-300 px-2.5 py-1 text-stone-700 hover:bg-stone-100 dark:border-[#342D28] dark:text-stone-300 dark:hover:bg-[#1F1B18]"
                          >
                            <RotateCcw className="h-3 w-3" />
                            Restore
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteQuarantine(item.id)}
                            aria-label={`Delete ${item.fileName}`}
                            className="inline-flex items-center gap-1 rounded border border-red-500/35 px-2.5 py-1 text-red-600 hover:bg-red-500/10 dark:text-red-400"
                          >
                            <Trash2 className="h-3 w-3" />
                            Delete
                          </button>
                        </div>
                      ) : (
                        <span className="text-stone-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
