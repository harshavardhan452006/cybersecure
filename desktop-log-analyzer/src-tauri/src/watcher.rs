use crate::analyzer::{analyze_entries, recompute_hygiene_score, unwrap_redirect_url};
use crate::artifacts::{
    build_artifact_entry, collect_browser_history_entries, collect_notifications_with_status,
    inspect_single_artifact, is_monitored_artifact_path, notification_looks_actionable,
    wpn_database_path, wpn_database_signature, CollectedNotification,
};
use crate::discovery::{infer_file_app, is_supported_log_file, query_windows_event_channels};
use crate::models::{
    DiagnosticLogEntry, ExtensionInspectRequest, ExtensionInspectResponse, ExtensionStatus,
    Finding, LiveAlertEvent, LiveFindingEvent, LogEntry, LogLevel, ProtectionStatusSnapshot,
    ScanResponse, Severity, SourceMonitorStatus, Verdict, WhatsAppGuardStatus,
};
use crate::parser::parse_plain_log_text;
use crate::privacy::mask_message_pii;
use crate::storage::Storage;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

const NOTIF_CONTENT_DEDUP_TTL_MS: i64 = 15 * 60 * 1000;
const EXTENSION_HEARTBEAT_TIMEOUT_SECS: u64 = 90;
const MAX_DIAGNOSTICS_LOG: usize = 50;

#[derive(Default)]
pub struct ProtectionTrackingState {
    pub wa_desktop_alerts: usize,
    pub wa_desktop_last_at: Option<String>,
    pub sms_alerts: usize,
    pub sms_last_at: Option<String>,
    pub wa_web_inspected: usize,
    pub wa_web_alerts: usize,
    pub wa_web_last_at: Option<String>,
    pub gmail_inspected: usize,
    pub gmail_alerts: usize,
    pub gmail_last_at: Option<String>,
    pub bridge_listening: bool,
    pub bridge_url: String,
    pub bridge_error: Option<String>,
    pub ext_last_heartbeat: Option<std::time::Instant>,
    pub ext_last_heartbeat_iso: Option<String>,
    pub ext_browsers: BTreeSet<String>,
    pub ext_version: Option<String>,
    pub ext_wa_web_active: bool,
    pub ext_gmail_active: bool,
    pub ext_blocked_clicks: usize,
    pub diagnostics: VecDeque<DiagnosticLogEntry>,
}

pub struct GuardController {
    running: Arc<AtomicBool>,
    toast_enabled: Arc<AtomicBool>,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    whatsapp_status: Arc<Mutex<WhatsAppGuardStatus>>,
    tracking: Arc<Mutex<ProtectionTrackingState>>,
    recent_alert_times: Arc<Mutex<HashMap<String, std::time::Instant>>>,
}

impl GuardController {
    pub fn new(toast_enabled: bool) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            toast_enabled: Arc::new(AtomicBool::new(toast_enabled)),
            handle: Mutex::new(None),
            whatsapp_status: Arc::new(Mutex::new(WhatsAppGuardStatus::default())),
            tracking: Arc::new(Mutex::new(ProtectionTrackingState::default())),
            recent_alert_times: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn set_toast_enabled(&self, enabled: bool) {
        self.toast_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_running_for_test(&self, val: bool) {
        self.running.store(val, Ordering::SeqCst);
    }

    pub fn set_bridge_state(&self, listening: bool, url: String, err: Option<String>) {
        if let Ok(mut tr) = self.tracking.lock() {
            tr.bridge_listening = listening;
            tr.bridge_url = url;
            tr.bridge_error = err;
        }
    }

    pub fn push_diagnostic(
        &self,
        stage: &str,
        source: &str,
        status: &str,
        detail: impl Into<String>,
    ) {
        let detail_str = detail.into();
        let ts = chrono::Utc::now().to_rfc3339();
        eprintln!("[CyberSecur][{stage}][{source}] {status}: {detail_str}");
        if let Ok(mut tr) = self.tracking.lock() {
            if tr.diagnostics.len() >= MAX_DIAGNOSTICS_LOG {
                tr.diagnostics.pop_back();
            }
            tr.diagnostics.push_front(DiagnosticLogEntry {
                timestamp: ts,
                stage: stage.to_string(),
                source: source.to_string(),
                status: status.to_string(),
                detail: detail_str,
            });
        }
    }

    pub fn get_whatsapp_status(&self) -> WhatsAppGuardStatus {
        self.whatsapp_status.lock().unwrap().clone()
    }

    pub fn get_protection_status(&self) -> ProtectionStatusSnapshot {
        let wa = self.whatsapp_status.lock().unwrap().clone();
        let tr = self.tracking.lock().unwrap();
        build_protection_snapshot(self.is_running(), &wa, &tr)
    }

    pub fn emit_protection_status(&self, app: &AppHandle) -> ProtectionStatusSnapshot {
        let snap = self.get_protection_status();
        let _ = app.emit("guard://protection-status", &snap);
        snap
    }

    pub fn refresh_whatsapp_status(&self, app: Option<&AppHandle>) -> WhatsAppGuardStatus {
        let batch = collect_notifications_with_status(35);
        let mut next = batch.status;
        {
            let mut st = self.whatsapp_status.lock().unwrap();
            next.alerts_generated = st.alerts_generated;
            next.deduplicated_count = st.deduplicated_count;
            *st = next.clone();
        }
        if let Some(a) = app {
            let _ = a.emit("guard://whatsapp-status", &next);
            let _ = self.emit_protection_status(a);
        }
        next
    }

    pub fn record_extension_heartbeat(
        &self,
        browser: Option<&str>,
        extension_version: Option<&str>,
        whatsapp_web_active: bool,
        gmail_active: bool,
        blocked_clicks_delta: usize,
        app: Option<&AppHandle>,
    ) -> ProtectionStatusSnapshot {
        {
            let mut tr = self.tracking.lock().unwrap();
            tr.ext_last_heartbeat = Some(std::time::Instant::now());
            tr.ext_last_heartbeat_iso = Some(chrono::Utc::now().to_rfc3339());
            if let Some(b) = browser.map(str::trim).filter(|s| !s.is_empty()) {
                tr.ext_browsers.insert(b.to_string());
            }
            if let Some(v) = extension_version.map(str::trim).filter(|s| !s.is_empty()) {
                tr.ext_version = Some(v.to_string());
            }
            tr.ext_wa_web_active = whatsapp_web_active;
            tr.ext_gmail_active = gmail_active;
            tr.ext_blocked_clicks = tr.ext_blocked_clicks.saturating_add(blocked_clicks_delta);
        }
        if let Some(a) = app {
            self.emit_protection_status(a)
        } else {
            self.get_protection_status()
        }
    }

    pub fn inspect_extension_message(
        &self,
        req: &ExtensionInspectRequest,
        app: Option<&AppHandle>,
        shared_scan: &Arc<Mutex<Option<ScanResponse>>>,
        storage: &Arc<Storage>,
    ) -> Result<ExtensionInspectResponse, String> {
        let source_norm = req.source.trim().to_ascii_lowercase();
        let (app_name, src_kind, src_origin) = match source_norm.as_str() {
            "whatsapp_web" => ("WhatsApp Web", "whatsapp_web", "https://web.whatsapp.com"),
            "gmail" => ("Gmail", "gmail_email", "https://mail.google.com"),
            _ => {
                return Err(format!(
                    "Unsupported extension source '{}'. Only whatsapp_web and gmail are allowed.",
                    req.source
                ))
            }
        };

        let now = chrono::Utc::now();
        let now_iso = now.to_rfc3339();
        let now_ms = now.timestamp_millis();

        // Always update live extension heartbeat; only increment inspected counts when Live Guard is active
        let guard_running = self.is_running();
        {
            let mut tr = self.tracking.lock().unwrap();
            tr.ext_last_heartbeat = Some(std::time::Instant::now());
            tr.ext_last_heartbeat_iso = Some(now_iso.clone());
            if let Some(ref b) = req.browser {
                let bt = b.trim();
                if !bt.is_empty() {
                    tr.ext_browsers.insert(bt.to_string());
                }
            }
            if source_norm == "whatsapp_web" {
                tr.ext_wa_web_active = true;
                if guard_running {
                    tr.wa_web_inspected += 1;
                    tr.wa_web_last_at = Some(now_iso.clone());
                }
            } else {
                tr.ext_gmail_active = true;
                if guard_running {
                    tr.gmail_inspected += 1;
                    tr.gmail_last_at = Some(now_iso.clone());
                }
            }
        }

        if !guard_running {
            self.push_diagnostic(
                "Analyzer",
                app_name,
                "SkippedGuardPaused",
                format!(
                    "Received {} payload (body={} chars, urls={}) while Live Guard is paused",
                    src_kind,
                    req.text.trim().chars().count(),
                    req.urls.len()
                ),
            );
            if let Some(a) = app {
                self.emit_protection_status(a);
            }
            return Ok(ExtensionInspectResponse {
                ok: true,
                guard_running: false,
                source: source_norm,
                verdict: Verdict::Safe,
                severity: Severity::Low,
                risk_score: 0,
                detected_urls: Vec::new(),
                reasons: Vec::new(),
                alert_title: None,
                deduplicated: false,
                blocked_by_policy: false,
            });
        }

        // Unwrap any Google/WhatsApp redirect URLs in memory before analysis (never opening URLs)
        let unwrapped_urls: Vec<String> = req
            .urls
            .iter()
            .map(|u| unwrap_redirect_url(u.trim()))
            .filter(|u| !u.is_empty())
            .collect();

        let sender_display = req.sender_display.as_deref().unwrap_or("").trim();
        let sender_email = req.sender_email.as_deref().unwrap_or("").trim();
        let sender_domain = sender_email.rsplit_once('@').map(|(_, d)| d.trim()).unwrap_or("");
        let subject = req.subject.as_deref().unwrap_or("").trim();
        let body_trim = req.text.trim();

        let clean_field = |s: &str| s.replace(" | ", " - ");
        let mut analysis_text = String::new();
        if source_norm == "gmail" {
            analysis_text.push_str(&format!(
                "Gmail Email | SenderDisplay={} | SenderDomain={} | Subject={} | Body={}",
                clean_field(sender_display),
                clean_field(sender_domain),
                clean_field(subject),
                clean_field(body_trim)
            ));
        } else {
            analysis_text.push_str(&format!("WhatsApp Web Message: {}", clean_field(body_trim)));
        }
        for u in &unwrapped_urls {
            if !analysis_text.contains(u) {
                analysis_text.push_str(&format!(" | URL={u}"));
            }
        }

        self.push_diagnostic(
            "Analyzer",
            app_name,
            "Inspecting",
            format!(
                "source_kind={} subject_len={} body_len={} urls={} unread_preview={}",
                src_kind,
                subject.chars().count(),
                body_trim.chars().count(),
                unwrapped_urls.len(),
                req.is_unread_preview
            ),
        );

        let transient_entry = build_artifact_entry(
            app_name,
            src_origin,
            src_kind,
            now_iso.clone(),
            now_ms,
            LogLevel::Warning,
            "Extension Message",
            analysis_text,
            1,
            true,
        );

        let transient_out = analyze_entries(&format!("EXT-{now_ms}"), &[transient_entry]);
        let risky_findings: Vec<Finding> = transient_out
            .findings
            .into_iter()
            .filter(|f| f.verdict != Verdict::Safe)
            .collect();

        if risky_findings.is_empty() {
            // Benign message/email: do NOT store personal content anywhere!
            self.push_diagnostic(
                "Analyzer",
                app_name,
                "Safe",
                format!("No threats found for {} payload (benign content not persisted)", src_kind),
            );
            if let Some(a) = app {
                self.emit_protection_status(a);
            }
            return Ok(ExtensionInspectResponse {
                ok: true,
                guard_running: true,
                source: source_norm,
                verdict: Verdict::Safe,
                severity: Severity::Low,
                risk_score: 0,
                detected_urls: Vec::new(),
                reasons: Vec::new(),
                alert_title: None,
                deduplicated: false,
                blocked_by_policy: false,
            });
        }

        // Collect all flagged URLs and top verdict/severity for immediate extension highlight/blocking
        let mut all_urls = BTreeSet::new();
        let mut reasons = Vec::new();
        let mut top_verdict = Verdict::Suspicious;
        let mut top_severity = Severity::Medium;
        let mut top_score = 0u8;
        let mut top_title = String::new();

        for f in &risky_findings {
            for u in &f.detected_urls {
                all_urls.insert(u.clone());
            }
            if f.risk_score > top_score {
                top_score = f.risk_score;
                top_verdict = f.verdict.clone();
                top_severity = severity_for_finding(f);
                top_title = f.title.clone();
            }
            reasons.push(f.what_we_found.clone());
        }
        let detected_urls: Vec<String> = all_urls.into_iter().collect();

        // Build privacy-minimized LogEntry (redact sender username, phone, OTPs, emails, tokens)
        let masked_subject = clean_field(&mask_message_pii(subject));
        let masked_body = clean_field(&mask_message_pii(body_trim));
        let body_excerpt: String = masked_body.chars().take(900).collect();
        let mut stored_msg = if source_norm == "gmail" {
            format!(
                "Gmail Email | SenderDisplay={} | SenderDomain={} | Subject={} | Body={}",
                if sender_display.is_empty() {
                    "[REDACTED_SENDER]".to_string()
                } else {
                    clean_field(&mask_message_pii(sender_display))
                },
                clean_field(sender_domain),
                masked_subject,
                body_excerpt
            )
        } else {
            format!("WhatsApp Web Message: [REDACTED_SENDER] | {body_excerpt}")
        };
        for u in &detected_urls {
            if !stored_msg.contains(u) {
                stored_msg.push_str(&format!(" | URL={u}"));
            }
        }

        let stored_entry = build_artifact_entry(
            app_name,
            src_origin,
            src_kind,
            now_iso.clone(),
            now_ms,
            LogLevel::Warning,
            "Extension Threat",
            stored_msg,
            1,
            true,
        );

        let content_fp = fnv1a_sig(&format!(
            "{}|{}|{}|{}",
            source_norm,
            masked_subject.to_ascii_lowercase(),
            body_excerpt.to_ascii_lowercase(),
            detected_urls.join(",")
        ));
        let rec_key = req
            .message_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| format!("ext:{source_norm}:{id}"))
            .unwrap_or_else(|| format!("ext:{source_norm}:{content_fp}:{now_ms}"));

        let is_dup = storage.is_notification_duplicate_or_mark(
            &rec_key,
            &content_fp,
            now_ms,
            NOTIF_CONTENT_DEDUP_TTL_MS,
            false,
        );

        if is_dup {
            if let Ok(mut st) = self.whatsapp_status.lock() {
                st.deduplicated_count += 1;
            }
            self.push_diagnostic(
                "Storage",
                app_name,
                "Deduplicated",
                format!(
                    "Duplicate {} threat suppressed ({:?}, urls={})",
                    src_kind,
                    top_verdict,
                    detected_urls.len()
                ),
            );
            if let Some(a) = app {
                self.emit_protection_status(a);
            }
            return Ok(ExtensionInspectResponse {
                ok: true,
                guard_running: true,
                source: source_norm,
                verdict: top_verdict,
                severity: top_severity,
                risk_score: top_score,
                detected_urls,
                reasons,
                alert_title: Some(top_title),
                deduplicated: true,
                blocked_by_policy: true,
            });
        }

        if let Err(err) = storage.save_live_entry(&stored_entry) {
            self.push_diagnostic("Storage", app_name, "EntrySaveError", err);
        }

        // Emit alert + finding into the existing pipeline
        let mut notif_meta = HashMap::new();
        notif_meta.insert(
            stored_entry.id.clone(),
            CollectedNotification {
                entry: stored_entry.clone(),
                record_key: rec_key,
                content_fingerprint: content_fp,
                is_whatsapp: source_norm == "whatsapp_web",
                is_truncated: false,
                detected_urls: detected_urls.clone(),
            },
        );

        if let Some(a) = app {
            let mut recent_guard = self.recent_alert_times.lock().unwrap();
            let emitted = evaluate_and_emit(
                a,
                shared_scan,
                storage,
                &[stored_entry],
                &notif_meta,
                self.toast_enabled.load(Ordering::Relaxed),
                &mut recent_guard,
            );
            drop(recent_guard);
            if emitted > 0 {
                if let Ok(mut tr) = self.tracking.lock() {
                    if source_norm == "whatsapp_web" {
                        tr.wa_web_alerts += emitted;
                    } else {
                        tr.gmail_alerts += emitted;
                    }
                }
            }
            self.push_diagnostic(
                "Pipeline",
                app_name,
                "ThreatEmitted",
                format!(
                    "source_app={} source_kind={} verdict={:?} score={} alerts_emitted={} urls={}",
                    app_name,
                    src_kind,
                    top_verdict,
                    top_score,
                    emitted,
                    detected_urls.len()
                ),
            );
            self.emit_protection_status(a);
        } else {
            for f in &risky_findings {
                let _ = storage.save_live_finding(f);
            }
            self.push_diagnostic(
                "Pipeline",
                app_name,
                "ThreatSaved",
                format!(
                    "source_app={} source_kind={} verdict={:?} score={} saved_to_sqlite=true",
                    app_name, src_kind, top_verdict, top_score
                ),
            );
        }

        Ok(ExtensionInspectResponse {
            ok: true,
            guard_running: true,
            source: source_norm,
            verdict: top_verdict,
            severity: top_severity,
            risk_score: top_score,
            detected_urls,
            reasons,
            alert_title: Some(top_title),
            deduplicated: false,
            blocked_by_policy: true,
        })
    }

    pub fn start(
        &self,
        app: AppHandle,
        shared_scan: Arc<Mutex<Option<ScanResponse>>>,
        storage: Arc<Storage>,
    ) -> Result<(), String> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let running = self.running.clone();
        let toast_enabled = self.toast_enabled.clone();
        let wa_status_arc = self.whatsapp_status.clone();
        let tracking_arc = self.tracking.clone();
        let recent_alerts_arc = self.recent_alert_times.clone();

        let join = std::thread::spawn(move || {
            let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();
            let mut watcher: Option<RecommendedWatcher> =
                notify::recommended_watcher(move |res| {
                    let _ = tx.send(res);
                })
                .ok();

            if let Some(ref mut w) = watcher {
                if let Some(up) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
                    let dl = up.join("Downloads");
                    if dl.exists() {
                        let _ = w.watch(&dl, RecursiveMode::Recursive);
                    }
                    let pics = up.join("Pictures");
                    if pics.exists() {
                        let _ = w.watch(&pics, RecursiveMode::Recursive);
                    }
                }
                if let Some(wpn_db) = wpn_database_path() {
                    if let Some(notif_dir) = wpn_db.parent() {
                        if notif_dir.exists() {
                            let _ = w.watch(notif_dir, RecursiveMode::NonRecursive);
                        }
                    }
                }
                for env_var in ["APPDATA", "LOCALAPPDATA", "TEMP"] {
                    if let Some(p) = std::env::var_os(env_var) {
                        let path = PathBuf::from(p);
                        if path.exists() {
                            let _ = w.watch(&path, RecursiveMode::Recursive);
                        }
                    }
                }
            }

            let mut file_offsets: HashMap<PathBuf, u64> = HashMap::new();
            let mut seen_evtx_ids: HashSet<String> = HashSet::new();
            let mut seen_browser_ids: HashSet<String> = HashSet::new();
            let mut seen_notif_records: HashSet<String> = HashSet::new();
            let mut seen_notif_fps: HashMap<String, i64> = HashMap::new();

            let mut last_evtx_browser_poll = std::time::Instant::now();
            let mut last_notif_poll = std::time::Instant::now();
            let mut last_full_notif_check = std::time::Instant::now();
            let mut notif_dirty_since: Option<std::time::Instant> = None;
            let mut last_wpn_sig = wpn_database_signature();
            let mut last_clip_seq = current_clipboard_seq();
            let mut cumulative_alerts: usize = 0;
            let mut cumulative_dedup: usize = 0;

            // Prime existing event, browser history, & notification IDs so only newly arriving threats trigger live alerts
            for e in query_windows_event_channels(false, 25) {
                seen_evtx_ids.insert(e.id);
            }
            for e in collect_browser_history_entries(40, 15) {
                seen_browser_ids.insert(e.id);
            }
            let prime_batch = collect_notifications_with_status(40);
            let now_ms = chrono::Utc::now().timestamp_millis();
            for item in &prime_batch.items {
                seen_notif_records.insert(item.record_key.clone());
                seen_notif_fps.insert(item.content_fingerprint.clone(), now_ms);
                let _ = storage.is_notification_duplicate_or_mark(
                    &item.record_key,
                    &item.content_fingerprint,
                    now_ms,
                    NOTIF_CONTENT_DEDUP_TTL_MS,
                    true,
                );
            }
            {
                let mut st = wa_status_arc.lock().unwrap();
                *st = prime_batch.status.clone();
                let _ = app.emit("guard://whatsapp-status", &*st);
            }
            {
                let st = wa_status_arc.lock().unwrap().clone();
                let tr = tracking_arc.lock().unwrap();
                let snap = build_protection_snapshot(true, &st, &tr);
                let _ = app.emit("guard://protection-status", &snap);
            }

            while running.load(Ordering::Relaxed) {
                match rx.recv_timeout(std::time::Duration::from_millis(250)) {
                    Ok(Ok(event)) => {
                        if matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_)) {
                            for path in event.paths {
                                if is_wpn_database_file(&path) {
                                    if notif_dirty_since.is_none() {
                                        notif_dirty_since = Some(std::time::Instant::now());
                                    }
                                    continue;
                                }
                                if !path.is_file() {
                                    continue;
                                }
                                let ext = path
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                // Ignore incomplete download stubs & database lock files
                                if matches!(
                                    ext.as_str(),
                                    "tmp"
                                        | "crdownload"
                                        | "opdownload"
                                        | "part"
                                        | "evtx"
                                        | "dmp"
                                        | "db"
                                        | "db-wal"
                                        | "db-shm"
                                        | "ldb"
                                ) {
                                    continue;
                                }

                                // 1. Automatically inspect newly landed files/images in Downloads, Pictures, & WhatsApp Transfers
                                if is_monitored_artifact_path(&path) {
                                    let art_entries = inspect_single_artifact(&path);
                                    if !art_entries.is_empty() {
                                        let mut rec = recent_alerts_arc.lock().unwrap();
                                        evaluate_and_emit(
                                            &app,
                                            &shared_scan,
                                            &storage,
                                            &art_entries,
                                            &HashMap::new(),
                                            toast_enabled.load(Ordering::Relaxed),
                                            &mut rec,
                                        );
                                    }
                                }

                                // 2. Live-tail supported desktop app log files (including WhatsApp applog.txt*)
                                if is_supported_log_file(&path) {
                                    if let Some(new_entries) =
                                        read_appended_lines(&path, &mut file_offsets)
                                    {
                                        let mut rec = recent_alerts_arc.lock().unwrap();
                                        evaluate_and_emit(
                                            &app,
                                            &shared_scan,
                                            &storage,
                                            &new_entries,
                                            &HashMap::new(),
                                            toast_enabled.load(Ordering::Relaxed),
                                            &mut rec,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }

                // 3. In-memory Clipboard Shield (catches copied suspicious WhatsApp links/scams/commands)
                if let Some(clip_entry) = check_clipboard_threat(&mut last_clip_seq) {
                    let mut rec = recent_alerts_arc.lock().unwrap();
                    evaluate_and_emit(
                        &app,
                        &shared_scan,
                        &storage,
                        &[clip_entry],
                        &HashMap::new(),
                        toast_enabled.load(Ordering::Relaxed),
                        &mut rec,
                    );
                }

                // 4. Immediate Windows/WhatsApp/SMS Toast DB inspection when wpndatabase.db(-wal) updates
                let dirty_ready = notif_dirty_since
                    .map(|t| t.elapsed() >= std::time::Duration::from_millis(150))
                    .unwrap_or(false);
                let periodic_ready = last_notif_poll.elapsed() >= std::time::Duration::from_secs(2);
                if dirty_ready || periodic_ready {
                    last_notif_poll = std::time::Instant::now();
                    let cur_sig = wpn_database_signature();
                    let sig_changed = cur_sig != last_wpn_sig;
                    let force_wal_check =
                        last_full_notif_check.elapsed() >= std::time::Duration::from_secs(6);

                    if dirty_ready || sig_changed || force_wal_check {
                        notif_dirty_since = None;
                        last_wpn_sig = cur_sig;
                        last_full_notif_check = std::time::Instant::now();

                        let batch = collect_notifications_with_status(35);
                        let now_ms = chrono::Utc::now().timestamp_millis();
                        let mut fresh_notifs = Vec::new();
                        let mut notif_meta: HashMap<String, CollectedNotification> = HashMap::new();
                        let mut new_wa_entries = 0usize;
                        let mut new_sms_entries = 0usize;

                        for item in batch.items {
                            let rec_seen = !seen_notif_records.insert(item.record_key.clone());
                            if rec_seen {
                                continue;
                            }
                            let mem_fp_recent = seen_notif_fps
                                .get(&item.content_fingerprint)
                                .map(|ts| now_ms.saturating_sub(*ts) < NOTIF_CONTENT_DEDUP_TTL_MS)
                                .unwrap_or(false);
                            let db_dup = storage.is_notification_duplicate_or_mark(
                                &item.record_key,
                                &item.content_fingerprint,
                                now_ms,
                                NOTIF_CONTENT_DEDUP_TTL_MS,
                                false,
                            );
                            if mem_fp_recent || db_dup {
                                cumulative_dedup += 1;
                                continue;
                            }
                            if item.entry.source_kind == "sms_notification" {
                                new_sms_entries += 1;
                            } else {
                                new_wa_entries += 1;
                            }
                            seen_notif_fps.insert(item.content_fingerprint.clone(), now_ms);
                            notif_meta.insert(item.entry.id.clone(), item.clone());
                            fresh_notifs.push(item.entry);
                        }

                        if seen_notif_records.len() > 5000 {
                            seen_notif_records.clear();
                        }
                        if seen_notif_fps.len() > 2000 {
                            seen_notif_fps.retain(|_, ts| {
                                now_ms.saturating_sub(*ts) < NOTIF_CONTENT_DEDUP_TTL_MS
                            });
                        }

                        let emitted = if !fresh_notifs.is_empty() {
                            let mut rec = recent_alerts_arc.lock().unwrap();
                            evaluate_and_emit(
                                &app,
                                &shared_scan,
                                &storage,
                                &fresh_notifs,
                                &notif_meta,
                                toast_enabled.load(Ordering::Relaxed),
                                &mut rec,
                            )
                        } else {
                            0
                        };
                        cumulative_alerts += emitted;

                        if emitted > 0 {
                            let now_iso = chrono::Utc::now().to_rfc3339();
                            if let Ok(mut tr) = tracking_arc.lock() {
                                if new_wa_entries > 0 {
                                    tr.wa_desktop_alerts += new_wa_entries;
                                    tr.wa_desktop_last_at = Some(now_iso.clone());
                                }
                                if new_sms_entries > 0 {
                                    tr.sms_alerts += new_sms_entries;
                                    tr.sms_last_at = Some(now_iso);
                                }
                            }
                        }

                        let mut next_status = batch.status;
                        next_status.alerts_generated = cumulative_alerts;
                        next_status.deduplicated_count = cumulative_dedup;

                        let should_emit_status = {
                            let mut st = wa_status_arc.lock().unwrap();
                            let changed = st.db_status != next_status.db_status
                                || st.db_available != next_status.db_available
                                || st.windows_notifications_enabled
                                    != next_status.windows_notifications_enabled
                                || st.whatsapp_notifications_enabled
                                    != next_status.whatsapp_notifications_enabled
                                || st.whatsapp_package_detected
                                    != next_status.whatsapp_package_detected
                                || st.notifications_inspected != next_status.notifications_inspected
                                || st.missing_preview_count != next_status.missing_preview_count
                                || st.truncated_preview_count != next_status.truncated_preview_count
                                || st.sms_package_detected != next_status.sms_package_detected
                                || st.sms_handler_detected != next_status.sms_handler_detected
                                || st.sms_notifications_inspected
                                    != next_status.sms_notifications_inspected
                                || st.sms_missing_preview_count
                                    != next_status.sms_missing_preview_count
                                || st.alerts_generated != next_status.alerts_generated
                                || st.deduplicated_count != next_status.deduplicated_count;
                            *st = next_status.clone();
                            changed
                        };
                        if should_emit_status {
                            let _ = app.emit("guard://whatsapp-status", &next_status);
                            let tr = tracking_arc.lock().unwrap();
                            let snap = build_protection_snapshot(true, &next_status, &tr);
                            let _ = app.emit("guard://protection-status", &snap);
                        }
                    }
                }

                // 5. Poll Windows Events & Browser History every 3 seconds
                if last_evtx_browser_poll.elapsed() >= std::time::Duration::from_secs(3) {
                    last_evtx_browser_poll = std::time::Instant::now();
                    let mut fresh: Vec<LogEntry> = query_windows_event_channels(false, 12)
                        .into_iter()
                        .filter(|e| seen_evtx_ids.insert(e.id.clone()))
                        .collect();
                    let fresh_browser: Vec<LogEntry> = collect_browser_history_entries(25, 10)
                        .into_iter()
                        .filter(|e| seen_browser_ids.insert(e.id.clone()))
                        .collect();
                    fresh.extend(fresh_browser);

                    if !fresh.is_empty() {
                        let mut rec = recent_alerts_arc.lock().unwrap();
                        evaluate_and_emit(
                            &app,
                            &shared_scan,
                            &storage,
                            &fresh,
                            &HashMap::new(),
                            toast_enabled.load(Ordering::Relaxed),
                            &mut rec,
                        );
                    }
                }
            }
        });

        *self.handle.lock().unwrap() = Some(join);
        Ok(())
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(join) = self.handle.lock().unwrap().take() {
            let _ = join.join();
        }
    }
}

fn build_protection_snapshot(
    guard_running: bool,
    wa: &WhatsAppGuardStatus,
    tr: &ProtectionTrackingState,
) -> ProtectionStatusSnapshot {
    let ext_connected = tr.bridge_listening
        && tr
            .ext_last_heartbeat
            .map(|t| t.elapsed() < std::time::Duration::from_secs(EXTENSION_HEARTBEAT_TIMEOUT_SECS))
            .unwrap_or(false);

    let whatsapp_desktop = if !guard_running {
        SourceMonitorStatus {
            id: "whatsapp_desktop".into(),
            name: "WhatsApp Desktop".into(),
            channel: "windows_notifications".into(),
            state: "standby".into(),
            status_label: "Paused".into(),
            detail: "Real-Time Guard is paused.".into(),
            inspected_count: wa.notifications_inspected,
            threats_detected: tr.wa_desktop_alerts,
            last_inspected_at: tr.wa_desktop_last_at.clone().or_else(|| wa.last_checked_at.clone()),
            missing_preview_count: wa.missing_preview_count,
            truncated_preview_count: wa.truncated_preview_count,
        }
    } else if !wa.db_available {
        SourceMonitorStatus {
            id: "whatsapp_desktop".into(),
            name: "WhatsApp Desktop".into(),
            channel: "windows_notifications".into(),
            state: "unavailable".into(),
            status_label: "Unavailable".into(),
            detail: wa.status_message.clone(),
            inspected_count: wa.notifications_inspected,
            threats_detected: tr.wa_desktop_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.missing_preview_count,
            truncated_preview_count: wa.truncated_preview_count,
        }
    } else if wa.windows_notifications_enabled == Some(false)
        || wa.whatsapp_notifications_enabled == Some(false)
    {
        SourceMonitorStatus {
            id: "whatsapp_desktop".into(),
            name: "WhatsApp Desktop".into(),
            channel: "windows_notifications".into(),
            state: "disabled".into(),
            status_label: "Disabled in Windows".into(),
            detail: wa.status_message.clone(),
            inspected_count: wa.notifications_inspected,
            threats_detected: tr.wa_desktop_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.missing_preview_count,
            truncated_preview_count: wa.truncated_preview_count,
        }
    } else if !wa.whatsapp_package_detected {
        SourceMonitorStatus {
            id: "whatsapp_desktop".into(),
            name: "WhatsApp Desktop".into(),
            channel: "windows_notifications".into(),
            state: "standby".into(),
            status_label: "Waiting for WhatsApp".into(),
            detail: wa.status_message.clone(),
            inspected_count: wa.notifications_inspected,
            threats_detected: tr.wa_desktop_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.missing_preview_count,
            truncated_preview_count: wa.truncated_preview_count,
        }
    } else {
        SourceMonitorStatus {
            id: "whatsapp_desktop".into(),
            name: "WhatsApp Desktop".into(),
            channel: "windows_notifications".into(),
            state: "active".into(),
            status_label: "Active (Visible Toasts)".into(),
            detail: wa.status_message.clone(),
            inspected_count: wa.notifications_inspected,
            threats_detected: tr.wa_desktop_alerts,
            last_inspected_at: tr.wa_desktop_last_at.clone().or_else(|| wa.last_checked_at.clone()),
            missing_preview_count: wa.missing_preview_count,
            truncated_preview_count: wa.truncated_preview_count,
        }
    };

    let whatsapp_web = if !guard_running {
        SourceMonitorStatus {
            id: "whatsapp_web".into(),
            name: "WhatsApp Web".into(),
            channel: "browser_extension".into(),
            state: "standby".into(),
            status_label: "Paused".into(),
            detail: "Real-Time Guard is paused.".into(),
            inspected_count: tr.wa_web_inspected,
            threats_detected: tr.wa_web_alerts,
            last_inspected_at: tr.wa_web_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    } else if !ext_connected {
        SourceMonitorStatus {
            id: "whatsapp_web".into(),
            name: "WhatsApp Web".into(),
            channel: "browser_extension".into(),
            state: "disconnected".into(),
            status_label: "Disconnected".into(),
            detail: "Connect and pair the Chrome/Edge extension to monitor WhatsApp Web.".into(),
            inspected_count: tr.wa_web_inspected,
            threats_detected: tr.wa_web_alerts,
            last_inspected_at: tr.wa_web_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    } else if tr.ext_wa_web_active {
        SourceMonitorStatus {
            id: "whatsapp_web".into(),
            name: "WhatsApp Web".into(),
            channel: "browser_extension".into(),
            state: "active".into(),
            status_label: "Active (Pre-Click + Link Block)".into(),
            detail: "Monitoring newly displayed WhatsApp Web messages and blocking flagged links in the browser DOM.".into(),
            inspected_count: tr.wa_web_inspected,
            threats_detected: tr.wa_web_alerts,
            last_inspected_at: tr.wa_web_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    } else {
        SourceMonitorStatus {
            id: "whatsapp_web".into(),
            name: "WhatsApp Web".into(),
            channel: "browser_extension".into(),
            state: "standby".into(),
            status_label: "Standby (Tab Not Open)".into(),
            detail: "Extension connected. Open web.whatsapp.com in Chrome or Edge to inspect incoming messages.".into(),
            inspected_count: tr.wa_web_inspected,
            threats_detected: tr.wa_web_alerts,
            last_inspected_at: tr.wa_web_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    };

    let gmail = if !guard_running {
        SourceMonitorStatus {
            id: "gmail".into(),
            name: "Gmail (Web)".into(),
            channel: "browser_extension".into(),
            state: "standby".into(),
            status_label: "Paused".into(),
            detail: "Real-Time Guard is paused.".into(),
            inspected_count: tr.gmail_inspected,
            threats_detected: tr.gmail_alerts,
            last_inspected_at: tr.gmail_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    } else if !ext_connected {
        SourceMonitorStatus {
            id: "gmail".into(),
            name: "Gmail (Web)".into(),
            channel: "browser_extension".into(),
            state: "disconnected".into(),
            status_label: "Disconnected".into(),
            detail: "Connect and pair the Chrome/Edge extension to monitor Gmail.".into(),
            inspected_count: tr.gmail_inspected,
            threats_detected: tr.gmail_alerts,
            last_inspected_at: tr.gmail_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    } else if tr.ext_gmail_active {
        SourceMonitorStatus {
            id: "gmail".into(),
            name: "Gmail (Web)".into(),
            channel: "browser_extension".into(),
            state: "active".into(),
            status_label: "Active (Pre-Click + Link Block)".into(),
            detail: "Inspecting newly displayed Gmail emails and highlighting/blocking flagged links directly in Gmail.".into(),
            inspected_count: tr.gmail_inspected,
            threats_detected: tr.gmail_alerts,
            last_inspected_at: tr.gmail_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    } else {
        SourceMonitorStatus {
            id: "gmail".into(),
            name: "Gmail (Web)".into(),
            channel: "browser_extension".into(),
            state: "standby".into(),
            status_label: "Standby (Tab Not Open)".into(),
            detail: "Extension connected. Open mail.google.com in Chrome or Edge to inspect incoming emails.".into(),
            inspected_count: tr.gmail_inspected,
            threats_detected: tr.gmail_alerts,
            last_inspected_at: tr.gmail_last_at.clone(),
            missing_preview_count: 0,
            truncated_preview_count: 0,
        }
    };

    let sms_phone_link = if !guard_running {
        SourceMonitorStatus {
            id: "sms_phone_link".into(),
            name: "SMS (Phone Link)".into(),
            channel: "windows_notifications".into(),
            state: "standby".into(),
            status_label: "Paused".into(),
            detail: "Real-Time Guard is paused.".into(),
            inspected_count: wa.sms_notifications_inspected,
            threats_detected: tr.sms_alerts,
            last_inspected_at: tr.sms_last_at.clone().or_else(|| wa.last_checked_at.clone()),
            missing_preview_count: wa.sms_missing_preview_count,
            truncated_preview_count: wa.sms_truncated_preview_count,
        }
    } else if !wa.db_available {
        SourceMonitorStatus {
            id: "sms_phone_link".into(),
            name: "SMS (Phone Link)".into(),
            channel: "windows_notifications".into(),
            state: "unavailable".into(),
            status_label: "Unavailable".into(),
            detail: wa.sms_status_message.clone(),
            inspected_count: wa.sms_notifications_inspected,
            threats_detected: tr.sms_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.sms_missing_preview_count,
            truncated_preview_count: wa.sms_truncated_preview_count,
        }
    } else if wa.windows_notifications_enabled == Some(false)
        || wa.sms_notifications_enabled == Some(false)
    {
        SourceMonitorStatus {
            id: "sms_phone_link".into(),
            name: "SMS (Phone Link)".into(),
            channel: "windows_notifications".into(),
            state: "disabled".into(),
            status_label: "Disabled in Windows".into(),
            detail: wa.sms_status_message.clone(),
            inspected_count: wa.sms_notifications_inspected,
            threats_detected: tr.sms_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.sms_missing_preview_count,
            truncated_preview_count: wa.sms_truncated_preview_count,
        }
    } else if !wa.sms_package_detected && !wa.sms_handler_detected {
        SourceMonitorStatus {
            id: "sms_phone_link".into(),
            name: "SMS (Phone Link)".into(),
            channel: "windows_notifications".into(),
            state: "unavailable".into(),
            status_label: "Unavailable".into(),
            detail: wa.sms_status_message.clone(),
            inspected_count: wa.sms_notifications_inspected,
            threats_detected: tr.sms_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.sms_missing_preview_count,
            truncated_preview_count: wa.sms_truncated_preview_count,
        }
    } else if !wa.sms_handler_detected {
        SourceMonitorStatus {
            id: "sms_phone_link".into(),
            name: "SMS (Phone Link)".into(),
            channel: "windows_notifications".into(),
            state: "unavailable".into(),
            status_label: "Not Connected".into(),
            detail: wa.sms_status_message.clone(),
            inspected_count: wa.sms_notifications_inspected,
            threats_detected: tr.sms_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.sms_missing_preview_count,
            truncated_preview_count: wa.sms_truncated_preview_count,
        }
    } else if wa.sms_notifications_inspected == 0 {
        SourceMonitorStatus {
            id: "sms_phone_link".into(),
            name: "SMS (Phone Link)".into(),
            channel: "windows_notifications".into(),
            state: "standby".into(),
            status_label: "Waiting for SMS Toasts".into(),
            detail: wa.sms_status_message.clone(),
            inspected_count: wa.sms_notifications_inspected,
            threats_detected: tr.sms_alerts,
            last_inspected_at: wa.last_checked_at.clone(),
            missing_preview_count: wa.sms_missing_preview_count,
            truncated_preview_count: wa.sms_truncated_preview_count,
        }
    } else {
        SourceMonitorStatus {
            id: "sms_phone_link".into(),
            name: "SMS (Phone Link)".into(),
            channel: "windows_notifications".into(),
            state: "active".into(),
            status_label: "Active (Visible Toasts)".into(),
            detail: wa.sms_status_message.clone(),
            inspected_count: wa.sms_notifications_inspected,
            threats_detected: tr.sms_alerts,
            last_inspected_at: tr.sms_last_at.clone().or_else(|| wa.last_checked_at.clone()),
            missing_preview_count: wa.sms_missing_preview_count,
            truncated_preview_count: wa.sms_truncated_preview_count,
        }
    };

    let extension = ExtensionStatus {
        connected: ext_connected,
        bridge_listening: tr.bridge_listening,
        bridge_url: if tr.bridge_url.is_empty() {
            "http://127.0.0.1:47821".to_string()
        } else {
            tr.bridge_url.clone()
        },
        bridge_error: tr.bridge_error.clone(),
        browsers_seen: tr.ext_browsers.iter().cloned().collect(),
        extension_version: tr.ext_version.clone(),
        last_heartbeat_at: tr.ext_last_heartbeat_iso.clone(),
        whatsapp_web_tab_active: ext_connected && tr.ext_wa_web_active,
        gmail_tab_active: ext_connected && tr.ext_gmail_active,
        blocked_clicks_count: tr.ext_blocked_clicks,
    };

    ProtectionStatusSnapshot {
        whatsapp_desktop,
        whatsapp_web,
        gmail,
        sms_phone_link,
        extension,
        db_status: wa.db_status.clone(),
        db_available: wa.db_available,
        windows_notifications_enabled: wa.windows_notifications_enabled,
        deduplicated_count: wa.deduplicated_count,
        updated_at: chrono::Utc::now().to_rfc3339(),
        diagnostics: tr.diagnostics.iter().cloned().collect(),
    }
}

fn is_wpn_database_file(path: &Path) -> bool {
    let low = path.to_string_lossy().to_ascii_lowercase();
    low.contains("\\microsoft\\windows\\notifications\\wpndatabase.db")
}

fn fnv1a_sig(s: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn severity_for_finding(f: &Finding) -> Severity {
    if let Some(ref s) = f.severity {
        return s.clone();
    }
    if let Some(rf) = f.red_flags.first() {
        return rf.severity.clone();
    }
    if f.verdict == Verdict::Dangerous || f.risk_score >= 70 {
        Severity::High
    } else if f.verdict == Verdict::Suspicious || f.risk_score >= 40 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

fn read_appended_lines(
    path: &PathBuf,
    offsets: &mut HashMap<PathBuf, u64>,
) -> Option<Vec<LogEntry>> {
    let meta = std::fs::metadata(path).ok()?;
    let len = meta.len();
    let prev = offsets.get(path).copied();

    let start = match prev {
        Some(p) if len > p => p,
        Some(p) if len < p => 0,
        Some(_) => return None,
        None => {
            offsets.insert(path.clone(), len);
            len.saturating_sub(16 * 1024)
        }
    };

    let to_read = (len - start).min(128 * 1024) as usize;
    if to_read == 0 {
        return None;
    }

    let mut f = File::open(path).ok()?;
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = vec![0u8; to_read];
    let n = f.read(&mut buf).ok()?;
    offsets.insert(path.clone(), start + n as u64);

    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    let app_name = infer_file_app(path);
    let path_str = path.to_string_lossy().to_string();
    let entries = parse_plain_log_text(&text, &app_name, &path_str, 200);
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

fn evaluate_and_emit(
    app: &AppHandle,
    shared_scan: &Arc<Mutex<Option<ScanResponse>>>,
    storage: &Arc<Storage>,
    entries: &[LogEntry],
    notif_meta: &HashMap<String, CollectedNotification>,
    toast_enabled: bool,
    recent_alert_times: &mut HashMap<String, std::time::Instant>,
) -> usize {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let run_id = format!("LIVE-{now_ms}");
    let analysis = analyze_entries(&run_id, entries);

    if !entries.is_empty() {
        let _ = app.emit("guard://entries", entries.iter().take(30).collect::<Vec<_>>());
    }

    let mut emitted_alerts = 0usize;
    let mut consolidated_msg_alerts: HashMap<String, LiveAlertEvent> = HashMap::new();
    let mut non_msg_alerts: Vec<(LiveAlertEvent, Finding)> = Vec::new();

    for (idx, mut f) in analysis.findings.into_iter().enumerate() {
        if f.verdict == Verdict::Safe {
            continue;
        }
        let full_sig = fnv1a_sig(&format!(
            "{}|{}|{}|{}",
            f.what_we_found,
            f.detected_urls.join(","),
            f.source_app,
            f.title
        ));
        let dedup_key = format!("{}:{}:{}:{}", f.category, f.source_app, f.title, full_sig);
        let recently_sent = recent_alert_times
            .get(&dedup_key)
            .map(|t| t.elapsed() < std::time::Duration::from_secs(120))
            .unwrap_or(false);
        if recently_sent {
            continue;
        }
        recent_alert_times.insert(dedup_key, std::time::Instant::now());
        f.id = format!("LIVE-{now_ms}-{idx}");

        let matching_entries: Vec<LogEntry> = entries
            .iter()
            .filter(|e| f.evidence_entry_ids.contains(&e.id))
            .cloned()
            .collect();

        // Merge into shared AppState.last_scan so "Explain with Local GGUF" & KPIs work live!
        let mut live_counts = (1usize, 0usize, 0usize, 80u8, "B".to_string());
        if let Ok(mut guard) = shared_scan.lock() {
            if let Some(scan) = guard.as_mut() {
                for ev in &matching_entries {
                    if !scan.entries.iter().any(|x| x.id == ev.id) {
                        scan.entries.insert(0, ev.clone());
                    }
                }
                if scan.entries.len() > 4500 {
                    scan.entries.truncate(4500);
                }
                scan.findings.insert(0, f.clone());
                let (d_cnt, s_cnt, _ok_cnt, score, grade) =
                    recompute_hygiene_score(&scan.findings);
                scan.summary.findings_count = scan.findings.len();
                scan.summary.dangerous_count = d_cnt;
                scan.summary.suspicious_count = s_cnt;
                scan.summary.overall_score = score;
                scan.summary.grade = grade.clone();
                live_counts = (scan.findings.len(), d_cnt, s_cnt, score, grade);
            }
        }

        let _ = storage.save_live_finding(&f);

        let live_finding = LiveFindingEvent {
            finding: f.clone(),
            entries: matching_entries.clone(),
            findings_count: live_counts.0,
            dangerous_count: live_counts.1,
            suspicious_count: live_counts.2,
            overall_score: live_counts.3,
            grade: live_counts.4,
        };
        let _ = app.emit("guard://finding", &live_finding);

        let sev = severity_for_finding(&f);
        let first_msg_entry = matching_entries.iter().find(|e| {
            matches!(
                e.source_kind.as_str(),
                "whatsapp_notification" | "whatsapp_web" | "gmail_email" | "sms_notification"
            )
        });

        if let Some(msg_entry) = first_msg_entry {
            let meta = notif_meta.get(&msg_entry.id);
            let is_truncated = meta.map(|m| m.is_truncated).unwrap_or(false);
            let mut urls_set: BTreeSet<String> = f.detected_urls.iter().cloned().collect();
            if let Some(m) = meta {
                for u in &m.detected_urls {
                    urls_set.insert(u.clone());
                }
            }
            let urls_vec: Vec<String> = urls_set.into_iter().collect();
            let group_key = meta
                .map(|m| m.content_fingerprint.clone())
                .unwrap_or_else(|| msg_entry.id.clone());

            let default_alert_title = match msg_entry.source_kind.as_str() {
                "gmail_email" => "Gmail Pre-Click Phishing Threat Detected",
                "sms_notification" => "SMS (Phone Link) Pre-Click Threat Detected",
                "whatsapp_web" => "WhatsApp Web Pre-Click Threat Detected",
                _ => "WhatsApp Pre-Click Threat Detected",
            };

            consolidated_msg_alerts
                .entry(group_key)
                .and_modify(|existing| {
                    if f.risk_score > existing.risk_score {
                        existing.risk_score = f.risk_score;
                        existing.verdict = f.verdict.clone();
                        existing.title = f.title.clone();
                        existing.finding_id = f.id.clone();
                    }
                    if severity_rank(&sev)
                        > severity_rank(existing.severity.as_ref().unwrap_or(&Severity::Low))
                    {
                        existing.severity = Some(sev.clone());
                    }
                    let mut merged_urls: BTreeSet<String> =
                        existing.detected_urls.iter().cloned().collect();
                    for u in &urls_vec {
                        merged_urls.insert(u.clone());
                    }
                    existing.detected_urls = merged_urls.into_iter().collect();
                    if !existing.reason.contains(&f.what_we_found) {
                        existing.reason = format!("{} | {}", existing.reason, f.what_we_found);
                    }
                    existing.summary = existing.reason.clone();
                    existing.is_truncated_preview = existing.is_truncated_preview || is_truncated;
                })
                .or_insert_with(|| LiveAlertEvent {
                    id: f.id.clone(),
                    timestamp: f.last_seen.clone(),
                    source_app: f.source_app.clone(),
                    source_kind: Some(msg_entry.source_kind.clone()),
                    source_path: msg_entry.source_path.clone(),
                    category: f.category.clone(),
                    finding_id: f.id.clone(),
                    title: default_alert_title.to_string(),
                    verdict: f.verdict.clone(),
                    risk_score: f.risk_score,
                    summary: f.what_we_found.clone(),
                    severity: Some(sev),
                    detected_urls: urls_vec,
                    reason: f.what_we_found.clone(),
                    pre_click: true,
                    is_truncated_preview: is_truncated,
                });
        } else {
            let alert = LiveAlertEvent {
                id: f.id.clone(),
                timestamp: f.last_seen.clone(),
                source_app: f.source_app.clone(),
                source_kind: f.source_kind.clone(),
                source_path: entries
                    .first()
                    .map(|e| e.source_path.clone())
                    .unwrap_or_default(),
                category: f.category.clone(),
                finding_id: f.id.clone(),
                title: f.title.clone(),
                verdict: f.verdict.clone(),
                risk_score: f.risk_score,
                summary: f.what_we_found.clone(),
                severity: Some(sev),
                detected_urls: f.detected_urls.clone(),
                reason: f.what_we_found.clone(),
                pre_click: false,
                is_truncated_preview: false,
            };
            non_msg_alerts.push((alert, f));
        }
    }

    for (_, alert) in consolidated_msg_alerts {
        let _ = app.emit("guard://alert", &alert);
        emitted_alerts += 1;
        let should_toast = alert.verdict == Verdict::Dangerous || alert.risk_score >= 32;
        if toast_enabled && should_toast {
            let url_note = if let Some(first_url) = alert.detected_urls.first() {
                format!(" | URL (not opened): {first_url}")
            } else {
                String::new()
            };
            let _ = app
                .notification()
                .builder()
                .title(format!(
                    "CYBERSECURE Alert ({:?}): {}",
                    alert.verdict, alert.source_app
                ))
                .body(format!("{} — {}{}", alert.title, alert.reason, url_note))
                .show();
        }
    }

    for (alert, f) in non_msg_alerts {
        let _ = app.emit("guard://alert", &alert);
        emitted_alerts += 1;
        let from_live_user_channel = f.source_app.contains("WhatsApp")
            || f.source_app.contains("Gmail")
            || f.source_app.contains("Phone Link")
            || f.source_app.contains("Clipboard")
            || f.source_app.contains("QR")
            || f.source_app.contains("Downloads");
        let should_toast = f.verdict == Verdict::Dangerous
            || (f.risk_score >= 50
                && matches!(f.category.as_str(), "link" | "qr" | "download" | "security"))
            || (from_live_user_channel
                && f.risk_score >= 32
                && matches!(f.category.as_str(), "link" | "qr" | "download" | "security"));
        if toast_enabled && should_toast {
            let _ = app
                .notification()
                .builder()
                .title(format!("CYBERSECURE Alert ({:?}): {}", f.verdict, f.source_app))
                .body(format!("{} — {}", f.title, f.what_we_found))
                .show();
        }
    }

    if recent_alert_times.len() > 2000 {
        recent_alert_times.retain(|_, t| t.elapsed() < std::time::Duration::from_secs(600));
    }

    emitted_alerts
}

#[cfg(windows)]
fn current_clipboard_seq() -> u32 {
    unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() }
}

#[cfg(not(windows))]
fn current_clipboard_seq() -> u32 {
    0
}

#[cfg(windows)]
fn check_clipboard_threat(last_seq: &mut u32) -> Option<LogEntry> {
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;
    let seq = unsafe { GetClipboardSequenceNumber() };
    if seq == 0 || seq == *last_seq {
        return None;
    }
    *last_seq = seq;

    let copied_text: Option<String> = unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let mut text_out = None;
        let handle = GetClipboardData(CF_UNICODETEXT);
        if !handle.is_null() {
            let ptr = GlobalLock(handle) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while len < 4096 && *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                text_out = Some(String::from_utf16_lossy(slice));
                GlobalUnlock(handle);
            }
        }
        CloseClipboard();
        text_out
    };

    let raw = copied_text?;
    let trimmed = raw.trim();
    if trimmed.len() < 8
        || trimmed.starts_with("CYBERSECURE Alert")
        || !notification_looks_actionable(trimmed)
    {
        return None;
    }

    let now = chrono::Utc::now();
    let snippet: String = trimmed.chars().take(600).collect();
    Some(build_artifact_entry(
        "Clipboard Shield",
        "Windows Clipboard (In-Memory)",
        "clipboard",
        now.to_rfc3339(),
        now.timestamp_millis(),
        LogLevel::Warning,
        "Clipboard Threat",
        format!("Copied Message / Link: {snippet}"),
        seq as usize,
        true,
    ))
}

#[cfg(not(windows))]
fn check_clipboard_threat(_last_seq: &mut u32) -> Option<LogEntry> {
    None
}
