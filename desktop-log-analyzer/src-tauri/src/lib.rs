pub mod analyzer;
pub mod artifacts;
pub mod bridge;
pub mod discovery;
pub mod export;
pub mod local_ai;
pub mod models;
pub mod parser;
pub mod privacy;
pub mod privilege;
pub mod storage;
pub mod watcher;

use analyzer::analyze_entries;
use bridge::ExtensionBridge;
use discovery::{
    collect_entries_from_files, discover_sources, expand_custom_paths, query_windows_event_channels,
};
use export::export_report_to_file;
use local_ai::{get_model_presets, scan_local_gguf_models, LocalAiEngine};
use models::{
    AiStatus, AppSettings, DiscoveredGgufModel, GgufModelPreset, LogEntry, LogSourceInfo,
    ProtectionStatusSnapshot, SavedScanRun, ScanResponse, ScanSummary, WhatsAppGuardStatus,
};
use privilege::{
    collect_protected_logs_via_uac, extract_cli_analyze_target, handle_elevated_cli_if_present,
    is_elevated, set_explorer_context_menu, set_windows_autostart, started_minimized,
};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use storage::Storage;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State};
use watcher::GuardController;

pub struct AppState {
    pub storage: Arc<Storage>,
    pub guard: Arc<GuardController>,
    pub bridge: Arc<ExtensionBridge>,
    pub ai: Arc<LocalAiEngine>,
    pub settings: Mutex<AppSettings>,
    pub last_scan: Arc<Mutex<Option<ScanResponse>>>,
    pub initial_target: Mutex<Option<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitialContext {
    pub is_elevated: bool,
    pub settings: AppSettings,
    pub initial_target: Option<String>,
    pub history: Vec<SavedScanRun>,
    pub ai_status: AiStatus,
    pub guard_running: bool,
    pub data_dir: String,
    pub whatsapp_status: WhatsAppGuardStatus,
    pub protection_status: ProtectionStatusSnapshot,
    pub bridge_token: String,
}

#[tauri::command]
fn get_initial_context(app: AppHandle, state: State<'_, AppState>) -> Result<InitialContext, String> {
    let settings = state.settings.lock().unwrap().clone();
    let history = state.storage.list_scan_runs(25)?;
    let initial_target = state.initial_target.lock().unwrap().take();
    let mut whatsapp_status = state.guard.get_whatsapp_status();
    if whatsapp_status.db_status == "uninitialized" {
        whatsapp_status = state.guard.refresh_whatsapp_status(Some(&app));
    }
    let protection_status = state.guard.get_protection_status();
    Ok(InitialContext {
        is_elevated: is_elevated(),
        settings,
        initial_target,
        history,
        ai_status: state.ai.get_status(),
        guard_running: state.guard.is_running(),
        data_dir: state.storage.data_dir().to_string_lossy().to_string(),
        whatsapp_status,
        protection_status,
        bridge_token: state.bridge.current_token(),
    })
}

#[tauri::command]
fn get_whatsapp_guard_status(app: AppHandle, state: State<'_, AppState>) -> WhatsAppGuardStatus {
    state.guard.refresh_whatsapp_status(Some(&app))
}

#[tauri::command]
fn get_protection_status(app: AppHandle, state: State<'_, AppState>) -> ProtectionStatusSnapshot {
    let _ = state.guard.refresh_whatsapp_status(Some(&app));
    state.guard.get_protection_status()
}

#[tauri::command]
fn regenerate_bridge_token(state: State<'_, AppState>) -> Result<String, String> {
    let tok = state.storage.regenerate_bridge_token()?;
    state.bridge.set_token(tok.clone());
    Ok(tok)
}

#[tauri::command]
fn discover_log_sources() -> Vec<LogSourceInfo> {
    let (sources, _) = discover_sources(is_elevated());
    sources
}

#[tauri::command]
async fn run_auto_scan(
    include_protected_uac: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ScanResponse, String> {
    let (max_lines, toast_enabled) = {
        let s = state.settings.lock().unwrap();
        (s.max_lines_per_file, s.toast_alerts)
    };
    let storage = state.storage.clone();

    let response = tokio::task::spawn_blocking(move || -> Result<ScanResponse, String> {
        let start = std::time::Instant::now();
        let elevated = is_elevated();
        let (mut sources, files) = discover_sources(elevated || include_protected_uac);

        let mut entries: Vec<LogEntry> = collect_entries_from_files(&files, max_lines, None);
        let mut evtx_entries = query_windows_event_channels(elevated, 350);
        entries.append(&mut evtx_entries);
        let mut auto_artifact_entries = artifacts::collect_automatic_entries();
        entries.append(&mut auto_artifact_entries);

        let mut actually_elevated = elevated;
        if include_protected_uac && !elevated {
            let mut protected = collect_protected_logs_via_uac()?;
            entries.append(&mut protected);
            actually_elevated = true;
            for s in &mut sources {
                if s.requires_admin {
                    s.accessible = true;
                }
            }
        }

        // Keep entries chronologically newest-first
        entries.sort_by(|a, b| b.timestamp_epoch_ms.cmp(&a.timestamp_epoch_ms));

        let run_id = format!("SCAN-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
        let analysis = analyze_entries(&run_id, &entries);

        let summary = ScanSummary {
            run_id: run_id.clone(),
            created_at: chrono::Utc::now().to_rfc3339(),
            scope_label: if include_protected_uac {
                "Full Auto-Discovery + Protected Security Logs (Admin)".into()
            } else {
                "Auto-Discovery (Events, Apps, Browser Links, QR & Downloads)".into()
            },
            is_admin_elevated: actually_elevated,
            sources_scanned: sources.len(),
            entries_parsed: entries.len(),
            findings_count: analysis.findings.len(),
            dangerous_count: analysis.dangerous_count,
            suspicious_count: analysis.suspicious_count,
            safe_count: analysis.safe_count,
            overall_score: analysis.overall_score,
            grade: analysis.grade,
            duration_ms: start.elapsed().as_millis() as u64,
        };

        let _ = storage.save_scan(&summary, &analysis.findings);

        // Preserve saved privacy-masked Live Guard findings & entries (e.g., Gmail/WhatsApp Web)
        // in Log Explorer and Overview across auto-scans without re-emitting desktop toasts.
        let mut merged_findings = analysis.findings;
        if let Ok(live_findings) = storage.load_run_findings("LIVE-GUARD") {
            for lf in live_findings {
                if !merged_findings.iter().any(|f| f.id == lf.id) {
                    merged_findings.push(lf);
                }
            }
        }
        if let Ok(live_entries) = storage.load_recent_live_entries(120) {
            for le in live_entries {
                if !entries.iter().any(|e| e.id == le.id) {
                    entries.push(le);
                }
            }
            entries.sort_by(|a, b| b.timestamp_epoch_ms.cmp(&a.timestamp_epoch_ms));
        }

        // Preserve every finding's evidence rows while capping total entries for responsive UI
        let entries = cap_entries_preserving_evidence(entries, &merged_findings, 4000);

        Ok(ScanResponse {
            summary,
            sources,
            findings: merged_findings,
            entries,
            correlations: analysis.correlations,
        })
    })
    .await
    .map_err(|e| format!("Scan task failed: {e}"))??;

    *state.last_scan.lock().unwrap() = Some(response.clone());
    state.guard.refresh_whatsapp_status(Some(&app));
    emit_scan_alerts(&app, &response, toast_enabled);
    Ok(response)
}

#[tauri::command]
async fn analyze_custom_paths(
    paths: Vec<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ScanResponse, String> {
    if paths.is_empty() {
        return Err("No files or folders were provided.".into());
    }
    let (max_lines, toast_enabled) = {
        let s = state.settings.lock().unwrap();
        (s.max_lines_per_file, s.toast_alerts)
    };
    let storage = state.storage.clone();

    let response = tokio::task::spawn_blocking(move || -> Result<ScanResponse, String> {
        let start = std::time::Instant::now();
        let (sources, files) = expand_custom_paths(&paths);
        if files.is_empty() {
            return Err("No supported log, QR image, or downloaded files found in selection.".into());
        }

        let mut entries = collect_entries_from_files(&files, max_lines, None);
        for f in &files {
            let ext = f
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if artifacts::is_image_file(f)
                || matches!(
                    ext.as_str(),
                    "exe" | "msi" | "ps1" | "bat" | "cmd" | "vbs" | "hta" | "scr" | "lnk" | "iso" | "zip"
                )
            {
                entries.extend(artifacts::inspect_single_artifact(f));
            }
        }
        entries.sort_by(|a, b| b.timestamp_epoch_ms.cmp(&a.timestamp_epoch_ms));

        let run_id = format!("DROP-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
        let analysis = analyze_entries(&run_id, &entries);

        let scope_label = if paths.len() == 1 {
            format!("Custom Path: {}", paths[0])
        } else {
            format!("Custom Selection ({} items)", paths.len())
        };

        let summary = ScanSummary {
            run_id: run_id.clone(),
            created_at: chrono::Utc::now().to_rfc3339(),
            scope_label,
            is_admin_elevated: is_elevated(),
            sources_scanned: sources.len(),
            entries_parsed: entries.len(),
            findings_count: analysis.findings.len(),
            dangerous_count: analysis.dangerous_count,
            suspicious_count: analysis.suspicious_count,
            safe_count: analysis.safe_count,
            overall_score: analysis.overall_score,
            grade: analysis.grade,
            duration_ms: start.elapsed().as_millis() as u64,
        };

        let _ = storage.save_scan(&summary, &analysis.findings);

        let entries = cap_entries_preserving_evidence(entries, &analysis.findings, 4000);

        Ok(ScanResponse {
            summary,
            sources,
            findings: analysis.findings,
            entries,
            correlations: analysis.correlations,
        })
    })
    .await
    .map_err(|e| format!("Custom scan task failed: {e}"))??;

    *state.last_scan.lock().unwrap() = Some(response.clone());
    state.guard.refresh_whatsapp_status(Some(&app));
    emit_scan_alerts(&app, &response, toast_enabled);
    Ok(response)
}

fn emit_scan_alerts(app: &AppHandle, response: &ScanResponse, toast_enabled: bool) {
    let high_findings: Vec<&models::Finding> = response
        .findings
        .iter()
        .filter(|f| {
            f.verdict == models::Verdict::Dangerous
                || (f.risk_score >= 50
                    && matches!(f.category.as_str(), "link" | "qr" | "download" | "security"))
        })
        .collect();

    if high_findings.is_empty() {
        return;
    }

    if toast_enabled {
        use tauri_plugin_notification::NotificationExt;
        let top = high_findings[0];
        let _ = app
            .notification()
            .builder()
            .title(format!(
                "CYBERSECURE Scan: {} active finding{}",
                high_findings.len(),
                if high_findings.len() == 1 { "" } else { "s" }
            ))
            .body(format!("[{}] {} — {}", top.source_app, top.title, top.what_we_found))
            .show();
    }
}

#[tauri::command]
fn get_saved_runs(state: State<'_, AppState>) -> Result<Vec<SavedScanRun>, String> {
    state.storage.list_scan_runs(30)
}

#[tauri::command]
fn load_saved_run(run_id: String, state: State<'_, AppState>) -> Result<Vec<models::Finding>, String> {
    state.storage.load_run_findings(&run_id)
}

#[tauri::command]
fn clear_scan_history(state: State<'_, AppState>) -> Result<(), String> {
    state.storage.clear_history()
}

#[tauri::command]
fn update_settings(
    mut new_settings: AppSettings,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppSettings, String> {
    new_settings.guard_user_configured = true;
    let prev = state.settings.lock().unwrap().clone();

    if new_settings.autostart_enabled != prev.autostart_enabled {
        set_windows_autostart(new_settings.autostart_enabled)?;
    }
    if new_settings.explorer_context_menu != prev.explorer_context_menu {
        set_explorer_context_menu(new_settings.explorer_context_menu)?;
    }

    state.guard.set_toast_enabled(new_settings.toast_alerts);
    if new_settings.realtime_guard_enabled && !state.guard.is_running() {
        state
            .guard
            .start(app.clone(), state.last_scan.clone(), state.storage.clone())?;
    } else if !new_settings.realtime_guard_enabled && state.guard.is_running() {
        state.guard.stop();
        state.guard.emit_protection_status(&app);
    }

    state.storage.save_settings(&new_settings)?;
    *state.settings.lock().unwrap() = new_settings.clone();
    Ok(new_settings)
}

#[tauri::command]
fn toggle_realtime_guard(
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    if enabled {
        state
            .guard
            .start(app.clone(), state.last_scan.clone(), state.storage.clone())?;
    } else {
        state.guard.stop();
    }
    state.guard.emit_protection_status(&app);
    let mut settings = state.settings.lock().unwrap().clone();
    settings.realtime_guard_enabled = enabled;
    settings.guard_user_configured = true;
    let _ = state.storage.save_settings(&settings);
    *state.settings.lock().unwrap() = settings;
    Ok(state.guard.is_running())
}

#[tauri::command]
fn export_scan_report(
    format: String,
    mask_pii: bool,
    out_path: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let scan = state
        .last_scan
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "Run a log scan first before exporting a report.".to_string())?;
    let path = PathBuf::from(&out_path);
    export_report_to_file(&scan, &format, mask_pii, &path)?;
    Ok(out_path)
}

#[tauri::command]
fn get_gguf_presets() -> Vec<GgufModelPreset> {
    get_model_presets()
}

#[tauri::command]
fn scan_local_gguf_files() -> Vec<DiscoveredGgufModel> {
    scan_local_gguf_models()
}

#[tauri::command]
async fn download_gguf_preset(
    preset_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DiscoveredGgufModel, String> {
    state.ai.download_preset(&preset_id, app).await
}

#[tauri::command]
async fn load_gguf_model(
    path: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AiStatus, String> {
    let ai = state.ai.clone();
    let p_clone = path.clone();
    let status = tokio::task::spawn_blocking(move || ai.load_model(p_clone, app))
        .await
        .map_err(|e| format!("Load thread error: {e}"))??;

    let mut settings = state.settings.lock().unwrap().clone();
    settings.selected_gguf_path = Some(path);
    let _ = state.storage.save_settings(&settings);
    *state.settings.lock().unwrap() = settings;
    Ok(status)
}

#[tauri::command]
fn get_ai_status(state: State<'_, AppState>) -> AiStatus {
    state.ai.get_status()
}

#[tauri::command]
fn stop_ai_generation(state: State<'_, AppState>) {
    state.ai.stop_generation();
}

#[tauri::command]
fn explain_finding_with_ai(
    finding_id: String,
    custom_question: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let scan = state
        .last_scan
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "No active scan loaded.".to_string())?;
    let finding = scan
        .findings
        .iter()
        .find(|f| f.id == finding_id)
        .ok_or_else(|| format!("Finding {finding_id} not found."))?
        .clone();

    let evidence_lines: Vec<String> = finding
        .evidence_entry_ids
        .iter()
        .take(5)
        .filter_map(|eid| scan.entries.iter().find(|e| &e.id == eid))
        .map(|e| {
            let txt: String = e.masked_message.chars().take(240).collect();
            format!("[{} | {}] {}", e.timestamp, e.level.as_str(), txt)
        })
        .collect();

    let system_prompt = "You are CYBERSECURE AI running locally offline on the user's Windows laptop. Explain log findings in calm, clear, non-technical everyday English with concrete next steps. Keep it concise (under 140 words).";
    let user_prompt = format!(
        "Finding: {} (App: {}, Verdict: {:?}, Risk: {}/100)\nSummary: {}\nSample PII-masked log lines:\n{}\n\n{}",
        finding.title,
        finding.source_app,
        finding.verdict,
        finding.risk_score,
        finding.what_we_found,
        evidence_lines.join("\n"),
        custom_question.unwrap_or_else(|| "Explain in plain English what happened, whether the user is at risk, and the exact top 2 steps to take.".into())
    );

    let req_id = format!("REQ-{}", chrono::Utc::now().timestamp_millis());
    let storage = state.storage.clone();
    let f_id = finding.id.clone();

    state
        .ai
        .generate_async(req_id.clone(), system_prompt.into(), user_prompt, 240, app, move |text| {
            let _ = storage.update_finding_ai(&f_id, &text);
        })?;

    Ok(req_id)
}

#[tauri::command]
fn explain_overview_with_ai(
    custom_focus: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let scan = state
        .last_scan
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "Run an auto-scan or wait for Live Guard before summarizing the overview.".to_string())?;

    let top_findings: Vec<String> = scan
        .findings
        .iter()
        .take(8)
        .map(|f| {
            let tag = if f.id.starts_with("LIVE-") { "LIVE-ALERT" } else { "SCAN" };
            let detail: String = f.what_we_found.chars().take(180).collect();
            format!(
                "- [{tag} | {:?} {}/100 | {} | {}] {}: {}",
                f.verdict, f.risk_score, f.category, f.source_app, f.title, detail
            )
        })
        .collect();

    let system_prompt = "You are CYBERSECURE AI running 100% offline inside a Windows security dashboard. Give a clear, plain-English overview briefing strictly grounded in the provided PII-masked telemetry. Do not invent facts.";
    let focus_line = custom_focus
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Give a concise 3-part overview: (1) Overall PC safety verdict right now, (2) Real-time WhatsApp/link/QR/download or critical threats vs background noise, and (3) Top 3 actions to take first.".into());
    let user_prompt = format!(
        "Device Overview Metrics:\n- Hygiene Score: {}/100 (Grade {})\n- Sources Monitored: {}\n- Entries Analyzed: {}\n- Findings: {} total ({} Dangerous, {} Suspicious)\n\nTop Findings & Live Alerts:\n{}\n\nTask: {}",
        scan.summary.overall_score,
        scan.summary.grade,
        scan.summary.sources_scanned,
        scan.summary.entries_parsed,
        scan.summary.findings_count,
        scan.summary.dangerous_count,
        scan.summary.suspicious_count,
        if top_findings.is_empty() {
            "No security threats, suspicious links, or crashes detected.".to_string()
        } else {
            top_findings.join("\n")
        },
        focus_line
    );

    let req_id = format!("OVW-{}", chrono::Utc::now().timestamp_millis());
    state
        .ai
        .generate_async(req_id.clone(), system_prompt.into(), user_prompt, 240, app, |_| {})?;
    Ok(req_id)
}

#[tauri::command]
fn ask_ai_about_logs(
    question: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let scan_opt = state.last_scan.lock().unwrap().clone();
    let context = if let Some(scan) = scan_opt {
        let top_findings: Vec<String> = scan
            .findings
            .iter()
            .take(6)
            .map(|f| format!("- [{:?} {}] {}: {}", f.verdict, f.risk_score, f.source_app, f.title))
            .collect();
        let top_errors: Vec<String> = scan
            .entries
            .iter()
            .filter(|e| e.level.is_problem())
            .take(8)
            .map(|e| {
                let msg: String = e.masked_message.chars().take(180).collect();
                format!("[{} | {}] {}", e.source_app, e.level.as_str(), msg)
            })
            .collect();
        format!(
            "Scan score: {}/100 ({}). Entries parsed: {}. Top findings:\n{}\nRecent error samples:\n{}",
            scan.summary.overall_score,
            scan.summary.grade,
            scan.summary.entries_parsed,
            if top_findings.is_empty() {
                "None".into()
            } else {
                top_findings.join("\n")
            },
            if top_errors.is_empty() {
                "None".into()
            } else {
                top_errors.join("\n")
            }
        )
    } else {
        "No scan has been run yet.".to_string()
    };

    let system_prompt = "You are CYBERSECURE AI running locally offline inside a Windows desktop log analyzer. Answer the user's question accurately using only the provided PII-masked log context. Give calm, actionable advice.";
    let user_prompt = format!("{context}\n\nUser question: {question}");
    let req_id = format!("CHAT-{}", chrono::Utc::now().timestamp_millis());

    state
        .ai
        .generate_async(req_id.clone(), system_prompt.into(), user_prompt, 280, app, |_| {})?;

    Ok(req_id)
}

pub fn run() {
    // Handle elevated UAC `--collect-protected` subprocess immediately before initializing GUI
    if let Some(code) = handle_elevated_cli_if_present() {
        std::process::exit(code);
    }

    let storage = Arc::new(Storage::init().expect("Failed initializing SQLite local storage"));
    let settings = storage.load_settings();
    let bridge_token = storage
        .get_or_create_bridge_token()
        .unwrap_or_else(|_| "cybersecure-local-bridge-token".to_string());
    let initial_gguf = settings.selected_gguf_path.clone();
    let guard = Arc::new(GuardController::new(settings.toast_alerts));
    let bridge = Arc::new(ExtensionBridge::new(bridge_token));
    let ai = Arc::new(LocalAiEngine::new());
    let initial_target = extract_cli_analyze_target();
    let start_min = started_minimized();
    let start_guard_on_boot = settings.realtime_guard_enabled;

    let last_scan = Arc::new(Mutex::new(None));
    let app_state = AppState {
        storage: storage.clone(),
        guard: guard.clone(),
        bridge: bridge.clone(),
        ai: ai.clone(),
        settings: Mutex::new(settings),
        last_scan: last_scan.clone(),
        initial_target: Mutex::new(initial_target),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .manage(app_state)
        .setup(move |app| {
            let show_i = MenuItem::with_id(app, "show", "Open CYBERSECURE LogGuard", true, None::<&str>)?;
            let scan_i = MenuItem::with_id(app, "quick_scan", "Run Quick Auto-Scan", true, None::<&str>)?;
            let guard_i = MenuItem::with_id(app, "toggle_guard", "Toggle Real-Time Guard", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &scan_i, &guard_i, &quit_i])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("CYBERSECURE AI — Desktop Log Analyzer")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "quick_scan" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                        let _ = app.emit("tray://trigger-scan", ());
                    }
                    "toggle_guard" => {
                        let st = app.state::<AppState>();
                        let now_running = if st.guard.is_running() {
                            st.guard.stop();
                            false
                        } else {
                            let _ = st.guard.start(
                                app.clone(),
                                st.last_scan.clone(),
                                st.storage.clone(),
                            );
                            true
                        };
                        let _ = st.guard.emit_protection_status(&app);
                        let _ = app.emit("tray://guard-toggled", now_running);
                    }
                    "quit" => {
                        let st = app.state::<AppState>();
                        st.bridge.stop();
                        st.guard.stop();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _tray = tray_builder.build(app)?;

            if start_min {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            if start_guard_on_boot {
                let _ = guard.start(app.handle().clone(), last_scan.clone(), storage.clone());
            }
            bridge.start(
                app.handle().clone(),
                guard.clone(),
                last_scan.clone(),
                storage.clone(),
            );
            guard.emit_protection_status(app.handle());

            let auto_gguf = initial_gguf
                .filter(|p| PathBuf::from(p).exists())
                .or_else(|| scan_local_gguf_models().into_iter().next().map(|m| m.path));
            if let Some(gguf_path) = auto_gguf {
                let ai_bg = ai.clone();
                let app_bg = app.handle().clone();
                std::thread::spawn(move || {
                    let _ = ai_bg.load_model(gguf_path, app_bg);
                });
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                let minimize = state.settings.lock().unwrap().minimize_to_tray;
                if minimize && state.guard.is_running() {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_initial_context,
            get_whatsapp_guard_status,
            get_protection_status,
            regenerate_bridge_token,
            discover_log_sources,
            run_auto_scan,
            analyze_custom_paths,
            get_saved_runs,
            load_saved_run,
            clear_scan_history,
            update_settings,
            toggle_realtime_guard,
            export_scan_report,
            get_gguf_presets,
            scan_local_gguf_files,
            download_gguf_preset,
            load_gguf_model,
            get_ai_status,
            stop_ai_generation,
            explain_finding_with_ai,
            explain_overview_with_ai,
            ask_ai_about_logs,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CYBERSECURE LogGuard");
}

pub fn cap_entries_preserving_evidence(
    mut entries: Vec<LogEntry>,
    findings: &[models::Finding],
    limit: usize,
) -> Vec<LogEntry> {
    if entries.len() <= limit {
        return entries;
    }
    let ev_ids: std::collections::HashSet<&str> = findings
        .iter()
        .flat_map(|f| f.evidence_entry_ids.iter().map(|s| s.as_str()))
        .collect();

    let mut kept = Vec::with_capacity(limit);
    let mut extras = Vec::new();
    for e in entries.drain(..) {
        if ev_ids.contains(e.id.as_str()) {
            kept.push(e);
        } else {
            extras.push(e);
        }
    }
    let remaining = limit.saturating_sub(kept.len());
    kept.extend(extras.into_iter().take(remaining));
    kept.sort_by(|a, b| b.timestamp_epoch_ms.cmp(&a.timestamp_epoch_ms));
    kept
}

#[cfg(test)]
mod tests {
    use super::cap_entries_preserving_evidence;
    use crate::models::{Finding, LogEntry, LogLevel, Verdict};

    #[test]
    fn preserves_evidence_across_truncation() {
        let mut entries = Vec::new();
        for i in 0..20 {
            entries.push(LogEntry {
                id: format!("E-{i}"),
                source_app: "App".into(),
                source_path: "app.log".into(),
                source_kind: "app_log".into(),
                timestamp: "2026-11-28T10:00:00Z".into(),
                timestamp_epoch_ms: 20 - i as i64,
                level: LogLevel::Info,
                event_id: None,
                process_name: None,
                pid: None,
                category: "Test".into(),
                message: "msg".into(),
                masked_message: "msg".into(),
                raw_preview: "msg".into(),
                line_number: i + 1,
                has_explicit_timestamp: true,
            });
        }
        let finding = Finding {
            id: "F-1".into(),
            run_id: "R-1".into(),
            created_at: "2026-11-28T10:00:00Z".into(),
            title: "Older evidence".into(),
            category: "crash".into(),
            source_app: "App".into(),
            source_kind: None,
            verdict: Verdict::Suspicious,
            risk_score: 56,
            confidence: 80,
            what_we_found: "found".into(),
            why_it_matters: "why".into(),
            next_steps: vec![],
            red_flags: vec![],
            evidence_entry_ids: vec!["E-19".into()],
            occurrence_count: 1,
            first_seen: "2026-11-28T10:00:00Z".into(),
            last_seen: "2026-11-28T10:00:00Z".into(),
            ai_explanation: None,
            severity: None,
            detected_urls: vec![],
        };
        let capped = cap_entries_preserving_evidence(entries, &[finding], 5);
        assert_eq!(capped.len(), 5);
        assert!(capped.iter().any(|e| e.id == "E-19"));
    }
}
