use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Critical,
    Error,
    Warning,
    Info,
    Debug,
    AuditFailure,
    AuditSuccess,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Critical => "Critical",
            LogLevel::Error => "Error",
            LogLevel::Warning => "Warning",
            LogLevel::Info => "Info",
            LogLevel::Debug => "Debug",
            LogLevel::AuditFailure => "AuditFailure",
            LogLevel::AuditSuccess => "AuditSuccess",
        }
    }

    pub fn is_problem(&self) -> bool {
        matches!(
            self,
            LogLevel::Critical | LogLevel::Error | LogLevel::AuditFailure
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Verdict {
    Safe,
    Suspicious,
    Dangerous,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogSourceInfo {
    pub id: String,
    pub app_name: String,
    pub category: String, // "windows_event" | "app_log" | "wer_crash" | "custom"
    pub path: String,
    pub format: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub latest_modified: String,
    pub accessible: bool,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub id: String,
    pub source_app: String,
    pub source_path: String,
    pub source_kind: String, // "evtx" | "app_log" | "json" | "jsonl" | "csv" | "xml" | "wer" | "plain"
    pub timestamp: String,
    pub timestamp_epoch_ms: i64,
    pub level: LogLevel,
    pub event_id: Option<u32>,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub category: String,
    pub message: String,
    pub masked_message: String,
    pub raw_preview: String,
    pub line_number: usize,
    #[serde(default)]
    pub has_explicit_timestamp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedFlag {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub run_id: String,
    pub created_at: String,
    pub title: String,
    pub category: String, // "security" | "crash" | "anomaly" | "secret_leak" | "correlation"
    pub source_app: String,
    #[serde(default)]
    pub source_kind: Option<String>,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub confidence: u8,
    pub what_we_found: String,
    pub why_it_matters: String,
    pub next_steps: Vec<String>,
    pub red_flags: Vec<RedFlag>,
    pub evidence_entry_ids: Vec<String>,
    pub occurrence_count: usize,
    pub first_seen: String,
    pub last_seen: String,
    pub ai_explanation: Option<String>,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub detected_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCorrelation {
    pub id: String,
    pub window_start: String,
    pub window_end: String,
    pub apps_involved: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    pub finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub run_id: String,
    pub created_at: String,
    pub scope_label: String,
    pub is_admin_elevated: bool,
    pub sources_scanned: usize,
    pub entries_parsed: usize,
    pub findings_count: usize,
    pub dangerous_count: usize,
    pub suspicious_count: usize,
    pub safe_count: usize,
    pub overall_score: u8,
    pub grade: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResponse {
    pub summary: ScanSummary,
    pub sources: Vec<LogSourceInfo>,
    pub findings: Vec<Finding>,
    pub entries: Vec<LogEntry>,
    pub correlations: Vec<TimelineCorrelation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub dark_mode: bool,
    pub elder_mode: bool,
    pub pii_masking: bool,
    pub realtime_guard_enabled: bool,
    #[serde(default)]
    pub guard_user_configured: bool,
    pub minimize_to_tray: bool,
    pub autostart_enabled: bool,
    pub explorer_context_menu: bool,
    pub toast_alerts: bool,
    pub selected_gguf_path: Option<String>,
    pub max_lines_per_file: usize,
    pub analyst_note: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            dark_mode: true,
            elder_mode: false,
            pii_masking: true,
            realtime_guard_enabled: true,
            guard_user_configured: true,
            minimize_to_tray: true,
            autostart_enabled: false,
            explorer_context_menu: false,
            toast_alerts: true,
            selected_gguf_path: None,
            max_lines_per_file: 2500,
            analyst_note: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveAlertEvent {
    pub id: String,
    pub timestamp: String,
    pub source_app: String,
    #[serde(default)]
    pub source_kind: Option<String>,
    pub source_path: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub finding_id: String,
    pub title: String,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub summary: String,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub detected_urls: Vec<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub pre_click: bool,
    #[serde(default)]
    pub is_truncated_preview: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhatsAppGuardStatus {
    pub db_available: bool,
    pub db_status: String, // "ready" | "missing" | "access_denied" | "unreadable" | "schema_unavailable"
    pub db_path: String,
    pub windows_notifications_enabled: Option<bool>,
    pub whatsapp_notifications_enabled: Option<bool>,
    pub whatsapp_package_detected: bool,
    pub notifications_inspected: usize,
    pub missing_preview_count: usize,
    pub truncated_preview_count: usize,
    pub alerts_generated: usize,
    pub deduplicated_count: usize,
    pub last_checked_at: Option<String>,
    pub status_message: String,
    #[serde(default)]
    pub sms_package_detected: bool,
    #[serde(default)]
    pub sms_notifications_enabled: Option<bool>,
    #[serde(default)]
    pub sms_handler_detected: bool,
    #[serde(default)]
    pub sms_notifications_inspected: usize,
    #[serde(default)]
    pub sms_missing_preview_count: usize,
    #[serde(default)]
    pub sms_truncated_preview_count: usize,
    #[serde(default)]
    pub sms_status_message: String,
}

impl Default for WhatsAppGuardStatus {
    fn default() -> Self {
        Self {
            db_available: false,
            db_status: "uninitialized".to_string(),
            db_path: String::new(),
            windows_notifications_enabled: None,
            whatsapp_notifications_enabled: None,
            whatsapp_package_detected: false,
            notifications_inspected: 0,
            missing_preview_count: 0,
            truncated_preview_count: 0,
            alerts_generated: 0,
            deduplicated_count: 0,
            last_checked_at: None,
            status_message: "WhatsApp notification monitor is initializing.".to_string(),
            sms_package_detected: false,
            sms_notifications_enabled: None,
            sms_handler_detected: false,
            sms_notifications_inspected: 0,
            sms_missing_preview_count: 0,
            sms_truncated_preview_count: 0,
            sms_status_message: "SMS (Phone Link) monitor is initializing.".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceMonitorStatus {
    pub id: String,
    pub name: String,
    pub channel: String, // "windows_notifications" | "browser_extension"
    pub state: String,   // "active" | "standby" | "disabled" | "unavailable" | "disconnected"
    pub status_label: String,
    pub detail: String,
    pub inspected_count: usize,
    pub threats_detected: usize,
    pub last_inspected_at: Option<String>,
    pub missing_preview_count: usize,
    pub truncated_preview_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionStatus {
    pub connected: bool,
    pub bridge_listening: bool,
    pub bridge_url: String,
    pub bridge_error: Option<String>,
    pub browsers_seen: Vec<String>,
    pub extension_version: Option<String>,
    pub last_heartbeat_at: Option<String>,
    pub whatsapp_web_tab_active: bool,
    pub gmail_tab_active: bool,
    pub blocked_clicks_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticLogEntry {
    pub timestamp: String,
    pub stage: String,
    pub source: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionStatusSnapshot {
    pub whatsapp_desktop: SourceMonitorStatus,
    pub whatsapp_web: SourceMonitorStatus,
    pub gmail: SourceMonitorStatus,
    pub sms_phone_link: SourceMonitorStatus,
    pub extension: ExtensionStatus,
    pub db_status: String,
    pub db_available: bool,
    pub windows_notifications_enabled: Option<bool>,
    pub deduplicated_count: usize,
    pub updated_at: String,
    #[serde(default)]
    pub diagnostics: Vec<DiagnosticLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionInspectRequest {
    pub source: String, // "whatsapp_web" | "gmail"
    pub message_id: Option<String>,
    pub browser: Option<String>,
    pub sender_display: Option<String>,
    pub sender_email: Option<String>,
    pub subject: Option<String>,
    pub text: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub is_unread_preview: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionInspectResponse {
    pub ok: bool,
    pub guard_running: bool,
    pub source: String,
    pub verdict: Verdict,
    pub severity: Severity,
    pub risk_score: u8,
    pub detected_urls: Vec<String>,
    pub reasons: Vec<String>,
    pub alert_title: Option<String>,
    pub deduplicated: bool,
    pub blocked_by_policy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveFindingEvent {
    pub finding: Finding,
    pub entries: Vec<LogEntry>,
    pub findings_count: usize,
    pub dangerous_count: usize,
    pub suspicious_count: usize,
    pub overall_score: u8,
    pub grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredGgufModel {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub source: String, // "models_dir" | "huggingface" | "ollama_blob" | "downloads" | "custom"
    pub architecture: Option<String>,
    pub quantization: Option<String>,
    pub context_length: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GgufModelPreset {
    pub id: String,
    pub name: String,
    pub filename: String,
    pub architecture: String,
    pub size_label: String,
    pub approx_bytes: u64,
    pub download_url: String,
    pub description: String,
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiStatus {
    pub loaded: bool,
    pub loading: bool,
    pub generating: bool,
    pub model_name: Option<String>,
    pub model_path: Option<String>,
    pub architecture: Option<String>,
    pub vocab_size: Option<usize>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedScanRun {
    pub run_id: String,
    pub created_at: String,
    pub scope_label: String,
    pub sources_scanned: usize,
    pub entries_parsed: usize,
    pub findings_count: usize,
    pub dangerous_count: usize,
    pub suspicious_count: usize,
    pub overall_score: u8,
    pub grade: String,
}
