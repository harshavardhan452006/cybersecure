use crate::analyzer::{analyze_url_risk, detect_message_threat_signals, extract_urls_from_text};
use crate::models::{LogEntry, LogLevel, LogSourceInfo, WhatsAppGuardStatus};
use crate::parser::{decode_bytes_auto, fallback_file_time, filetime_to_iso};
use crate::privacy::{inspect_and_mask, mask_message_pii, mask_url_pii};
use chrono::{DateTime, Utc};
use rusqlite::{types::ValueRef, Connection, OpenFlags};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const IMAGE_EXTS: &[&str] = &["png", "jpg", "jpeg", "webp"];
const RISKY_DOWNLOAD_EXTS: &[&str] = &[
    "exe", "msi", "ps1", "bat", "cmd", "vbs", "vbe", "hta", "scr", "lnk", "iso", "img", "jse",
    "docm", "xlsm", "pptm", "com", "pif", "reg", "apk",
];
const ARCHIVE_EXTS: &[&str] = &["zip", "rar", "7z", "tar", "gz"];

pub fn is_image_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| IMAGE_EXTS.contains(&s.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

pub fn is_whatsapp_artifact_path(path: &Path) -> bool {
    let low = path.to_string_lossy().to_ascii_lowercase();
    if low.contains("contactpictures") || low.contains("\\ebwebview\\") {
        return false;
    }
    if low.contains("5319275a.whatsappdesktop_")
        && (low.contains("\\transfers\\")
            || low.contains("\\tempstate\\")
            || low.contains("\\ac\\temp\\"))
    {
        return true;
    }
    (low.contains("\\whatsapp\\") || low.contains("\\whatsapp desktop\\"))
        && !low.contains("\\cache\\")
        && !low.contains("\\gpucache\\")
}

pub fn is_downloads_or_screenshots_path(path: &Path) -> bool {
    is_monitored_artifact_path(path)
}

pub fn is_monitored_artifact_path(path: &Path) -> bool {
    let low = path.to_string_lossy().to_ascii_lowercase();
    low.contains("\\downloads\\")
        || low.contains("\\pictures\\")
        || is_whatsapp_artifact_path(path)
}

#[allow(clippy::too_many_arguments)]
pub fn build_artifact_entry(
    source_app: &str,
    source_path: &str,
    source_kind: &str,
    timestamp: String,
    timestamp_epoch_ms: i64,
    level: LogLevel,
    category: &str,
    message: String,
    line_number: usize,
    has_explicit_timestamp: bool,
) -> LogEntry {
    let (masked_message, _) = inspect_and_mask(&message);
    let raw_preview: String = message.chars().take(280).collect();
    let hash_seed = format!("{source_kind}:{source_path}:{line_number}:{timestamp}:{raw_preview}");
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in hash_seed.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    LogEntry {
        id: format!("ART-{hash:x}"),
        source_app: source_app.to_string(),
        source_path: source_path.to_string(),
        source_kind: source_kind.to_string(),
        timestamp,
        timestamp_epoch_ms,
        level,
        event_id: None,
        process_name: None,
        pid: None,
        category: category.to_string(),
        message,
        masked_message,
        raw_preview,
        line_number,
        has_explicit_timestamp,
    }
}

#[derive(Debug, Default)]
pub struct ZoneInfo {
    pub zone_id: Option<u32>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

/// Reads Windows NTFS `Zone.Identifier` Alternate Data Stream written automatically
/// by Windows browsers & downloaders when saving files from the Internet.
pub fn read_zone_identifier(path: &Path) -> Option<ZoneInfo> {
    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", path.to_string_lossy());
        let content = std::fs::read_to_string(&ads_path).ok()?;
        let mut info = ZoneInfo::default();
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                match k.trim() {
                    "ZoneId" => info.zone_id = v.trim().parse::<u32>().ok(),
                    "HostUrl" => {
                        let s = v.trim();
                        if !s.is_empty() {
                            info.host_url = Some(s.to_string());
                        }
                    }
                    "ReferrerUrl" => {
                        let s = v.trim();
                        if !s.is_empty() {
                            info.referrer_url = Some(s.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(info)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Automatically decodes QR codes embedded inside PNG/JPG/WebP images on disk.
pub fn decode_qr_from_image(path: &Path) -> Vec<String> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Vec::new();
    };
    if meta.len() == 0 || meta.len() > 8_000_000 {
        return Vec::new();
    }
    let Ok(dyn_img) = image::open(path) else {
        return Vec::new();
    };
    let gray = dyn_img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    let mut payloads = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let clean = content.trim().to_string();
            if !clean.is_empty() && !payloads.contains(&clean) {
                payloads.push(clean);
            }
        }
    }
    payloads
}

/// Inspects a single newly arrived file in Downloads or Screenshots (used by both auto-scan and Real-Time Guard).
pub fn inspect_single_artifact(path: &Path) -> Vec<LogEntry> {
    let mut out = Vec::new();
    if !path.is_file() {
        return out;
    }

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".into());
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        ext.as_str(),
        "db" | "db-wal" | "db-shm" | "sqlite" | "ldb" | "tmp" | "crdownload" | "opdownload" | "part"
    ) {
        return out;
    }
    let path_str = path.to_string_lossy().to_string();
    let (ts, epoch) = fallback_file_time(path);
    let is_whatsapp = is_whatsapp_artifact_path(path);

    // 1. Check Zone.Identifier / risky download / WhatsApp transfer attributes
    let zone = read_zone_identifier(path);
    let is_risky_ext = RISKY_DOWNLOAD_EXTS.contains(&ext.as_str());
    let is_archive = ARCHIVE_EXTS.contains(&ext.as_str());
    let has_double_ext = detect_double_extension(&file_name);

    if zone.is_some() || is_risky_ext || has_double_ext || (is_archive && (is_whatsapp || zone.is_some())) || (is_whatsapp && !is_image_file(path)) {
        let z = zone.unwrap_or_default();
        let zone_label = z
            .zone_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| if is_whatsapp { "3".into() } else { "none".into() });
        let host = z.host_url.unwrap_or_else(|| {
            if is_whatsapp {
                "WhatsApp Transfer".into()
            } else {
                "unknown".into()
            }
        });
        let referrer = z.referrer_url.unwrap_or_else(|| {
            if is_whatsapp {
                "WhatsApp Desktop".into()
            } else {
                "none".into()
            }
        });
        let level = if has_double_ext || (is_whatsapp && is_risky_ext) {
            LogLevel::Critical
        } else if is_risky_ext || (is_whatsapp && is_archive) {
            LogLevel::Warning
        } else {
            LogLevel::Info
        };
        let label = if is_whatsapp {
            "WhatsApp Transfer"
        } else {
            "Downloaded File"
        };
        let src_app = if is_whatsapp {
            "WhatsApp Desktop"
        } else {
            "Windows Downloads"
        };
        let src_kind = if is_whatsapp {
            "whatsapp_transfer"
        } else {
            "download_ads"
        };
        let msg = format!(
            "{label} [{file_name}]: Ext=.{ext} | ZoneId={zone_label} | HostUrl={host} | ReferrerUrl={referrer}"
        );
        out.push(build_artifact_entry(
            src_app,
            &path_str,
            src_kind,
            ts.clone(),
            epoch,
            level,
            label,
            msg,
            1,
            true,
        ));
    }

    // 2. Scan image files automatically for QR codes
    if is_image_file(path) {
        let payloads = decode_qr_from_image(path);
        let qr_app = if is_whatsapp {
            "WhatsApp QR Scanner"
        } else {
            "QR Scanner (Auto)"
        };
        for (idx, payload) in payloads.into_iter().enumerate() {
            let msg = format!("QR Code Decoded [{file_name}]: Payload={payload}");
            out.push(build_artifact_entry(
                qr_app,
                &path_str,
                "qr_image",
                ts.clone(),
                epoch,
                LogLevel::Info,
                "QR Code",
                msg,
                idx + 1,
                true,
            ));
        }
    }

    out
}

pub fn detect_double_extension(file_name: &str) -> bool {
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts.last().unwrap().to_ascii_lowercase();
    let prev = parts[parts.len() - 2].to_ascii_lowercase();
    let decoy_docs = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "mp4",
        "mp3", "csv",
    ];
    RISKY_DOWNLOAD_EXTS.contains(&last.as_str()) && decoy_docs.contains(&prev.as_str())
}

fn browser_history_dbs() -> Vec<(String, PathBuf)> {
    let mut dbs = Vec::new();
    let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
        return dbs;
    };
    let candidates = [
        ("Microsoft Edge", local.join("Microsoft").join("Edge").join("User Data")),
        ("Google Chrome", local.join("Google").join("Chrome").join("User Data")),
        (
            "Brave Browser",
            local.join("BraveSoftware").join("Brave-Browser").join("User Data"),
        ),
    ];

    for (browser, user_data) in candidates {
        if !user_data.exists() {
            continue;
        }
        for profile in ["Default", "Profile 1", "Profile 2"] {
            let hist = user_data.join(profile).join("History");
            if hist.is_file() {
                dbs.push((browser.to_string(), hist));
            }
        }
    }
    dbs
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Safely reads recent URLs & downloads from Edge/Chrome/Brave History SQLite databases
/// via a transient read-only snapshot so open browsers never block scanning.
pub fn collect_browser_history_entries(max_urls: usize, max_downloads: usize) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    for (idx, (browser, db_path)) in browser_history_dbs().into_iter().enumerate() {
        let temp_path = std::env::temp_dir().join(format!(
            "cs_browser_hist_{}_{}_{}.db",
            std::process::id(),
            idx,
            Utc::now().timestamp_millis()
        ));
        if std::fs::copy(&db_path, &temp_path).is_err() {
            continue;
        }
        let _guard = TempFileGuard(temp_path.clone());

        let Ok(conn) = Connection::open_with_flags(&temp_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        else {
            continue;
        };

        // 1. Recent browser downloads + URL chains
        if let Ok(mut stmt) = conn.prepare(
            "SELECT d.id, d.target_path, d.tab_url, d.tab_referrer_url, d.mime_type, d.danger_type, d.start_time,
                    COALESCE((SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1), d.tab_url)
             FROM downloads d ORDER BY d.start_time DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map([max_downloads as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1).unwrap_or_default(),
                    r.get::<_, String>(2).unwrap_or_default(),
                    r.get::<_, String>(3).unwrap_or_default(),
                    r.get::<_, String>(4).unwrap_or_default(),
                    r.get::<_, i64>(5).unwrap_or(0),
                    r.get::<_, i64>(6).unwrap_or(0),
                    r.get::<_, String>(7).unwrap_or_default(),
                ))
            }) {
                for row in rows.flatten() {
                    let (dl_id, target_path, tab_url, referrer, mime, danger_type, start_us, dl_url) = row;
                    let (ts, epoch) = chromium_time_to_iso(start_us);
                    let file_name = Path::new(&target_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or(target_path.clone());
                    let level = if danger_type > 0 {
                        LogLevel::Warning
                    } else {
                        LogLevel::Info
                    };
                    let msg = format!(
                        "Browser Download [{file_name}]: Url={dl_url} | TabUrl={tab_url} | Referrer={referrer} | Mime={mime} | DangerType={danger_type} | Target={target_path}"
                    );
                    entries.push(build_artifact_entry(
                        &browser,
                        &db_path.to_string_lossy(),
                        "browser_download",
                        ts,
                        epoch,
                        level,
                        "Browser Download",
                        msg,
                        dl_id as usize,
                        true,
                    ));
                }
            }
        }

        // 2. Recent visited URLs
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, url, title, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map([max_urls as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1).unwrap_or_default(),
                    r.get::<_, String>(2).unwrap_or_default(),
                    r.get::<_, i64>(3).unwrap_or(0),
                ))
            }) {
                for row in rows.flatten() {
                    let (url_id, url, title, visit_us) = row;
                    if url.is_empty()
                        || url.starts_with("edge://")
                        || url.starts_with("chrome://")
                        || url.starts_with("about:")
                    {
                        continue;
                    }
                    let (ts, epoch) = chromium_time_to_iso(visit_us);
                    let msg = if title.trim().is_empty() {
                        format!("Browser History URL: {url}")
                    } else {
                        format!("Browser History URL: {url} | Title={}", title.trim())
                    };
                    entries.push(build_artifact_entry(
                        &browser,
                        &db_path.to_string_lossy(),
                        "browser_history",
                        ts,
                        epoch,
                        LogLevel::Info,
                        "Browser History",
                        msg,
                        url_id as usize,
                        true,
                    ));
                }
            }
        };
    }
    entries
}

fn chromium_time_to_iso(micros_since_1601: i64) -> (String, i64) {
    if micros_since_1601 <= 0 {
        let now = Utc::now();
        return (now.to_rfc3339(), now.timestamp_millis());
    }
    filetime_to_iso(micros_since_1601.saturating_mul(10))
}

fn user_artifact_dirs() -> Vec<(&'static str, PathBuf)> {
    let mut dirs = Vec::new();
    if let Some(up) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        let dl = up.join("Downloads");
        if dl.exists() {
            dirs.push(("Windows Downloads", dl));
        }
        let pics = up.join("Pictures");
        let shots = pics.join("Screenshots");
        if shots.exists() {
            dirs.push(("Screenshots QR Scanner", shots));
        }
        if let Ok(read) = std::fs::read_dir(&pics) {
            for ent in read.flatten() {
                let p = ent.path();
                if p.is_dir()
                    && p.file_name()
                        .map(|n| n.to_string_lossy().to_ascii_lowercase().contains("whatsapp"))
                        .unwrap_or(false)
                {
                    dirs.push(("WhatsApp Media QR Scanner", p));
                }
            }
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let pkgs = local.join("Packages");
        if let Ok(entries) = std::fs::read_dir(&pkgs) {
            for ent in entries.flatten() {
                let p = ent.path();
                let name = ent.file_name().to_string_lossy().to_string();
                if p.is_dir() && name.starts_with("5319275A.WhatsAppDesktop_") {
                    let sessions = p.join("LocalState").join("sessions");
                    if sessions.is_dir() {
                        if let Ok(s_ents) = std::fs::read_dir(&sessions) {
                            for s in s_ents.flatten() {
                                let tr = s.path().join("transfers");
                                if tr.is_dir() {
                                    dirs.push(("WhatsApp Transfers & Media", tr));
                                }
                            }
                        }
                    }
                    let temp_state = p.join("TempState");
                    if temp_state.is_dir() {
                        dirs.push(("WhatsApp Temp Attachments", temp_state));
                    }
                    let ac_temp = p.join("AC").join("Temp");
                    if ac_temp.is_dir() {
                        dirs.push(("WhatsApp Cache Attachments", ac_temp));
                    }
                }
            }
        }
    }
    dirs
}

struct TempSqliteGuard(Vec<PathBuf>);
impl Drop for TempSqliteGuard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Debug, Clone)]
pub struct CollectedNotification {
    pub entry: LogEntry,
    pub record_key: String,
    pub content_fingerprint: String,
    pub is_whatsapp: bool,
    pub is_truncated: bool,
    pub detected_urls: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NotificationScanBatch {
    pub items: Vec<CollectedNotification>,
    pub status: WhatsAppGuardStatus,
}

#[derive(Debug, Clone)]
struct ParsedToast {
    all_lines: Vec<String>,
    preview_body: String,
    attribution: String,
    sender_hash: String,
    is_missing_preview: bool,
    is_truncated: bool,
}

fn fnv1a64_hex(s: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn decode_xml_entities(raw: &str) -> String {
    let basic = raw
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");

    if !basic.contains("&#") {
        return basic;
    }

    let mut out = String::with_capacity(basic.len());
    let mut rest = basic.as_str();
    while let Some(idx) = rest.find("&#") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 2..];
        if let Some(semi) = after.find(';') {
            let num_str = &after[..semi];
            let parsed = if let Some(hex) = num_str.strip_prefix('x').or_else(|| num_str.strip_prefix('X')) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                num_str.parse::<u32>().ok()
            };
            if let Some(ch) = parsed.and_then(char::from_u32) {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push_str("&#");
        rest = after;
    }
    out.push_str(rest);
    out
}

fn is_hidden_or_media_placeholder(preview: &str) -> bool {
    let norm = preview.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    if matches!(
        norm.as_str(),
        "new message"
            | "message"
            | "you may have new messages"
            | "checking for new messages"
            | "photo"
            | "📷 photo"
            | "video"
            | "🎥 video"
            | "document"
            | "📄 document"
            | "audio"
            | "🎵 audio"
            | "voice message"
            | "sticker"
            | "gif"
            | "contact card"
            | "location"
            | "missed voice call"
            | "missed video call"
            | "incoming voice call"
            | "incoming video call"
    ) {
        return true;
    }
    if (norm.contains("new message") || norm.contains("messages from"))
        && !norm.contains("http")
        && !norm.contains("www.")
        && !norm.contains('.')
        && norm.len() < 48
    {
        return true;
    }
    false
}

fn parse_toast_xml(xml: &str) -> ParsedToast {
    let mut all_lines = Vec::new();
    let mut attr_lines = Vec::new();
    let mut rest = xml;
    while let Some(open_idx) = rest.find("<text") {
        let after_open = &rest[open_idx..];
        let Some(gt_idx) = after_open.find('>') else {
            break;
        };
        let open_tag = &after_open[..gt_idx];
        let is_attribution = open_tag
            .to_ascii_lowercase()
            .contains("attribution");
        let content_start = &after_open[gt_idx + 1..];
        let Some(close_idx) = content_start.find("</text>") else {
            break;
        };
        let raw_piece = content_start[..close_idx].trim();
        if !raw_piece.is_empty() {
            let decoded = decode_xml_entities(raw_piece).trim().to_string();
            if !decoded.is_empty() {
                if is_attribution {
                    attr_lines.push(decoded);
                } else {
                    all_lines.push(decoded);
                }
            }
        }
        rest = &content_start[close_idx + 7..];
    }

    let sender_hash = if all_lines.len() >= 2 {
        fnv1a64_hex(&all_lines[0].to_ascii_lowercase())
    } else {
        String::new()
    };

    let preview_body = if all_lines.len() >= 2 {
        all_lines[1..].join(" | ")
    } else {
        all_lines.first().cloned().unwrap_or_default()
    };

    let is_missing_preview = all_lines.is_empty()
        || (all_lines.len() == 1 && is_hidden_or_media_placeholder(&all_lines[0]))
        || (all_lines.len() >= 2 && is_hidden_or_media_placeholder(&preview_body));

    let trimmed_prev = preview_body.trim_end();
    let is_truncated = trimmed_prev.ends_with('\u{2026}')
        || trimmed_prev.ends_with("...")
        || trimmed_prev.chars().count() >= 195;

    ParsedToast {
        all_lines,
        preview_body,
        attribution: attr_lines.join(" "),
        sender_hash,
        is_missing_preview,
        is_truncated,
    }
}

pub fn extract_toast_texts(xml: &str) -> String {
    parse_toast_xml(xml).all_lines.join(" | ")
}

pub fn notification_looks_actionable(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    if low.contains("http://")
        || low.contains("https://")
        || low.contains("hxxp://")
        || low.contains("hxxps://")
        || low.contains("upi://pay")
        || low.contains("otpauth://")
        || low.contains("qr_")
        || low.contains("powershell")
        || low.contains("-encodedcommand")
        || low.contains("certutil")
        || low.contains("mshta")
    {
        return true;
    }
    if !extract_urls_from_text(text).is_empty() {
        return true;
    }
    let risky_ext_mention = [
        ".apk", ".exe", ".bat", ".cmd", ".ps1", ".scr", ".vbs", ".hta", ".lnk", ".docm",
        ".xlsm", ".zip", ".rar",
    ]
    .iter()
    .any(|ext| low.contains(ext));
    if risky_ext_mention {
        return true;
    }

    let (signals, impersonation_hit) = detect_message_threat_signals(text);
    if impersonation_hit || signals.len() >= 2 {
        return true;
    }

    let lure_hits = [
        "kyc",
        "otp",
        "blocked",
        "suspend",
        "verify",
        "lottery",
        "prize",
        "refund",
        "claim",
        "anydesk",
        "teamviewer",
        "urgent",
        "bank",
        "pin",
        "cvv",
        "install",
        "download",
    ]
    .iter()
    .filter(|kw| low.contains(**kw))
    .count();
    lure_hits >= 2
}

fn is_whatsapp_notification(primary_id: &str, attribution: &str) -> bool {
    let low_id = primary_id.to_ascii_lowercase();
    let low_attr = attribution.to_ascii_lowercase();
    low_id.contains("whatsapp")
        || low_attr.contains("web.whatsapp.com")
        || low_attr.contains("whatsapp")
}

fn is_phone_link_handler(primary_id: &str) -> bool {
    let low_id = primary_id.to_ascii_lowercase();
    low_id.contains("yourphone") || low_id.contains("phonelink") || low_id.contains("phone link")
}

fn is_phone_link_non_sms_noise(all_lines: &[String], attribution: &str) -> bool {
    let joined = all_lines.join(" ").to_ascii_lowercase();
    let attr = attribution.to_ascii_lowercase();
    if attr.contains("whatsapp")
        || attr.contains("instagram")
        || attr.contains("telegram")
        || attr.contains("facebook")
        || attr.contains("messenger")
        || attr.contains("gmail")
    {
        return false;
    }
    let noise_phrases = [
        "phone link is connected",
        "connected to your pc",
        "battery",
        "charging",
        "syncing photos",
        "syncing your",
        "incoming call",
        "missed call",
        "call ended",
        "check your phone",
        "enable notifications on your phone",
        "phone screen",
        "hotspot",
    ];
    noise_phrases.iter().any(|p| joined.contains(p))
}

fn friendly_notification_app(primary_id: &str, attribution: &str) -> Option<(&'static str, &'static str)> {
    let low = primary_id.to_ascii_lowercase();
    let low_attr = attribution.to_ascii_lowercase();
    if low.contains("whatsapp") {
        Some(("WhatsApp Desktop", "whatsapp_notification"))
    } else if (low.contains("chrome") || low.contains("edge") || low.contains("brave"))
        && (low_attr.contains("web.whatsapp.com") || low_attr.contains("whatsapp"))
    {
        Some(("WhatsApp Web", "whatsapp_web"))
    } else if is_phone_link_handler(primary_id) {
        Some(("SMS (Phone Link)", "sms_notification"))
    } else {
        // Explicitly never classify Windows toast notifications (including Chrome/Gmail toasts)
        // as Gmail email-content detections.
        None
    }
}

pub fn wpn_database_path() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    Some(
        local
            .join("Microsoft")
            .join("Windows")
            .join("Notifications")
            .join("wpndatabase.db"),
    )
}

pub fn wpn_database_signature() -> Option<(u64, i64, u64, i64)> {
    let db = wpn_database_path()?;
    let meta = std::fs::metadata(&db).ok()?;
    let db_len = meta.len();
    let db_mtime = meta
        .modified()
        .ok()
        .map(|t| DateTime::<Utc>::from(t).timestamp_millis())
        .unwrap_or(0);
    let wal = PathBuf::from(format!("{}-wal", db.to_string_lossy()));
    let (wal_len, wal_mtime) = if let Ok(wm) = std::fs::metadata(&wal) {
        (
            wm.len(),
            wm.modified()
                .ok()
                .map(|t| DateTime::<Utc>::from(t).timestamp_millis())
                .unwrap_or(0),
        )
    } else {
        (0, 0)
    };
    Some((db_len, db_mtime, wal_len, wal_mtime))
}

fn whatsapp_package_installed() -> bool {
    if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        if local.join("WhatsApp").is_dir() {
            return true;
        }
        let pkgs = local.join("Packages");
        if let Ok(entries) = std::fs::read_dir(pkgs) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("5319275a.whatsapp") {
                    return true;
                }
            }
        }
    }
    false
}

fn phone_link_package_installed() -> bool {
    if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let pkgs = local.join("Packages");
        if let Ok(entries) = std::fs::read_dir(pkgs) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("microsoft.yourphone") {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(windows)]
fn read_hkcu_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_DWORD,
    };

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut data: u32 = 0;
        let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            (&mut data as *mut u32) as *mut u8,
            &mut data_len,
        );
        RegCloseKey(hkey);
        if rc == 0 && reg_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn query_windows_notification_settings() -> (Option<bool>, Option<bool>, Option<bool>) {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };

    let policy_disabled = read_hkcu_dword(
        "Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications",
        "NoToastApplicationNotification",
    )
    .map(|v| v != 0)
    .unwrap_or(false);

    let win_enabled = if policy_disabled {
        Some(false)
    } else {
        read_hkcu_dword(
            "Software\\Microsoft\\Windows\\CurrentVersion\\PushNotifications",
            "ToastEnabled",
        )
        .map(|v| v != 0)
        .or(Some(true))
    };

    let settings_root = "Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings";
    let root_w: Vec<u16> = settings_root
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut wa_enabled: Option<bool> = None;
    let mut sms_enabled: Option<bool> = None;

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, root_w.as_ptr(), 0, KEY_READ, &mut hkey) == 0 {
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 256];
                let mut name_len = name_buf.len() as u32;
                let rc = RegEnumKeyExW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if rc != 0 {
                    break;
                }
                idx += 1;
                let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let key_low = key_name.to_ascii_lowercase();
                if key_low.contains("whatsapp") {
                    let full_sub = format!("{settings_root}\\{key_name}");
                    let val = read_hkcu_dword(&full_sub, "Enabled")
                        .map(|v| v != 0)
                        .unwrap_or(true);
                    wa_enabled = Some(wa_enabled.unwrap_or(false) || val);
                } else if key_low.contains("yourphone") || key_low.contains("phonelink") {
                    let full_sub = format!("{settings_root}\\{key_name}");
                    let val = read_hkcu_dword(&full_sub, "Enabled")
                        .map(|v| v != 0)
                        .unwrap_or(true);
                    sms_enabled = Some(sms_enabled.unwrap_or(false) || val);
                }
            }
            RegCloseKey(hkey);
        }
    }

    (win_enabled, wa_enabled, sms_enabled)
}

#[cfg(not(windows))]
fn query_windows_notification_settings() -> (Option<bool>, Option<bool>, Option<bool>) {
    (None, None, None)
}

fn copy_with_retry(src: &Path, dst: &Path) -> std::io::Result<u64> {
    let mut last_err = None;
    for attempt in 0..3 {
        match std::fs::copy(src, dst) {
            Ok(n) => return Ok(n),
            Err(e) => {
                let os = e.raw_os_error();
                let transient = os == Some(32) || os == Some(33);
                last_err = Some(e);
                if !transient || attempt == 2 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(35));
            }
        }
    }
    Err(last_err.unwrap())
}

fn build_privacy_minimized_notification_message(
    app_name: &str,
    parsed: &ParsedToast,
    detected_urls: &[String],
    is_whatsapp: bool,
) -> String {
    let body_src = if parsed.preview_body.is_empty() {
        parsed.all_lines.join(" | ")
    } else {
        parsed.preview_body.clone()
    };
    let masked_body = mask_message_pii(&body_src);
    let mut excerpt: String = masked_body.chars().take(160).collect();
    if masked_body.chars().count() > 160 && !excerpt.ends_with('\u{2026}') {
        excerpt.push('\u{2026}');
    }
    let sender_prefix = if parsed.sender_hash.is_empty() {
        String::new()
    } else {
        "[REDACTED_SENDER] | ".to_string()
    };

    let mut msg = format!("Notification Toast [{app_name}]: {sender_prefix}{excerpt}");
    for url in detected_urls {
        if !msg.contains(url) {
            msg.push_str(&format!(" | URL={url}"));
        }
    }
    if is_whatsapp && parsed.is_truncated {
        msg.push_str(" | [PreviewTruncated]");
    }
    msg
}

fn is_whatsapp_threat_candidate(visible_text: &str, urls: &[crate::analyzer::ExtractedUrl]) -> bool {
    let low = visible_text.to_ascii_lowercase();
    if low.contains("upi://pay")
        || low.contains("otpauth://")
        || low.contains("qr_")
        || low.contains("powershell")
        || low.contains("-encodedcommand")
        || low.contains("certutil")
        || low.contains("mshta")
    {
        return true;
    }

    let risky_ext_mention = [
        ".apk", ".exe", ".bat", ".cmd", ".ps1", ".scr", ".vbs", ".hta", ".lnk", ".docm",
        ".xlsm",
    ]
    .iter()
    .any(|ext| low.contains(ext));
    if risky_ext_mention {
        return true;
    }

    let (signals, impersonation_hit) = detect_message_threat_signals(visible_text);
    if impersonation_hit || signals.len() >= 2 {
        return true;
    }

    for eu in urls {
        let (sc, _) = analyze_url_risk(&eu.normalized);
        if sc >= 25 {
            return true;
        }
        if !signals.is_empty() {
            return true;
        }
    }

    false
}

/// Inspects a Windows Push Notification SQLite database (`wpndatabase.db` or test snapshot)
/// for supported message sources (WhatsApp Desktop and Phone Link SMS) and returns privacy-masked
/// threat entries plus detailed per-source diagnostics.
pub fn collect_notifications_from_db(wpn_db: &Path, max_rows: usize) -> NotificationScanBatch {
    let db_path_str = wpn_db.to_string_lossy().to_string();
    let (win_enabled, wa_reg_enabled, sms_reg_enabled) = query_windows_notification_settings();
    let pkg_detected = whatsapp_package_installed();
    let sms_pkg_detected = phone_link_package_installed();

    let mut status = WhatsAppGuardStatus {
        db_available: false,
        db_status: "missing".to_string(),
        db_path: db_path_str.clone(),
        windows_notifications_enabled: win_enabled,
        whatsapp_notifications_enabled: wa_reg_enabled,
        whatsapp_package_detected: pkg_detected,
        notifications_inspected: 0,
        missing_preview_count: 0,
        truncated_preview_count: 0,
        alerts_generated: 0,
        deduplicated_count: 0,
        last_checked_at: Some(Utc::now().to_rfc3339()),
        status_message: String::new(),
        sms_package_detected: sms_pkg_detected,
        sms_notifications_enabled: sms_reg_enabled,
        sms_handler_detected: false,
        sms_notifications_inspected: 0,
        sms_missing_preview_count: 0,
        sms_truncated_preview_count: 0,
        sms_status_message: "SMS (Phone Link) notification database unavailable.".to_string(),
    };

    match std::fs::metadata(wpn_db) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            status.db_status = "unreadable".to_string();
            status.status_message =
                "Windows notification database path is not a regular file.".to_string();
            return NotificationScanBatch {
                items: Vec::new(),
                status,
            };
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(5) {
                status.db_status = "access_denied".to_string();
                status.status_message =
                    "Access to Windows notification database (wpndatabase.db) was denied by OS permissions.".to_string();
            } else {
                status.db_status = "missing".to_string();
                status.status_message =
                    "Windows notification database (wpndatabase.db) was not found. Notifications may be disabled or cleared.".to_string();
            }
            return NotificationScanBatch {
                items: Vec::new(),
                status,
            };
        }
    }

    let stamp = format!(
        "cs_wpn_{}_{}",
        std::process::id(),
        Utc::now().timestamp_millis()
    );
    let tmp_db = std::env::temp_dir().join(format!("{stamp}.db"));
    if let Err(e) = copy_with_retry(wpn_db, &tmp_db) {
        if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(5) {
            status.db_status = "access_denied".to_string();
            status.status_message =
                "Windows notification database cannot be read due to file permissions.".to_string();
        } else {
            status.db_status = "unreadable".to_string();
            status.status_message =
                "Windows notification database is temporarily locked by Windows Notification Service.".to_string();
        }
        return NotificationScanBatch {
            items: Vec::new(),
            status,
        };
    }

    let mut cleanup_paths = vec![tmp_db.clone()];
    for suf in ["-wal", "-shm", "-journal"] {
        let src_side = PathBuf::from(format!("{}{suf}", wpn_db.to_string_lossy()));
        let dst_side = PathBuf::from(format!("{}{suf}", tmp_db.to_string_lossy()));
        if src_side.is_file() && copy_with_retry(&src_side, &dst_side).is_ok() {
            cleanup_paths.push(dst_side);
        }
    }
    let _guard = TempSqliteGuard(cleanup_paths);

    // Open private temp copy read-write first so SQLite cleanly recovers any uncheckpointed -wal frames,
    // falling back to read-only if needed.
    let conn = match Connection::open(&tmp_db) {
        Ok(c) => c,
        Err(_) => match Connection::open_with_flags(&tmp_db, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(c) => c,
            Err(_) => {
                status.db_status = "unreadable".to_string();
                status.status_message =
                    "Could not open Windows notification database snapshot.".to_string();
                return NotificationScanBatch {
                    items: Vec::new(),
                    status,
                };
            }
        },
    };
    let _ = conn.busy_timeout(std::time::Duration::from_millis(500));

    let has_notification_table = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='Notification'")
        .and_then(|mut s| s.exists([]))
        .unwrap_or(false);
    if !has_notification_table {
        status.db_status = "schema_unavailable".to_string();
        status.status_message =
            "Notification database schema is unavailable or uninitialized.".to_string();
        return NotificationScanBatch {
            items: Vec::new(),
            status,
        };
    }

    let has_handler_table = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='NotificationHandler'")
        .and_then(|mut s| s.exists([]))
        .unwrap_or(false);

    if has_handler_table {
        if let Ok(found_wa) = conn
            .prepare("SELECT 1 FROM NotificationHandler WHERE LOWER(COALESCE(PrimaryId, '')) LIKE '%whatsapp%' LIMIT 1")
            .and_then(|mut s| s.exists([]))
        {
            if found_wa {
                status.whatsapp_package_detected = true;
            }
        }
        if let Ok(found_sms) = conn
            .prepare("SELECT 1 FROM NotificationHandler WHERE LOWER(COALESCE(PrimaryId, '')) LIKE '%yourphone%' OR LOWER(COALESCE(PrimaryId, '')) LIKE '%phonelink%' LIMIT 1")
            .and_then(|mut s| s.exists([]))
        {
            if found_sms {
                status.sms_handler_detected = true;
            }
        }
    }

    let sql = if has_handler_table {
        "SELECT n.Id, n.ArrivalTime, n.Payload, COALESCE(h.PrimaryId, '')
         FROM Notification n
         LEFT JOIN NotificationHandler h ON n.HandlerId = h.RecordId
         WHERE LOWER(COALESCE(n.Type, '')) = 'toast' AND n.Payload IS NOT NULL
         ORDER BY n.ArrivalTime DESC
         LIMIT ?1"
    } else {
        "SELECT n.Id, n.ArrivalTime, n.Payload, ''
         FROM Notification n
         WHERE LOWER(COALESCE(n.Type, '')) = 'toast' AND n.Payload IS NOT NULL
         ORDER BY n.ArrivalTime DESC
         LIMIT ?1"
    };

    let mut items = Vec::new();
    if let Ok(mut stmt) = conn.prepare(sql) {
        if let Ok(rows) = stmt.query_map([max_rows as i64], |r| {
            let payload_bytes: Vec<u8> = match r.get_ref(2)? {
                ValueRef::Blob(b) => b.to_vec(),
                ValueRef::Text(t) => t.to_vec(),
                _ => Vec::new(),
            };
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1).unwrap_or(0),
                payload_bytes,
                r.get::<_, String>(3).unwrap_or_default(),
            ))
        }) {
            for row in rows.flatten() {
                let (nid, arrival_ft, payload_bytes, handler_id) = row;
                let low_handler = handler_id.to_ascii_lowercase();
                if low_handler.contains("cybersecure") || low_handler.contains("logguard") {
                    continue;
                }
                let payload_xml = decode_bytes_auto(&payload_bytes);
                let parsed = parse_toast_xml(&payload_xml);
                let combined_visible = parsed.all_lines.join(" | ");
                if combined_visible.is_empty()
                    || combined_visible.starts_with("CYBERSECURE ")
                    || combined_visible.contains("CYBERSECURE Alert")
                    || combined_visible.contains("CYBERSECURE Scan:")
                {
                    continue;
                }

                let Some((app_name, src_kind)) = friendly_notification_app(&handler_id, &parsed.attribution) else {
                    continue;
                };

                let is_wa = is_whatsapp_notification(&handler_id, &parsed.attribution);
                let is_sms = src_kind == "sms_notification";

                if is_sms {
                    status.sms_handler_detected = true;
                    if is_phone_link_non_sms_noise(&parsed.all_lines, &parsed.attribution) {
                        continue;
                    }
                    status.sms_notifications_inspected += 1;
                    if parsed.is_missing_preview {
                        status.sms_missing_preview_count += 1;
                        continue;
                    }
                    if parsed.is_truncated {
                        status.sms_truncated_preview_count += 1;
                    }
                } else if is_wa {
                    status.whatsapp_package_detected = true;
                    status.notifications_inspected += 1;
                    if parsed.is_missing_preview {
                        status.missing_preview_count += 1;
                        continue;
                    }
                    if parsed.is_truncated {
                        status.truncated_preview_count += 1;
                    }
                }

                let scan_text = if parsed.preview_body.is_empty() {
                    combined_visible.as_str()
                } else {
                    parsed.preview_body.as_str()
                };
                let urls = extract_urls_from_text(scan_text);

                if !is_whatsapp_threat_candidate(scan_text, &urls) {
                    continue;
                }

                let detected_urls: Vec<String> = urls
                    .iter()
                    .map(|u| mask_url_pii(&u.normalized))
                    .collect();
                let (ts, epoch) = filetime_to_iso(arrival_ft);
                let msg = build_privacy_minimized_notification_message(
                    app_name,
                    &parsed,
                    &detected_urls,
                    is_wa || is_sms,
                );
                let norm_for_fp = format!(
                    "{}|{}|{}|{}",
                    low_handler,
                    parsed.sender_hash,
                    mask_message_pii(scan_text).to_ascii_lowercase(),
                    detected_urls.join(",")
                );
                let content_fingerprint = fnv1a64_hex(&norm_for_fp);
                let entry = build_artifact_entry(
                    app_name,
                    &db_path_str,
                    src_kind,
                    ts,
                    epoch,
                    LogLevel::Warning,
                    "Notification",
                    msg,
                    nid.max(1) as usize,
                    true,
                );
                items.push(CollectedNotification {
                    entry,
                    record_key: format!("{nid}:{arrival_ft}"),
                    content_fingerprint,
                    is_whatsapp: is_wa || is_sms,
                    is_truncated: parsed.is_truncated,
                    detected_urls,
                });
            }
        }
    }

    drop(conn);
    status.db_available = true;
    status.db_status = "ready".to_string();
    status.status_message = if win_enabled == Some(false) {
        "Windows toast notifications are disabled in Windows Settings; new WhatsApp messages will not be recorded until enabled.".to_string()
    } else if wa_reg_enabled == Some(false) {
        "WhatsApp notifications are disabled in Windows Notification Settings; incoming WhatsApp messages cannot be monitored pre-click.".to_string()
    } else if status.missing_preview_count > 0 {
        format!(
            "Monitoring active ({} preview(s) hidden or media-only and could not be inspected pre-click).",
            status.missing_preview_count
        )
    } else if !status.whatsapp_package_detected {
        "Notification database accessible; waiting for WhatsApp Desktop notifications (only visible toast previews can be inspected).".to_string()
    } else {
        "WhatsApp pre-click notification monitoring is active across visible Windows toast previews.".to_string()
    };

    status.sms_status_message = if win_enabled == Some(false) {
        "Unavailable: Windows toast notifications are disabled in Windows Settings.".to_string()
    } else if sms_reg_enabled == Some(false) {
        "Disabled: Windows Phone Link notifications are turned off in Windows Notification Settings.".to_string()
    } else if !status.sms_package_detected && !status.sms_handler_detected {
        "Unavailable: Windows Phone Link is not installed or has not registered Windows notifications.".to_string()
    } else if !status.sms_handler_detected {
        "Not connected: Phone Link package exists, but no Windows notification handler has been registered (phone pairing or SMS notification permission missing).".to_string()
    } else if status.sms_missing_preview_count > 0 {
        format!(
            "Active with limits ({} SMS preview(s) hidden on lock/banner or missing preview text).",
            status.sms_missing_preview_count
        )
    } else if status.sms_notifications_inspected == 0 {
        "Standby (Handler registered; waiting for incoming Phone Link SMS toast previews — historical SMS messages not shown in Windows notifications cannot be read).".to_string()
    } else {
        "Active across visible Phone Link SMS toast previews (cannot access historical SMS or suppressed previews).".to_string()
    };

    NotificationScanBatch { items, status }
}

pub fn collect_notifications_with_status(max_rows: usize) -> NotificationScanBatch {
    let Some(wpn_db) = wpn_database_path() else {
        return NotificationScanBatch {
            items: Vec::new(),
            status: WhatsAppGuardStatus {
                db_available: false,
                db_status: "missing".to_string(),
                db_path: String::new(),
                windows_notifications_enabled: None,
                whatsapp_notifications_enabled: None,
                whatsapp_package_detected: whatsapp_package_installed(),
                last_checked_at: Some(Utc::now().to_rfc3339()),
                status_message: "LOCALAPPDATA path is unavailable; cannot locate Windows notification database.".to_string(),
                sms_package_detected: phone_link_package_installed(),
                sms_status_message: "Unavailable: LOCALAPPDATA path is unavailable.".to_string(),
                ..WhatsAppGuardStatus::default()
            },
        };
    };
    collect_notifications_from_db(&wpn_db, max_rows)
}

/// Inspects recent Windows Push Notification Toast messages (e.g., incoming WhatsApp messages)
/// via a transient snapshot, keeping only privacy-masked actionable security/link/file alerts.
pub fn collect_notification_entries(max_rows: usize) -> Vec<LogEntry> {
    collect_notifications_with_status(max_rows)
        .items
        .into_iter()
        .map(|item| item.entry)
        .collect()
}

pub fn discover_artifact_sources() -> Vec<LogSourceInfo> {
    let mut out = Vec::new();

    for (idx, (label, dir)) in user_artifact_dirs().into_iter().enumerate() {
        let mut count = 0usize;
        let mut bytes = 0u64;
        let mut latest_epoch = 0i64;
        let mut latest_iso = Utc::now().to_rfc3339();
        for entry in WalkDir::new(&dir).max_depth(3).into_iter().flatten() {
            if entry.file_type().is_file() {
                let p = entry.path();
                if p.to_string_lossy().to_ascii_lowercase().contains("contactpictures") {
                    continue;
                }
                count += 1;
                if let Ok(m) = entry.metadata() {
                    bytes += m.len();
                    if let Ok(mod_t) = m.modified() {
                        let dt: DateTime<Utc> = mod_t.into();
                        if dt.timestamp_millis() > latest_epoch {
                            latest_epoch = dt.timestamp_millis();
                            latest_iso = dt.to_rfc3339();
                        }
                    }
                }
            }
        }
        let slug = format!(
            "art-{}-{idx}",
            label.to_ascii_lowercase().replace([' ', '&'], "-")
        );
        out.push(LogSourceInfo {
            id: slug,
            app_name: label.to_string(),
            category: if label.contains("WhatsApp") {
                "whatsapp_auto".to_string()
            } else if label.contains("QR") {
                "qr_auto".to_string()
            } else {
                "downloads_auto".to_string()
            },
            path: dir.to_string_lossy().to_string(),
            format: "auto".to_string(),
            file_count: count,
            total_bytes: bytes,
            latest_modified: latest_iso,
            accessible: true,
            requires_admin: false,
        });
    }

    if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let wpn_db = local
            .join("Microsoft")
            .join("Windows")
            .join("Notifications")
            .join("wpndatabase.db");
        if wpn_db.is_file() {
            let meta_len = std::fs::metadata(&wpn_db).map(|m| m.len()).unwrap_or(0);
            let (ts, _) = fallback_file_time(&wpn_db);
            out.push(LogSourceInfo {
                id: "windows-notifications-db".to_string(),
                app_name: "Windows & WhatsApp Notifications".to_string(),
                category: "whatsapp_auto".to_string(),
                path: wpn_db.to_string_lossy().to_string(),
                format: "sqlite".to_string(),
                file_count: 1,
                total_bytes: meta_len,
                latest_modified: ts,
                accessible: true,
                requires_admin: false,
            });
        }
    }

    for (browser, db_path) in browser_history_dbs() {
        let meta_len = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let (ts, _) = fallback_file_time(&db_path);
        out.push(LogSourceInfo {
            id: format!(
                "browser-{}",
                browser.to_ascii_lowercase().replace(' ', "-")
            ),
            app_name: format!("{browser} History & Downloads"),
            category: "browser_history".to_string(),
            path: db_path.to_string_lossy().to_string(),
            format: "sqlite".to_string(),
            file_count: 1,
            total_bytes: meta_len,
            latest_modified: ts,
            accessible: true,
            requires_admin: false,
        });
    }

    out
}

/// Automatically scans Downloads, Screenshots, WhatsApp transfers/media (including QR images),
/// Browser History/Downloads, and actionable Toast notifications without manual user upload.
pub fn collect_automatic_entries() -> Vec<LogEntry> {
    let mut entries = Vec::new();
    let mut scanned_images = 0usize;
    let mut seen = HashSet::new();

    for (_label, dir) in user_artifact_dirs() {
        let mut files: Vec<(i64, PathBuf)> = WalkDir::new(&dir)
            .max_depth(3)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .filter_map(|e| {
                let p = e.path().to_path_buf();
                if p.to_string_lossy().to_ascii_lowercase().contains("contactpictures") {
                    return None;
                }
                if !seen.insert(p.clone()) {
                    return None;
                }
                let epoch = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(|t| DateTime::<Utc>::from(t).timestamp_millis())
                    .unwrap_or(0);
                Some((epoch, p))
            })
            .collect();

        files.sort_by(|a, b| b.0.cmp(&a.0));
        files.truncate(80);

        for (_, path) in files {
            if is_image_file(&path) {
                if scanned_images >= 35 {
                    continue;
                }
                scanned_images += 1;
            }
            entries.extend(inspect_single_artifact(&path));
        }
    }

    entries.extend(collect_browser_history_entries(140, 45));
    entries.extend(collect_notification_entries(80));
    entries
}

#[cfg(test)]
mod tests {
    use super::{
        collect_notifications_from_db, decode_qr_from_image, detect_double_extension,
        extract_toast_texts, is_whatsapp_artifact_path, notification_looks_actionable,
    };
    use image::{GrayImage, Luma};
    use rusqlite::{params, Connection};
    use std::path::Path;

    #[test]
    fn detects_double_extensions() {
        assert!(detect_double_extension("invoice_2026.pdf.exe"));
        assert!(detect_double_extension("resume.docx.scr"));
        assert!(!detect_double_extension("installer.v2.1.exe"));
        assert!(!detect_double_extension("report.pdf"));
    }

    #[test]
    fn extracts_and_filters_whatsapp_notifications() {
        let xml = r#"<toast><visual><binding><text>Friend</text><text>Urgent KYC blocked! Click https://paypa1-verify.xyz/otp &amp; share OTP</text></binding></visual></toast>"#;
        let txt = extract_toast_texts(xml);
        assert!(txt.contains("https://paypa1-verify.xyz/otp"));
        assert!(notification_looks_actionable(&txt));
        assert!(!notification_looks_actionable("Friend | Hey, lunch at 1pm today?"));
        assert!(is_whatsapp_artifact_path(Path::new(
            r"C:\Users\Alice\AppData\Local\Packages\5319275A.WhatsAppDesktop_cv1g\LocalState\sessions\ABC\transfers\2026\gift.apk"
        )));
        assert!(!is_whatsapp_artifact_path(Path::new(
            r"C:\Users\Alice\AppData\Local\Packages\5319275A.WhatsAppDesktop_cv1g\LocalState\ContactPictures\avatar.png"
        )));
    }

    #[test]
    fn handles_non_qr_image_gracefully() {
        let img = GrayImage::from_pixel(32, 32, Luma([255u8]));
        let tmp = std::env::temp_dir().join("cs_blank_qr_test.png");
        img.save(&tmp).unwrap();
        let res = decode_qr_from_image(&tmp);
        let _ = std::fs::remove_file(&tmp);
        assert!(res.is_empty());
    }

    #[test]
    fn collects_whatsapp_wal_notifications_masks_pii_and_handles_missing_and_truncated_previews() {
        let dir = std::env::temp_dir().join(format!("cs_wpn_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("wpndatabase.db");

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE NotificationHandler (RecordId INTEGER PRIMARY KEY, PrimaryId TEXT);
             CREATE TABLE Notification (Id INTEGER PRIMARY KEY, HandlerId INTEGER, Type TEXT, Payload BLOB, ArrivalTime INTEGER);
             INSERT INTO NotificationHandler (RecordId, PrimaryId) VALUES (1, '5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App');
             INSERT INTO NotificationHandler (RecordId, PrimaryId) VALUES (2, 'ai.cybersecure.logguard');",
        )
        .unwrap();

        // 1. Malicious WhatsApp notification with sender PII, phone, OTP, and truncated phishing URL
        let phish_xml = r#"<toast><visual><binding><text>Alice +91 98765 43210</text><text>Urgent KYC blocked! Share OTP 492810 at https://paypa1-verify.xyz/auth/login?email=alice@example.com…</text><text placement="attribution">WhatsApp</text></binding></visual></toast>"#;
        // 2. Benign chat with official link (should NOT be stored or alerted)
        let benign_xml = r#"<toast><visual><binding><text>Bob</text><text>Hey lunch at 1pm? Docs at https://github.com/rust-lang/rust</text></binding></visual></toast>"#;
        // 3. Hidden preview notification
        let hidden_xml = r#"<toast><visual><binding><text>WhatsApp</text><text>2 new messages</text></binding></visual></toast>"#;
        // 4. Own CyberSecur toast (must be ignored to prevent feedback loop)
        let self_xml = r#"<toast><visual><binding><text>CYBERSECURE Alert (Dangerous): WhatsApp Desktop</text><text>https://paypa1-verify.xyz</text></binding></visual></toast>"#;

        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (?1, 1, 'toast', ?2, 134000000000000000)",
            params![101, phish_xml.as_bytes()],
        ).unwrap();
        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (?1, 1, 'toast', ?2, 134000000010000000)",
            params![102, benign_xml.as_bytes()],
        ).unwrap();
        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (?1, 1, 'toast', ?2, 134000000020000000)",
            params![103, hidden_xml.as_bytes()],
        ).unwrap();
        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (?1, 2, 'toast', ?2, 134000000030000000)",
            params![104, self_xml.as_bytes()],
        ).unwrap();

        // Keep conn open (uncheckpointed WAL!) to simulate live WpnUserService holding wpndatabase.db
        let batch = collect_notifications_from_db(&db_path, 20);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(batch.status.db_available);
        assert_eq!(batch.status.db_status, "ready");
        assert_eq!(batch.status.notifications_inspected, 3);
        assert_eq!(batch.status.missing_preview_count, 1);
        assert_eq!(batch.status.truncated_preview_count, 1);
        assert_eq!(batch.items.len(), 1);

        let item = &batch.items[0];
        assert!(item.is_whatsapp);
        assert!(item.is_truncated);
        assert!(!item.entry.message.contains("Alice"));
        assert!(!item.entry.message.contains("98765"));
        assert!(!item.entry.message.contains("492810"));
        assert!(!item.entry.message.contains("alice@example.com"));
        assert!(item.entry.message.contains("[REDACTED_SENDER]"));
        assert_eq!(item.detected_urls.len(), 1);
        assert!(item.detected_urls[0].starts_with("https://paypa1-verify.xyz/auth/login"));
        assert!(!item.detected_urls[0].contains("alice@example.com"));

        // Missing / inaccessible DB handled gracefully
        let missing = collect_notifications_from_db(Path::new(r"Z:\nonexistent\wpndatabase.db"), 20);
        assert!(!missing.status.db_available);
        assert_eq!(missing.status.db_status, "missing");
        assert!(missing.items.is_empty());
    }

    #[test]
    fn collects_phone_link_sms_notifications_and_ignores_unsupported_apps() {
        let dir = std::env::temp_dir().join(format!("cs_sms_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("wpndatabase.db");

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE NotificationHandler (RecordId INTEGER PRIMARY KEY, PrimaryId TEXT);
             CREATE TABLE Notification (Id INTEGER PRIMARY KEY, HandlerId INTEGER, Type TEXT, Payload BLOB, ArrivalTime INTEGER);
             INSERT INTO NotificationHandler (RecordId, PrimaryId) VALUES (1, 'Microsoft.YourPhone_8wekyb3d8bbwe!App');
             INSERT INTO NotificationHandler (RecordId, PrimaryId) VALUES (2, 'Telegram.TelegramDesktop');",
        )
        .unwrap();

        let sms_phish = r#"<toast><visual><binding><text>+91 98111 22334</text><text>HDFC Bank: Your KYC is blocked. Verify OTP 781234 at https://bit.ly/hdfc-kyc-demo</text><text placement="attribution">Messages</text></binding></visual></toast>"#;
        let phone_link_noise = r#"<toast><visual><binding><text>Phone Link</text><text>Phone Link is connected to your PC (Battery 85%)</text></binding></visual></toast>"#;
        let unsupported_app = r#"<toast><visual><binding><text>Someone</text><text>Urgent KYC https://bit.ly/ignore-telegram</text></binding></visual></toast>"#;

        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (?1, 1, 'toast', ?2, 134000000040000000)",
            params![201, sms_phish.as_bytes()],
        ).unwrap();
        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (?1, 1, 'toast', ?2, 134000000050000000)",
            params![202, phone_link_noise.as_bytes()],
        ).unwrap();
        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (?1, 2, 'toast', ?2, 134000000060000000)",
            params![203, unsupported_app.as_bytes()],
        ).unwrap();

        let batch = collect_notifications_from_db(&db_path, 20);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(batch.status.sms_handler_detected);
        assert_eq!(batch.status.sms_notifications_inspected, 1);
        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.items[0].entry.source_app, "SMS (Phone Link)");
        assert_eq!(batch.items[0].entry.source_kind, "sms_notification");
        assert!(!batch.items[0].entry.message.contains("98111"));
        assert!(!batch.items[0].entry.message.contains("781234"));
        assert_eq!(batch.items[0].detected_urls, vec!["https://bit.ly/hdfc-kyc-demo"]);
    }

    #[test]
    fn never_classifies_windows_gmail_toast_or_browser_history_as_gmail_email() {
        let dir = std::env::temp_dir().join(format!("cs_nogmail_notif_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("wpndatabase.db");

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE NotificationHandler (RecordId INTEGER PRIMARY KEY, PrimaryId TEXT);
             CREATE TABLE Notification (Id INTEGER PRIMARY KEY, HandlerId INTEGER, Type TEXT, Payload BLOB, ArrivalTime INTEGER);
             INSERT INTO NotificationHandler (RecordId, PrimaryId) VALUES (1, 'Chrome');",
        )
        .unwrap();

        let gmail_chrome_toast = r#"<toast><visual><binding><text>Gmail</text><text>Urgent KYC https://bit.ly/fake-toast</text><text placement="attribution">mail.google.com</text></binding></visual></toast>"#;
        conn.execute(
            "INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (1, 1, 'toast', ?1, 134000000070000000)",
            params![gmail_chrome_toast.as_bytes()],
        )
        .unwrap();

        let batch = collect_notifications_from_db(&db_path, 20);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);

        // Chrome/Windows notifications must NEVER be classified as Gmail email-content scanning
        assert!(batch.items.is_empty());

        let hist_entry = super::build_artifact_entry(
            "Google Chrome",
            "C:\\Users\\Demo\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History",
            "browser_history",
            "2026-11-29T10:00:00Z".into(),
            1_795_946_400_000,
            crate::models::LogLevel::Info,
            "Browser History",
            "Browser History URL: https://mail.google.com/mail/u/0/#inbox | Title=Urgent Account Alert - Gmail".into(),
            1,
            true,
        );
        let out = crate::analyzer::analyze_entries("HIST-CHECK", &[hist_entry]);
        assert!(
            out.findings.iter().all(|f| f.source_kind.as_deref() != Some("gmail_email") && f.source_app != "Gmail"),
            "Browser history entries must never generate gmail_email findings"
        );
    }
}
