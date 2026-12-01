use crate::models::{LogEntry, LogSourceInfo};
use crate::parser::{fallback_file_time, filetime_to_iso, parse_evtx_xml_record, parse_file};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const SKIP_DIRS: &[&str] = &[
    "cache",
    "code cache",
    "gpucache",
    "dawncache",
    "grshadercache",
    "shadercache",
    "indexeddb",
    "service worker",
    "blob_storage",
    "node_modules",
    ".git",
    "__pycache__",
    "site-packages",
    "cargo",
    "rustup",
    "ebwebview",
    "webview2",
    "npm-cache",
    "_logs",
    "pip",
    "v8-compile-cache",
    "ms-playwright",
    "ai.cybersecure.logguard",
    "webcache",
    "contactpictures",
];

const EVENT_CHANNELS: &[(&str, &str, bool)] = &[
    ("Application", "Windows Application Log", false),
    ("System", "Windows System Log", false),
    (
        "Microsoft-Windows-PowerShell/Operational",
        "PowerShell Operational Log",
        false,
    ),
    (
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft Defender Log",
        false,
    ),
    (
        "Microsoft-Windows-TaskScheduler/Operational",
        "Task Scheduler Log",
        false,
    ),
    ("Security", "Windows Security Audit Log", true),
];

pub fn should_skip_path(path: &Path) -> bool {
    let low = path.to_string_lossy().to_ascii_lowercase();
    SKIP_DIRS.iter().any(|skip| {
        low.contains(&format!("\\{skip}\\")) || low.ends_with(&format!("\\{skip}"))
    })
}

pub fn is_supported_log_file(path: &Path) -> bool {
    if should_skip_path(path) {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    if matches!(
        ext.as_str(),
        "evtx" | "log" | "jsonl" | "ndjson" | "wer"
    ) {
        return true;
    }

    let path_low = path.to_string_lossy().to_ascii_lowercase();
    let name_low = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if matches!(ext.as_str(), "txt" | "json" | "csv" | "xml") {
        return path_low.contains("\\log")
            || path_low.contains("\\crash")
            || path_low.contains("\\diag")
            || path_low.contains("\\wer\\")
            || name_low.contains("log")
            || name_low.contains("error")
            || name_low.contains("crash")
            || name_low.contains("debug");
    }

    if name_low.contains("applog.txt") {
        return true;
    }

    name_low.contains(".log.")
}

pub fn discover_sources(is_admin: bool) -> (Vec<LogSourceInfo>, Vec<PathBuf>) {
    let mut sources = Vec::new();
    let mut discovered_files = Vec::new();

    // 1. Live Windows Event Log Channels with real record counts, sizes, and last write timestamps
    for (channel, label, needs_admin) in EVENT_CHANNELS {
        let meta = query_channel_metadata_win32(channel);
        let accessible = if *needs_admin {
            is_admin || meta.is_some()
        } else {
            meta.is_some()
        };
        let (record_count, file_size, last_write) = meta.unwrap_or_else(|| {
            (0, 0, "Requires UAC".to_string())
        });
        sources.push(LogSourceInfo {
            id: format!("evtx-{}", channel.to_ascii_lowercase().replace(['/', ' '], "-")),
            app_name: (*label).to_string(),
            category: "windows_event".to_string(),
            path: (*channel).to_string(),
            format: "evtx".to_string(),
            file_count: record_count,
            total_bytes: file_size,
            latest_modified: last_write,
            accessible,
            requires_admin: *needs_admin,
        });
    }

    // 2. AppData, LocalAppData, ProgramData, WER, Temp (ordered cleanly so desktop apps precede Temp noise)
    let mut roots: Vec<(&str, PathBuf)> = Vec::new();
    if let Some(p) = std::env::var_os("APPDATA") {
        roots.push(("app_log", PathBuf::from(p)));
    }
    if let Some(p) = std::env::var_os("LOCALAPPDATA") {
        let local = PathBuf::from(p);
        roots.push(("wer_crash", local.join("CrashDumps")));
        roots.push(("wer_crash", local.join("Microsoft").join("Windows").join("WER")));
        roots.push(("app_log", local));
    }
    if let Some(p) = std::env::var_os("PROGRAMDATA") {
        let pd = PathBuf::from(p);
        roots.push(("wer_crash", pd.join("Microsoft").join("Windows").join("WER")));
        roots.push(("app_log", pd));
    }
    if let Some(p) = std::env::var_os("TEMP") {
        roots.push(("app_log", PathBuf::from(p)));
    }

    struct GroupAgg {
        app_name: String,
        category: String,
        root_path: String,
        files: Vec<PathBuf>,
        total_bytes: u64,
        latest_epoch: i64,
        latest_iso: String,
        accessible: bool,
    }

    let mut groups: BTreeMap<(String, String), GroupAgg> = BTreeMap::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for (cat, root) in roots {
        if !root.exists() {
            continue;
        }
        let walker = WalkDir::new(&root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if !e.file_type().is_dir() {
                    return true;
                }
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                !SKIP_DIRS.iter().any(|skip| name == *skip)
            });

        let mut files_in_root = 0usize;
        for entry_res in walker {
            if files_in_root > 1500 {
                break;
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path().to_path_buf();
            if seen_paths.contains(&path) || !is_supported_log_file(&path) {
                continue;
            }

            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.len() == 0 {
                continue;
            }
            seen_paths.insert(path.clone());
            files_in_root += 1;

            let app_name = infer_app_name(&root, &path, cat);
            let (ts_iso, ts_epoch) = fallback_file_time(&path);
            let group_key = (app_name.clone(), cat.to_string());
            let dir_display = path
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| root.to_string_lossy().to_string());

            discovered_files.push(path.clone());
            groups
                .entry(group_key)
                .and_modify(|g| {
                    g.files.push(path.clone());
                    g.total_bytes += meta.len();
                    if ts_epoch > g.latest_epoch {
                        g.latest_epoch = ts_epoch;
                        g.latest_iso = ts_iso.clone();
                    }
                })
                .or_insert_with(|| GroupAgg {
                    app_name,
                    category: cat.to_string(),
                    root_path: dir_display,
                    files: vec![path],
                    total_bytes: meta.len(),
                    latest_epoch: ts_epoch,
                    latest_iso: ts_iso,
                    accessible: true,
                });
        }
    }

    let mut app_sources: Vec<LogSourceInfo> = groups
        .into_values()
        .enumerate()
        .map(|(i, g)| LogSourceInfo {
            id: format!("src-app-{i}"),
            app_name: g.app_name,
            category: g.category,
            path: g.root_path,
            format: "multi".to_string(),
            file_count: g.files.len(),
            total_bytes: g.total_bytes,
            latest_modified: g.latest_iso,
            accessible: g.accessible,
            requires_admin: false,
        })
        .collect();

    app_sources.sort_by(|a, b| b.latest_modified.cmp(&a.latest_modified));
    app_sources.truncate(80);
    sources.extend(crate::artifacts::discover_artifact_sources());
    sources.extend(app_sources);

    (sources, discovered_files)
}

pub fn infer_app_name(root: &Path, file: &Path, cat: &str) -> String {
    if cat == "wer_crash" {
        return "Windows Error Reporting & CrashDumps".to_string();
    }
    if let Ok(rel) = file.strip_prefix(root) {
        if let Some(first) = rel.components().next() {
            let raw = first.as_os_str().to_string_lossy().to_string();
            return match raw.as_str() {
                "Code" => "Microsoft VS Code".to_string(),
                "discord" => "Discord".to_string(),
                "Slack" => "Slack".to_string(),
                "Microsoft" => {
                    let mut comps = rel.components();
                    comps.next();
                    if let Some(second) = comps.next() {
                        format!("Microsoft {}", second.as_os_str().to_string_lossy())
                    } else {
                        "Microsoft Windows".to_string()
                    }
                }
                "Packages" => {
                    let mut comps = rel.components();
                    comps.next();
                    if let Some(pkg) = comps.next() {
                        let pkg_name = pkg.as_os_str().to_string_lossy();
                        if pkg_name.starts_with("5319275A.WhatsAppDesktop") {
                            "WhatsApp Desktop".to_string()
                        } else {
                            pkg_name.to_string()
                        }
                    } else {
                        "Windows Apps".to_string()
                    }
                }
                _ => raw,
            };
        }
    }
    file.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "Desktop App".to_string())
}

pub fn expand_custom_paths(paths: &[String]) -> (Vec<LogSourceInfo>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    let mut sources = Vec::new();

    for raw in paths {
        let p = PathBuf::from(raw);
        if !p.exists() {
            continue;
        }
        if p.is_file() {
            if seen.insert(p.clone()) {
                let meta_len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                let (ts, _) = fallback_file_time(&p);
                let app = p
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Custom Log".to_string());
                sources.push(LogSourceInfo {
                    id: format!("custom-{}", sources.len() + 1),
                    app_name: app,
                    category: "custom".to_string(),
                    path: p.to_string_lossy().to_string(),
                    format: p
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("log")
                        .to_string(),
                    file_count: 1,
                    total_bytes: meta_len,
                    latest_modified: ts,
                    accessible: true,
                    requires_admin: false,
                });
                files.push(p);
            }
        } else if p.is_dir() {
            let mut dir_count = 0usize;
            let mut dir_bytes = 0u64;
            for entry in WalkDir::new(&p).max_depth(5).into_iter().flatten() {
                if entry.file_type().is_file() {
                    let fp = entry.path().to_path_buf();
                    let ext = fp
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let allowed = matches!(
                        ext.as_str(),
                        "evtx" | "log" | "txt" | "json" | "jsonl" | "ndjson" | "csv" | "xml" | "wer"
                            | "png" | "jpg" | "jpeg" | "webp" | "exe" | "msi" | "ps1" | "bat"
                            | "cmd" | "vbs" | "hta" | "scr" | "lnk" | "iso" | "zip" | "apk"
                    ) || fp.to_string_lossy().to_ascii_lowercase().contains(".log.");
                    if allowed && seen.insert(fp.clone()) {
                        dir_count += 1;
                        dir_bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
                        files.push(fp);
                        if dir_count >= 250 {
                            break;
                        }
                    }
                }
            }
            let (ts, _) = fallback_file_time(&p);
            sources.push(LogSourceInfo {
                id: format!("custom-dir-{}", sources.len() + 1),
                app_name: p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Custom Folder".to_string()),
                category: "custom".to_string(),
                path: p.to_string_lossy().to_string(),
                format: "folder".to_string(),
                file_count: dir_count,
                total_bytes: dir_bytes,
                latest_modified: ts,
                accessible: true,
                requires_admin: false,
            });
        }
    }

    (sources, files)
}

pub fn collect_entries_from_files(
    files: &[PathBuf],
    max_lines_per_file: usize,
    custom_app_label: Option<&str>,
) -> Vec<LogEntry> {
    let mut dated: Vec<(i64, &PathBuf)> = files
        .iter()
        .map(|f| {
            let epoch = std::fs::metadata(f)
                .and_then(|m| m.modified())
                .map(|st| {
                    let dt: DateTime<Utc> = st.into();
                    dt.timestamp_millis()
                })
                .unwrap_or(0);
            (epoch, f)
        })
        .collect();
    dated.sort_by(|a, b| b.0.cmp(&a.0));
    dated.truncate(90);

    let mut entries = Vec::new();
    for (_, path) in dated {
        let app = custom_app_label
            .map(str::to_string)
            .unwrap_or_else(|| infer_file_app(path));
        if let Ok(mut parsed) = parse_file(path, &app, max_lines_per_file) {
            entries.append(&mut parsed);
        }
        if entries.len() >= 18_000 {
            break;
        }
    }
    entries
}

pub fn infer_file_app(path: &Path) -> String {
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    if lower.contains("5319275a.whatsappdesktop_") || lower.contains("\\whatsapp\\") {
        return "WhatsApp Desktop".to_string();
    }
    if lower.contains("\\wer\\") || lower.contains("\\crashdumps\\") {
        return "Windows Error Reporting".to_string();
    }
    for env_var in ["APPDATA", "LOCALAPPDATA", "PROGRAMDATA"] {
        if let Some(base) = std::env::var_os(env_var) {
            let bp = PathBuf::from(base);
            if path.starts_with(&bp) {
                return infer_app_name(&bp, path, "app_log");
            }
        }
    }
    path.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "Custom App".to_string())
}

#[cfg(windows)]
fn query_channel_metadata_win32(channel: &str) -> Option<(usize, u64, String)> {
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtGetLogInfo, EvtLogFileSize, EvtLogLastWriteTime, EvtLogNumberOfLogRecords,
        EvtOpenChannelPath, EvtOpenLog, EVT_HANDLE, EVT_VARIANT,
    };

    let channel_w: Vec<u16> = channel.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let log_handle: EVT_HANDLE = EvtOpenLog(0, channel_w.as_ptr(), EvtOpenChannelPath);
        if log_handle == 0 {
            return None;
        }

        let mut used = 0u32;
        let mut var_count: EVT_VARIANT = std::mem::zeroed();
        let ok_count = EvtGetLogInfo(
            log_handle,
            EvtLogNumberOfLogRecords,
            std::mem::size_of::<EVT_VARIANT>() as u32,
            &mut var_count,
            &mut used,
        );
        let record_count = if ok_count != 0 {
            var_count.Anonymous.UInt64Val as usize
        } else {
            0
        };

        let mut var_size: EVT_VARIANT = std::mem::zeroed();
        let ok_size = EvtGetLogInfo(
            log_handle,
            EvtLogFileSize,
            std::mem::size_of::<EVT_VARIANT>() as u32,
            &mut var_size,
            &mut used,
        );
        let file_size = if ok_size != 0 {
            var_size.Anonymous.UInt64Val
        } else {
            0
        };

        let mut var_time: EVT_VARIANT = std::mem::zeroed();
        let ok_time = EvtGetLogInfo(
            log_handle,
            EvtLogLastWriteTime,
            std::mem::size_of::<EVT_VARIANT>() as u32,
            &mut var_time,
            &mut used,
        );
        let last_write = if ok_time != 0 && var_time.Anonymous.FileTimeVal > 0 {
            filetime_to_iso(var_time.Anonymous.FileTimeVal as i64).0
        } else {
            Utc::now().to_rfc3339()
        };

        EvtClose(log_handle);
        Some((record_count, file_size, last_write))
    }
}

#[cfg(not(windows))]
fn query_channel_metadata_win32(_channel: &str) -> Option<(usize, u64, String)> {
    None
}

/// Reads recent events directly from live Windows Event Log channels via wevtapi.dll.
#[cfg(windows)]
pub fn query_windows_event_channels(
    include_security: bool,
    max_per_channel: usize,
) -> Vec<LogEntry> {
    let mut out = Vec::new();
    for (channel, label, needs_admin) in EVENT_CHANNELS {
        if *needs_admin && !include_security {
            continue;
        }
        if let Ok(mut recs) = query_single_channel_win32(channel, label, max_per_channel) {
            out.append(&mut recs);
        }
    }
    out
}

#[cfg(not(windows))]
pub fn query_windows_event_channels(
    _include_security: bool,
    _max_per_channel: usize,
) -> Vec<LogEntry> {
    Vec::new()
}

#[cfg(windows)]
fn query_single_channel_win32(
    channel: &str,
    label: &str,
    max_events: usize,
) -> Result<Vec<LogEntry>, String> {
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtFormatMessage, EvtFormatMessageEvent, EvtNext, EvtOpenPublisherMetadata,
        EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EVT_HANDLE,
    };

    let channel_w: Vec<u16> = channel.encode_utf16().chain(std::iter::once(0)).collect();
    let query_w: Vec<u16> = "*".encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let handle: EVT_HANDLE = EvtQuery(
            0,
            channel_w.as_ptr(),
            query_w.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        );
        if handle == 0 {
            return Err(format!("Cannot query channel {channel}"));
        }

        let mut results = Vec::new();
        let mut pub_cache: HashMap<String, EVT_HANDLE> = HashMap::new();
        let mut batch = [0isize; 32];
        let mut idx = 0usize;

        'outer: while results.len() < max_events {
            let mut returned: u32 = 0;
            let ok = EvtNext(
                handle,
                batch.len() as u32,
                batch.as_mut_ptr(),
                2000,
                0,
                &mut returned,
            );
            if ok == 0 || returned == 0 {
                break;
            }
            for &evt_handle in &batch[..returned as usize] {
                if evt_handle == 0 {
                    continue;
                }
                if let Some(xml) = render_event_xml(evt_handle) {
                    idx += 1;
                    let mut entry = parse_evtx_xml_record(&xml, label, channel, idx, None);
                    if let Some(ref prov) = entry.process_name {
                        let pub_handle = *pub_cache.entry(prov.clone()).or_insert_with(|| {
                            let prov_w: Vec<u16> =
                                prov.encode_utf16().chain(std::iter::once(0)).collect();
                            EvtOpenPublisherMetadata(0, prov_w.as_ptr(), std::ptr::null(), 0, 0)
                        });
                        if pub_handle != 0 {
                            let mut used = 0u32;
                            let mut msg_buf = vec![0u16; 2048];
                            let ok_msg = EvtFormatMessage(
                                pub_handle,
                                evt_handle,
                                0,
                                0,
                                std::ptr::null(),
                                EvtFormatMessageEvent,
                                msg_buf.len() as u32,
                                msg_buf.as_mut_ptr(),
                                &mut used,
                            );
                            if ok_msg != 0 {
                                let len = msg_buf
                                    .iter()
                                    .position(|&c| c == 0)
                                    .unwrap_or(msg_buf.len());
                                let formatted = String::from_utf16_lossy(&msg_buf[..len]);
                                if !formatted.trim().is_empty() {
                                    entry = parse_evtx_xml_record(
                                        &xml,
                                        label,
                                        channel,
                                        idx,
                                        Some(formatted),
                                    );
                                }
                            }
                        }
                    }
                    results.push(entry);
                }
                EvtClose(evt_handle);
                if results.len() >= max_events {
                    break 'outer;
                }
            }
        }

        for (_, ph) in pub_cache {
            if ph != 0 {
                EvtClose(ph);
            }
        }
        EvtClose(handle);
        Ok(results)
    }
}

#[cfg(windows)]
unsafe fn render_event_xml(evt_handle: isize) -> Option<String> {
    use windows_sys::Win32::System::EventLog::{EvtRender, EvtRenderEventXml};

    let mut used: u32 = 0;
    let mut prop_count: u32 = 0;
    let mut buf = vec![0u16; 8192];

    let ok = EvtRender(
        0,
        evt_handle,
        EvtRenderEventXml,
        (buf.len() * 2) as u32,
        buf.as_mut_ptr() as *mut core::ffi::c_void,
        &mut used,
        &mut prop_count,
    );

    if ok == 0 && used > (buf.len() * 2) as u32 {
        buf.resize((used as usize / 2) + 2, 0);
        let ok2 = EvtRender(
            0,
            evt_handle,
            EvtRenderEventXml,
            (buf.len() * 2) as u32,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut used,
            &mut prop_count,
        );
        if ok2 == 0 {
            return None;
        }
    } else if ok == 0 {
        return None;
    }

    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}
