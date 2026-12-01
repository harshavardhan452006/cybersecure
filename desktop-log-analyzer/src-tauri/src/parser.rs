use crate::models::{LogEntry, LogLevel};
use crate::privacy::inspect_and_mask;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

static RE_ISO_PREFIX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\[?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?").unwrap()
});
static RE_US_PREFIX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\[?(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s?[AP]M)?)\]?").unwrap()
});
static RE_CHROMIUM_PREFIX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\[(\d{4}/\d{6}\.\d+):([A-Z]+):([^\]]+)\]").unwrap()
});
static RE_STACK_CONTINUATION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?:\s+at\s+|\s+File\s+\x22|Traceback\s+\(most recent|Caused by:|--- End of stack|\s*\.\.\.\s+\d+\s+more|\s{2,}[A-Za-z_][\w.]*\()").unwrap()
});
static RE_XML_EVENT_ID: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"<EventID(?:\s[^>]*)?>(\d+)</EventID>").unwrap());
static RE_XML_LEVEL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"<Level>(\d+)</Level>").unwrap());
static RE_XML_TIME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"<TimeCreated\s+SystemTime=["']([^"']+)["']"#).unwrap());
static RE_XML_PROVIDER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"<Provider\s+Name=["']([^"']+)["']"#).unwrap());
static RE_XML_EXECUTION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"<Execution\s+ProcessID=["'](\d+)["']"#).unwrap());
static RE_XML_DATA_NAMED: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"<Data(?:\s+Name=["']([^"']+)["'])?[^>]*>([^<]*)</Data>"#).unwrap());
static RE_XML_MESSAGE_TAG: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?s)<Message>(.*?)</Message>").unwrap());

pub fn decode_bytes_auto(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    let slice = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &bytes[3..]
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn is_likely_binary_text(text: &str) -> bool {
    let mut total = 0usize;
    let mut bad = 0usize;
    for ch in text.chars().take(4096) {
        total += 1;
        if ch == '\0'
            || ch == '\u{FFFD}'
            || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        {
            bad += 1;
        }
    }
    total > 32 && (bad * 50) > total
}

pub fn read_file_tail_text(path: &Path, max_bytes: usize) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0) as usize;
    let mut buf = Vec::new();

    if len <= max_bytes {
        f.read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        return Ok(decode_bytes_auto(&buf));
    }

    let mut bom = [0u8; 2];
    let _ = f.read(&mut bom);
    let is_utf16_le = bom == [0xFF, 0xFE];
    let is_utf16_be = bom == [0xFE, 0xFF];

    let mut start = len.saturating_sub(max_bytes);
    if (is_utf16_le || is_utf16_be) && start % 2 != 0 {
        start = start.saturating_sub(1);
    }
    f.seek(SeekFrom::Start(start as u64))
        .map_err(|e| format!("Seek failed on {}: {e}", path.display()))?;
    f.read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading tail of {}: {e}", path.display()))?;

    let text = if is_utf16_le {
        let u16s: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if is_utf16_be {
        let u16s: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    };

    if let Some(idx) = text.find('\n') {
        Ok(text[idx + 1..].to_string())
    } else {
        Ok(text)
    }
}

pub fn parse_file(
    path: &Path,
    source_app: &str,
    max_lines: usize,
) -> Result<Vec<LogEntry>, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let path_str = path.to_string_lossy().to_string();

    if ext == "evtx" {
        return parse_evtx_file(path, source_app, max_lines);
    }

    let text = read_file_tail_text(path, 2_500_000)?;
    if text.trim().is_empty() || is_likely_binary_text(&text) {
        return Ok(Vec::new());
    }

    let entries = match ext.as_str() {
        "wer" => parse_wer_text(&text, source_app, &path_str),
        "json" | "jsonl" | "ndjson" => parse_json_text(&text, source_app, &path_str, &ext, max_lines),
        "csv" => parse_csv_text(&text, source_app, &path_str, max_lines),
        "xml" => parse_xml_text(&text, source_app, &path_str, max_lines),
        _ => parse_plain_log_text(&text, source_app, &path_str, max_lines),
    };

    Ok(entries)
}

fn parse_evtx_file(
    path: &Path,
    source_app: &str,
    max_records: usize,
) -> Result<Vec<LogEntry>, String> {
    let mut parser = evtx::EvtxParser::from_path(path)
        .map_err(|e| format!("Cannot parse .evtx {}: {e}", path.display()))?;
    let path_str = path.to_string_lossy().to_string();

    let mut all_xmls: Vec<String> = Vec::new();
    for rec in parser.records().flatten() {
        all_xmls.push(rec.data);
        if all_xmls.len() > max_records * 4 {
            let drain_to = all_xmls.len() - max_records;
            all_xmls.drain(0..drain_to);
        }
    }

    let start = all_xmls.len().saturating_sub(max_records);
    let mut out = Vec::with_capacity(all_xmls.len() - start);
    for (i, xml) in all_xmls[start..].iter().enumerate() {
        out.push(parse_evtx_xml_record(xml, source_app, &path_str, i + 1, None));
    }
    Ok(out)
}

pub fn parse_evtx_xml_record(
    xml: &str,
    source_app: &str,
    source_path: &str,
    idx: usize,
    formatted_msg: Option<String>,
) -> LogEntry {
    let event_id = RE_XML_EVENT_ID
        .captures(xml)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u32>().ok());

    let level_num = RE_XML_LEVEL
        .captures(xml)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u8>().ok())
        .unwrap_or(4);

    let level = if xml.contains("0x8010000000000000") || xml.contains("Audit Failure") {
        LogLevel::AuditFailure
    } else if xml.contains("0x8020000000000000") || xml.contains("Audit Success") {
        LogLevel::AuditSuccess
    } else {
        match level_num {
            1 => LogLevel::Critical,
            2 => LogLevel::Error,
            3 => LogLevel::Warning,
            5 => LogLevel::Debug,
            _ => LogLevel::Info,
        }
    };

    let raw_ts = RE_XML_TIME
        .captures(xml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or("");
    let has_ts = !raw_ts.is_empty();
    let (timestamp, epoch_ms) = normalize_timestamp(raw_ts);

    let provider = RE_XML_PROVIDER
        .captures(xml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| source_app.to_string());

    let pid = RE_XML_EXECUTION
        .captures(xml)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u32>().ok());

    let cleaned_formatted = formatted_msg
        .map(|s| {
            s.replace("\r\n", "\n")
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .filter(|s| !s.is_empty());

    let mut message = cleaned_formatted
        .or_else(|| {
            RE_XML_MESSAGE_TAG
                .captures(xml)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

    let mut data_pairs = Vec::new();
    for cap in RE_XML_DATA_NAMED.captures_iter(xml) {
        let val = cap.get(2).map(|m| m.as_str().trim()).unwrap_or("");
        if val.is_empty() {
            continue;
        }
        if let Some(name) = cap.get(1) {
            data_pairs.push(format!("{}={}", name.as_str(), val));
        } else {
            data_pairs.push(val.to_string());
        }
    }

    if message.is_empty() {
        if !data_pairs.is_empty() {
            message = format!(
                "[EventID {} · {}] {}",
                event_id.unwrap_or(0),
                provider,
                data_pairs.join(" | ")
            );
        } else {
            message = format!("[EventID {} · {}]", event_id.unwrap_or(0), provider);
        }
    }

    build_entry(
        source_app,
        source_path,
        "evtx",
        timestamp,
        epoch_ms,
        level,
        event_id,
        Some(provider),
        pid,
        "Windows Event",
        message,
        idx,
        has_ts,
    )
}

fn parse_wer_text(text: &str, source_app: &str, source_path: &str) -> Vec<LogEntry> {
    let mut kv: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let app_name = kv
        .get("AppName")
        .or_else(|| kv.get("FriendlyAppName"))
        .cloned()
        .unwrap_or_else(|| source_app.to_string());
    let event_type = kv
        .get("EventType")
        .cloned()
        .unwrap_or_else(|| "APPCRASH".to_string());
    let mod_name = kv
        .get("Sig[3].Value")
        .or_else(|| kv.get("FaultModuleName"))
        .cloned()
        .unwrap_or_else(|| "unknown module".to_string());
    let exc_code = kv
        .get("Sig[6].Value")
        .or_else(|| kv.get("ExceptionCode"))
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    let app_path = kv.get("AppPath").cloned().unwrap_or_default();

    let (ts, epoch, has_ts) = match kv.get("EventTime").and_then(|v| v.parse::<i64>().ok()) {
        Some(ft) => {
            let (t, e) = filetime_to_iso(ft);
            (t, e, true)
        }
        None => {
            let (t, e) = fallback_file_time(Path::new(source_path));
            (t, e, false)
        }
    };

    let msg = format!(
        "WER Crash Report [{event_type}]: App={app_name} | FaultModule={mod_name} | ExceptionCode={exc_code} | Path={app_path}"
    );

    vec![build_entry(
        &app_name,
        source_path,
        "wer",
        ts,
        epoch,
        LogLevel::Critical,
        Some(1001),
        Some(app_name.clone()),
        None,
        "Crash Report",
        msg,
        1,
        has_ts,
    )]
}

fn parse_json_text(
    text: &str,
    source_app: &str,
    source_path: &str,
    ext: &str,
    max_lines: usize,
) -> Vec<LogEntry> {
    let trimmed = text.trim();
    let mut entries = Vec::new();
    let fallback_ts = fallback_file_time(Path::new(source_path));

    if trimmed.starts_with('[') {
        if let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let start = items.len().saturating_sub(max_lines);
            for (idx, val) in items[start..].iter().enumerate() {
                if let Some(entry) = json_value_to_entry(val, source_app, source_path, ext, idx + 1, &fallback_ts) {
                    entries.push(entry);
                }
            }
            return entries;
        }
    }

    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    for (idx, line) in lines[start..].iter().enumerate() {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim()) {
            if let Some(entry) = json_value_to_entry(&val, source_app, source_path, ext, start + idx + 1, &fallback_ts) {
                entries.push(entry);
            }
        } else {
            entries.push(parse_single_plain_line(line, source_app, source_path, start + idx + 1, &fallback_ts));
        }
    }
    entries
}

fn json_value_to_entry(
    val: &serde_json::Value,
    source_app: &str,
    source_path: &str,
    kind: &str,
    line_num: usize,
    fallback_ts: &(String, i64),
) -> Option<LogEntry> {
    let obj = val.as_object()?;
    let pick_str = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(v) = obj.get(*k) {
                if let Some(s) = v.as_str() {
                    if !s.trim().is_empty() {
                        return Some(s.trim().to_string());
                    }
                } else if v.is_number() || v.is_boolean() {
                    return Some(v.to_string());
                }
            }
        }
        None
    };

    let raw_ts = pick_str(&["timestamp", "time", "@timestamp", "ts", "date", "created_at"]);
    let has_ts = raw_ts.is_some();
    let (ts, epoch) = raw_ts
        .as_deref()
        .map(normalize_timestamp)
        .unwrap_or_else(|| fallback_ts.clone());

    let level_str = pick_str(&["level", "severity", "lvl", "type"]).unwrap_or_default();
    let msg = pick_str(&["message", "msg", "error", "err", "event", "detail", "description"])
        .unwrap_or_else(|| val.to_string());
    let level = if level_str.is_empty() {
        infer_level(&msg)
    } else {
        infer_level(&level_str)
    };
    let category = pick_str(&["category", "logger", "component", "module"])
        .unwrap_or_else(|| "Structured JSON".to_string());
    let proc_name = pick_str(&["process", "processName", "app", "service"]);
    let pid = obj.get("pid").and_then(|v| v.as_u64()).map(|v| v as u32);

    Some(build_entry(
        source_app,
        source_path,
        kind,
        ts,
        epoch,
        level,
        None,
        proc_name,
        pid,
        &category,
        msg,
        line_num,
        has_ts,
    ))
}

fn parse_csv_text(text: &str, source_app: &str, source_path: &str, max_lines: usize) -> Vec<LogEntry> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header_line) = lines.next() else {
        return Vec::new();
    };
    let headers: Vec<String> = split_csv_row(header_line)
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let ts_idx = headers.iter().position(|h| h.contains("time") || h.contains("date"));
    let lvl_idx = headers.iter().position(|h| h.contains("level") || h.contains("severity"));
    let msg_idx = headers
        .iter()
        .position(|h| h.contains("message") || h.contains("msg") || h.contains("detail") || h.contains("error"));

    let rows: Vec<&str> = lines.collect();
    let start = rows.len().saturating_sub(max_lines);
    let fallback_ts = fallback_file_time(Path::new(source_path));
    let mut out = Vec::new();

    for (i, row) in rows[start..].iter().enumerate() {
        let cols = split_csv_row(row);
        let raw_ts = ts_idx.and_then(|idx| cols.get(idx)).map(|s| s.as_str()).unwrap_or("");
        let has_ts = !raw_ts.is_empty();
        let (ts, epoch) = if raw_ts.is_empty() {
            fallback_ts.clone()
        } else {
            normalize_timestamp(raw_ts)
        };
        let msg = msg_idx
            .and_then(|idx| cols.get(idx))
            .cloned()
            .unwrap_or_else(|| cols.join(" | "));
        let lvl = lvl_idx
            .and_then(|idx| cols.get(idx))
            .map(|s| infer_level(s))
            .unwrap_or_else(|| infer_level(&msg));

        out.push(build_entry(
            source_app,
            source_path,
            "csv",
            ts,
            epoch,
            lvl,
            None,
            None,
            None,
            "CSV Log",
            msg,
            start + i + 2,
            has_ts,
        ));
    }
    out
}

fn split_csv_row(row: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = row.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                cols.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    cols.push(cur.trim().to_string());
    cols
}

fn parse_xml_text(text: &str, source_app: &str, source_path: &str, max_lines: usize) -> Vec<LogEntry> {
    if text.contains("<Event ") || text.contains("<Event>") {
        let mut out = Vec::new();
        for (idx, chunk) in text.split("<Event").skip(1).take(max_lines).enumerate() {
            let xml = format!("<Event{chunk}");
            out.push(parse_evtx_xml_record(&xml, source_app, source_path, idx + 1, None));
        }
        if !out.is_empty() {
            return out;
        }
    }
    parse_plain_log_text(text, source_app, source_path, max_lines)
}

pub fn parse_plain_log_text(
    text: &str,
    source_app: &str,
    source_path: &str,
    max_lines: usize,
) -> Vec<LogEntry> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let fallback_ts = fallback_file_time(Path::new(source_path));
    let mut out: Vec<LogEntry> = Vec::new();

    for (offset, raw_line) in lines[start..].iter().enumerate() {
        let line = raw_line.trim_end();
        if line.trim().is_empty() {
            continue;
        }

        let has_ts = RE_ISO_PREFIX.is_match(line)
            || RE_US_PREFIX.is_match(line)
            || RE_CHROMIUM_PREFIX.is_match(line);
        if !has_ts && RE_STACK_CONTINUATION.is_match(line) {
            if let Some(last) = out.last_mut() {
                if last.message.len() < 4000 {
                    last.message.push('\n');
                    last.message.push_str(line.trim());
                    let (masked, _) = inspect_and_mask(&last.message);
                    last.masked_message = masked;
                    if last.level == LogLevel::Info {
                        last.level = LogLevel::Error;
                    }
                    continue;
                }
            }
        }

        out.push(parse_single_plain_line(
            line,
            source_app,
            source_path,
            start + offset + 1,
            &fallback_ts,
        ));
    }

    out
}

pub fn parse_single_plain_line(
    line: &str,
    source_app: &str,
    source_path: &str,
    line_num: usize,
    fallback_ts: &(String, i64),
) -> LogEntry {
    if let Some(cap) = RE_CHROMIUM_PREFIX.captures(line) {
        let lvl_str = cap.get(2).map(|m| m.as_str()).unwrap_or("INFO");
        let cat = cap.get(3).map(|m| m.as_str()).unwrap_or("Chromium");
        let body = line[cap.get(0).unwrap().end()..].trim();
        return build_entry(
            source_app,
            source_path,
            "app_log",
            fallback_ts.0.clone(),
            fallback_ts.1,
            infer_level(lvl_str),
            None,
            None,
            None,
            cat,
            body.to_string(),
            line_num,
            false,
        );
    }

    let (ts, epoch, body, has_ts) = if let Some(cap) = RE_ISO_PREFIX.captures(line) {
        let raw_ts = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let (ts, epoch) = normalize_timestamp(raw_ts);
        let rest = line[cap.get(0).unwrap().end()..].trim_start_matches([' ', '-', ':', ']']);
        (ts, epoch, rest.to_string(), true)
    } else if let Some(cap) = RE_US_PREFIX.captures(line) {
        let raw_ts = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let (ts, epoch) = normalize_timestamp(raw_ts);
        let rest = line[cap.get(0).unwrap().end()..].trim_start_matches([' ', '-', ':', ']']);
        (ts, epoch, rest.to_string(), true)
    } else {
        (fallback_ts.0.clone(), fallback_ts.1, line.trim().to_string(), false)
    };

    let level = infer_level(&body);
    build_entry(
        source_app,
        source_path,
        "app_log",
        ts,
        epoch,
        level,
        None,
        None,
        None,
        "App Log",
        if body.is_empty() {
            line.trim().to_string()
        } else {
            body
        },
        line_num,
        has_ts,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_entry(
    source_app: &str,
    source_path: &str,
    source_kind: &str,
    timestamp: String,
    timestamp_epoch_ms: i64,
    level: LogLevel,
    event_id: Option<u32>,
    process_name: Option<String>,
    pid: Option<u32>,
    category: &str,
    message: String,
    line_number: usize,
    has_explicit_timestamp: bool,
) -> LogEntry {
    let (masked_message, _) = inspect_and_mask(&message);
    let raw_preview: String = message.chars().take(280).collect();
    let hash_seed = format!("{source_path}:{line_number}:{timestamp}");
    let id = format!("LOG-{:x}", fnv1a64(hash_seed.as_bytes()));

    LogEntry {
        id,
        source_app: source_app.to_string(),
        source_path: source_path.to_string(),
        source_kind: source_kind.to_string(),
        timestamp,
        timestamp_epoch_ms,
        level,
        event_id,
        process_name,
        pid,
        category: category.to_string(),
        message,
        masked_message,
        raw_preview,
        line_number,
        has_explicit_timestamp,
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub fn infer_level(text: &str) -> LogLevel {
    let head: String = text.chars().take(160).collect::<String>().to_ascii_uppercase();
    if head.contains("CRITICAL")
        || head.contains("FATAL")
        || head.contains("PANIC")
        || head.contains("APPCRASH")
        || head.contains("0XC0000005")
    {
        LogLevel::Critical
    } else if head.contains("AUDIT FAILURE") || head.contains("AUDITFAILURE") {
        LogLevel::AuditFailure
    } else if head.contains("ERROR")
        || head.contains("[ERR]")
        || head.contains(" ERR ")
        || head.contains("EXCEPTION")
        || head.contains("FAILED")
    {
        LogLevel::Error
    } else if head.contains("WARN") {
        LogLevel::Warning
    } else if head.contains("DEBUG") || head.contains("TRACE") || head.contains("VERBOSE") {
        LogLevel::Debug
    } else {
        LogLevel::Info
    }
}

pub fn normalize_timestamp(raw: &str) -> (String, i64) {
    let s = raw.trim();
    if s.is_empty() {
        let now = Utc::now();
        return (now.to_rfc3339(), now.timestamp_millis());
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        let utc = dt.with_timezone(&Utc);
        return (utc.to_rfc3339(), utc.timestamp_millis());
    }
    for fmt in &[
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            let utc = Utc.from_utc_datetime(&ndt);
            return (utc.to_rfc3339(), utc.timestamp_millis());
        }
    }
    if let Ok(num) = s.parse::<i64>() {
        let ms = if num > 10_000_000_000 { num } else { num * 1000 };
        if let Some(dt) = DateTime::from_timestamp_millis(ms) {
            return (dt.to_rfc3339(), ms);
        }
    }
    let now = Utc::now();
    (now.to_rfc3339(), now.timestamp_millis())
}

pub fn filetime_to_iso(ft: i64) -> (String, i64) {
    // Windows FILETIME: 100ns intervals since 1601-01-01
    let unix_secs = (ft / 10_000_000) - 11_644_473_600;
    if let Some(dt) = DateTime::from_timestamp(unix_secs, 0) {
        (dt.to_rfc3339(), dt.timestamp_millis())
    } else {
        let now = Utc::now();
        (now.to_rfc3339(), now.timestamp_millis())
    }
}

pub fn fallback_file_time(path: &Path) -> (String, i64) {
    if let Ok(meta) = std::fs::metadata(path) {
        if let Ok(modified) = meta.modified() {
            let dt: DateTime<Utc> = modified.into();
            return (dt.to_rfc3339(), dt.timestamp_millis());
        }
    }
    let now = Utc::now();
    (now.to_rfc3339(), now.timestamp_millis())
}

#[cfg(test)]
mod tests {
    use super::{parse_json_text, parse_plain_log_text, parse_wer_text};
    use crate::models::LogLevel;

    #[test]
    fn folds_stack_traces_and_parses_json() {
        let log = "2026-11-28 10:15:00 ERROR Unhandled exception in DesktopSync\n  at SyncWorker.run(sync.cs:88)\n  at Program.main(program.cs:12)\n2026-11-28 10:15:05 INFO Recovered";
        let entries = parse_plain_log_text(log, "DesktopSync", "app.log", 100);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].level, LogLevel::Error);
        assert!(entries[0].has_explicit_timestamp);
        assert!(entries[0].message.contains("SyncWorker.run"));

        let jsonl = r#"{"timestamp":"2026-11-28T11:00:00Z","level":"critical","message":"GPU process exited unexpectedly"}"#;
        let j_entries = parse_json_text(jsonl, "ElectronApp", "main.jsonl", "jsonl", 50);
        assert_eq!(j_entries.len(), 1);
        assert_eq!(j_entries[0].level, LogLevel::Critical);
    }

    #[test]
    fn parses_wer_report() {
        let wer = "EventType=APPCRASH\nAppName=WidgetStudio.exe\nAppPath=C:\\Program Files\\Widget\\WidgetStudio.exe\nSig[3].Value=ntdll.dll\nSig[6].Value=c0000005\n";
        let entries = parse_wer_text(wer, "WER", "Report.wer");
        assert_eq!(entries.len(), 1);
        assert!(entries[0].message.contains("c0000005"));
    }
}
