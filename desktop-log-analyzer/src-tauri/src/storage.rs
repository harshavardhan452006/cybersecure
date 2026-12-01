use crate::models::{AppSettings, Finding, LogEntry, SavedScanRun, ScanSummary};
use rusqlite::{params, Connection};
use std::path::PathBuf;

pub struct Storage {
    db_path: PathBuf,
}

impl Storage {
    pub fn init() -> Result<Self, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("CyberSecureLogGuard");
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("Failed to create app data directory: {e}"))?;
        let db_path = dir.join("history.db");

        let conn = Connection::open(&db_path)
            .map_err(|e| format!("Failed to open SQLite database: {e}"))?;

        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS scan_runs (
                run_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                scope_label TEXT NOT NULL,
                is_admin_elevated INTEGER NOT NULL,
                sources_scanned INTEGER NOT NULL,
                entries_parsed INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                dangerous_count INTEGER NOT NULL,
                suspicious_count INTEGER NOT NULL,
                overall_score INTEGER NOT NULL,
                grade TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                source_app TEXT NOT NULL,
                category TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                title TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS app_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                settings_json TEXT NOT NULL,
                analyst_note_dpapi BLOB
            );
            CREATE TABLE IF NOT EXISTS bookmarked_entries (
                entry_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                source_app TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notification_dedup (
                dedup_key TEXT PRIMARY KEY,
                last_seen_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS bridge_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                token TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS live_entries (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                source_app TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| format!("Failed to migrate SQLite schema: {e}"))?;

        Ok(Self { db_path })
    }

    #[cfg(test)]
    pub fn open_for_test(db_path: PathBuf) -> Result<Self, String> {
        let conn = Connection::open(&db_path)
            .map_err(|e| format!("Failed to open SQLite database: {e}"))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS scan_runs (
                run_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                scope_label TEXT NOT NULL,
                is_admin_elevated INTEGER NOT NULL,
                sources_scanned INTEGER NOT NULL,
                entries_parsed INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                dangerous_count INTEGER NOT NULL,
                suspicious_count INTEGER NOT NULL,
                overall_score INTEGER NOT NULL,
                grade TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                source_app TEXT NOT NULL,
                category TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                title TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notification_dedup (
                dedup_key TEXT PRIMARY KEY,
                last_seen_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS bridge_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                token TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS live_entries (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                source_app TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| format!("Failed migrating test DB: {e}"))?;
        Ok(Self { db_path })
    }

    pub fn data_dir(&self) -> PathBuf {
        self.db_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn connect(&self) -> Result<Connection, String> {
        Connection::open(&self.db_path).map_err(|e| format!("SQLite connect error: {e}"))
    }

    pub fn save_scan(&self, summary: &ScanSummary, findings: &[Finding]) -> Result<(), String> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("SQLite tx error: {e}"))?;

        tx.execute(
            "INSERT OR REPLACE INTO scan_runs (run_id, created_at, scope_label, is_admin_elevated, sources_scanned, entries_parsed, findings_count, dangerous_count, suspicious_count, overall_score, grade)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                summary.run_id,
                summary.created_at,
                summary.scope_label,
                summary.is_admin_elevated as i32,
                summary.sources_scanned as i64,
                summary.entries_parsed as i64,
                summary.findings_count as i64,
                summary.dangerous_count as i64,
                summary.suspicious_count as i64,
                summary.overall_score as i64,
                summary.grade,
            ],
        )
        .map_err(|e| format!("Failed to store scan run: {e}"))?;

        for f in findings {
            let json = serde_json::to_string(f).unwrap_or_default();
            tx.execute(
                "INSERT OR REPLACE INTO findings (id, run_id, created_at, source_app, category, verdict, risk_score, title, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    f.id,
                    f.run_id,
                    f.created_at,
                    f.source_app,
                    f.category,
                    format!("{:?}", f.verdict),
                    f.risk_score as i64,
                    f.title,
                    json
                ],
            )
            .map_err(|e| format!("Failed to store finding: {e}"))?;
        }

        tx.commit().map_err(|e| format!("SQLite commit error: {e}"))
    }

    pub fn update_finding_ai(&self, finding_id: &str, ai_text: &str) -> Result<(), String> {
        let conn = self.connect()?;
        let payload_opt: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM findings WHERE id = ?1",
                params![finding_id],
                |row| row.get(0),
            )
            .ok();

        if let Some(payload) = payload_opt {
            if let Ok(mut finding) = serde_json::from_str::<Finding>(&payload) {
                finding.ai_explanation = Some(ai_text.to_string());
                if let Ok(updated) = serde_json::to_string(&finding) {
                    conn.execute(
                        "UPDATE findings SET payload_json = ?1 WHERE id = ?2",
                        params![updated, finding_id],
                    )
                    .map_err(|e| format!("Failed updating finding AI text: {e}"))?;
                }
            }
        }
        Ok(())
    }

    pub fn list_scan_runs(&self, limit: usize) -> Result<Vec<SavedScanRun>, String> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT run_id, created_at, scope_label, sources_scanned, entries_parsed, findings_count, dangerous_count, suspicious_count, overall_score, grade
                 FROM scan_runs ORDER BY created_at DESC LIMIT ?1",
            )
            .map_err(|e| format!("SQLite query error: {e}"))?;

        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(SavedScanRun {
                    run_id: row.get(0)?,
                    created_at: row.get(1)?,
                    scope_label: row.get(2)?,
                    sources_scanned: row.get::<_, i64>(3)? as usize,
                    entries_parsed: row.get::<_, i64>(4)? as usize,
                    findings_count: row.get::<_, i64>(5)? as usize,
                    dangerous_count: row.get::<_, i64>(6)? as usize,
                    suspicious_count: row.get::<_, i64>(7)? as usize,
                    overall_score: row.get::<_, i64>(8)? as u8,
                    grade: row.get(9)?,
                })
            })
            .map_err(|e| format!("SQLite map error: {e}"))?;

        let mut out = Vec::new();
        for item in rows.flatten() {
            out.push(item);
        }
        Ok(out)
    }

    pub fn load_run_findings(&self, run_id: &str) -> Result<Vec<Finding>, String> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM findings WHERE run_id = ?1 ORDER BY risk_score DESC")
            .map_err(|e| format!("SQLite query error: {e}"))?;
        let rows = stmt
            .query_map(params![run_id], |row| row.get::<_, String>(0))
            .map_err(|e| format!("SQLite map error: {e}"))?;
        let mut out = Vec::new();
        for json in rows.flatten() {
            if let Ok(f) = serde_json::from_str::<Finding>(&json) {
                out.push(f);
            }
        }
        Ok(out)
    }

    pub fn load_settings(&self) -> AppSettings {
        let Ok(conn) = self.connect() else {
            return AppSettings::default();
        };
        let row: Result<(String, Option<Vec<u8>>), _> = conn.query_row(
            "SELECT settings_json, analyst_note_dpapi FROM app_settings WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );

        match row {
            Ok((json, note_blob)) => {
                let mut settings = serde_json::from_str::<AppSettings>(&json).unwrap_or_default();
                if !settings.guard_user_configured {
                    settings.realtime_guard_enabled = true;
                    settings.guard_user_configured = true;
                }
                if let Some(blob) = note_blob {
                    if !blob.is_empty() {
                        if let Some(plain) = dpapi_unprotect(&blob) {
                            settings.analyst_note = plain;
                        }
                    }
                }
                settings
            }
            Err(_) => AppSettings::default(),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), String> {
        let conn = self.connect()?;
        let mut sanitized = settings.clone();
        let note_plain = std::mem::take(&mut sanitized.analyst_note);
        let note_blob = if note_plain.is_empty() {
            Vec::new()
        } else {
            dpapi_protect(note_plain.as_bytes()).unwrap_or_else(|| note_plain.into_bytes())
        };
        let json = serde_json::to_string(&sanitized)
            .map_err(|e| format!("Settings serialize error: {e}"))?;

        conn.execute(
            "INSERT OR REPLACE INTO app_settings (id, settings_json, analyst_note_dpapi) VALUES (1, ?1, ?2)",
            params![json, note_blob],
        )
        .map_err(|e| format!("Settings write error: {e}"))?;
        Ok(())
    }

    pub fn save_live_finding(&self, finding: &Finding) -> Result<(), String> {
        let conn = self.connect()?;
        let json = serde_json::to_string(finding)
            .map_err(|e| format!("Failed serializing live finding: {e}"))?;
        conn.execute(
            "INSERT OR REPLACE INTO findings (id, run_id, created_at, source_app, category, verdict, risk_score, title, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                finding.id,
                "LIVE-GUARD",
                finding.created_at,
                finding.source_app,
                finding.category,
                format!("{:?}", finding.verdict),
                finding.risk_score as i64,
                finding.title,
                json
            ],
        )
        .map_err(|e| format!("Failed saving live finding: {e}"))?;

        let (total_cnt, danger_cnt, susp_cnt): (i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*),
                        SUM(CASE WHEN verdict = 'Dangerous' THEN 1 ELSE 0 END),
                        SUM(CASE WHEN verdict = 'Suspicious' THEN 1 ELSE 0 END)
                 FROM findings WHERE run_id = 'LIVE-GUARD'",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                    ))
                },
            )
            .unwrap_or((1, 0, 0));

        let entries_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM live_entries", [], |r| r.get(0))
            .unwrap_or(total_cnt);

        let _ = conn.execute(
            "INSERT OR REPLACE INTO scan_runs
             (run_id, created_at, scope_label, is_admin_elevated, sources_scanned, entries_parsed, findings_count, dangerous_count, suspicious_count, overall_score, grade)
             VALUES ('LIVE-GUARD', ?1, 'Real-Time Live Guard Alerts (WhatsApp / Gmail / SMS)', 0, 4, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                finding.created_at,
                entries_cnt,
                total_cnt,
                danger_cnt,
                susp_cnt,
                if danger_cnt > 0 { 45i64 } else { 72i64 },
                if danger_cnt > 0 { "D" } else { "B" },
            ],
        );

        Ok(())
    }

    /// Saves a strictly PII-masked live entry (no unmasked message or email username persisted).
    pub fn save_live_entry(&self, entry: &LogEntry) -> Result<(), String> {
        let conn = self.connect()?;
        let mut sanitized = entry.clone();
        sanitized.message = sanitized.masked_message.clone();
        sanitized.raw_preview = sanitized.masked_message.chars().take(180).collect();
        let json = serde_json::to_string(&sanitized)
            .map_err(|e| format!("Failed serializing live entry: {e}"))?;
        conn.execute(
            "INSERT OR REPLACE INTO live_entries (id, created_at, source_app, source_kind, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                sanitized.id,
                sanitized.timestamp,
                sanitized.source_app,
                sanitized.source_kind,
                json
            ],
        )
        .map_err(|e| format!("Failed saving live entry: {e}"))?;
        Ok(())
    }

    pub fn load_recent_live_entries(&self, limit: usize) -> Result<Vec<LogEntry>, String> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM live_entries ORDER BY created_at DESC LIMIT ?1")
            .map_err(|e| format!("SQLite live_entries query error: {e}"))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| row.get::<_, String>(0))
            .map_err(|e| format!("SQLite live_entries map error: {e}"))?;
        let mut out = Vec::new();
        for json in rows.flatten() {
            if let Ok(e) = serde_json::from_str::<LogEntry>(&json) {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// Checks whether a notification record or content fingerprint has already been processed
    /// (always suppressing identical record keys, and suppressing identical content fingerprints
    /// within `content_ttl_ms`). Only opaque hashes and epoch timestamps are persisted.
    pub fn is_notification_duplicate_or_mark(
        &self,
        record_key: &str,
        content_fingerprint: &str,
        now_ms: i64,
        content_ttl_ms: i64,
        mark_only: bool,
    ) -> bool {
        let Ok(conn) = self.connect() else {
            return false;
        };
        let rec_key = format!("rec:{record_key}");
        let fp_key = format!("fp:{content_fingerprint}");

        let rec_seen: bool = conn
            .query_row(
                "SELECT 1 FROM notification_dedup WHERE dedup_key = ?1",
                params![&rec_key],
                |_| Ok(true),
            )
            .unwrap_or(false);

        let fp_last: Option<i64> = conn
            .query_row(
                "SELECT last_seen_ms FROM notification_dedup WHERE dedup_key = ?1",
                params![&fp_key],
                |r| r.get(0),
            )
            .ok();

        let fp_recent = fp_last
            .map(|ts| now_ms.saturating_sub(ts) < content_ttl_ms)
            .unwrap_or(false);

        let _ = conn.execute(
            "INSERT OR REPLACE INTO notification_dedup (dedup_key, last_seen_ms) VALUES (?1, ?2)",
            params![&rec_key, now_ms],
        );
        let _ = conn.execute(
            "INSERT OR REPLACE INTO notification_dedup (dedup_key, last_seen_ms) VALUES (?1, ?2)",
            params![&fp_key, now_ms],
        );

        // Opportunistically prune old content fingerprint rows older than 7 days
        let cutoff = now_ms.saturating_sub(7 * 24 * 3600 * 1000);
        let _ = conn.execute(
            "DELETE FROM notification_dedup WHERE dedup_key LIKE 'fp:%' AND last_seen_ms < ?1",
            params![cutoff],
        );

        if mark_only {
            false
        } else {
            rec_seen || fp_recent
        }
    }

    pub fn get_or_create_bridge_token(&self) -> Result<String, String> {
        let conn = self.connect()?;
        if let Ok(tok) = conn.query_row(
            "SELECT token FROM bridge_config WHERE id = 1",
            [],
            |r| r.get::<_, String>(0),
        ) {
            if tok.len() >= 24 {
                return Ok(tok);
            }
        }
        let tok = generate_random_token();
        conn.execute(
            "INSERT OR REPLACE INTO bridge_config (id, token) VALUES (1, ?1)",
            params![&tok],
        )
        .map_err(|e| format!("Failed saving bridge token: {e}"))?;
        Ok(tok)
    }

    pub fn regenerate_bridge_token(&self) -> Result<String, String> {
        let conn = self.connect()?;
        let tok = generate_random_token();
        conn.execute(
            "INSERT OR REPLACE INTO bridge_config (id, token) VALUES (1, ?1)",
            params![&tok],
        )
        .map_err(|e| format!("Failed rotating bridge token: {e}"))?;
        Ok(tok)
    }

    pub fn clear_history(&self) -> Result<(), String> {
        let conn = self.connect()?;
        conn.execute_batch(
            "DELETE FROM findings; DELETE FROM scan_runs; DELETE FROM live_entries; DELETE FROM bookmarked_entries; DELETE FROM notification_dedup;",
        )
        .map_err(|e| format!("Failed clearing history: {e}"))
    }
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 || out_blob.pbData.is_null() {
            return None;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let res = slice.to_vec();
        LocalFree(out_blob.pbData as _);
        Some(res)
    }
}

#[cfg(not(windows))]
fn dpapi_protect(data: &[u8]) -> Option<Vec<u8>> {
    Some(data.to_vec())
}

#[cfg(windows)]
fn dpapi_unprotect(blob: &[u8]) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: blob.len() as u32,
            pbData: blob.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 || out_blob.pbData.is_null() {
            return None;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let res = String::from_utf8_lossy(slice).to_string();
        LocalFree(out_blob.pbData as _);
        Some(res)
    }
}

#[cfg(not(windows))]
fn dpapi_unprotect(blob: &[u8]) -> Option<String> {
    Some(String::from_utf8_lossy(blob).to_string())
}

fn generate_random_token() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let mut bytes = [0u8; 16];
    let s1 = RandomState::new();
    let s2 = RandomState::new();
    let mut h1 = s1.build_hasher();
    h1.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h1.write_u32(std::process::id());
    let mut h2 = s2.build_hasher();
    h2.write_usize((&bytes as *const [u8; 16]) as usize);
    h2.write_u64(h1.finish());

    let p1 = h1.finish().to_le_bytes();
    let p2 = h2.finish().to_le_bytes();
    bytes[..8].copy_from_slice(&p1);
    bytes[8..].copy_from_slice(&p2);

    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::Storage;

    #[test]
    fn deduplicates_notifications_across_restarts_without_storing_content() {
        let db = std::env::temp_dir().join(format!("cs_storage_dedup_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let st = Storage::open_for_test(db.clone()).unwrap();

        let now = 1_795_860_000_000i64;
        // First time: not duplicate
        assert!(!st.is_notification_duplicate_or_mark("101:1340", "hash_abc", now, 900_000, false));
        // Same record id + arrival time: duplicate
        assert!(st.is_notification_duplicate_or_mark("101:1340", "hash_abc", now + 5_000, 900_000, false));
        // New record id with same content hash within 15m TTL: duplicate
        assert!(st.is_notification_duplicate_or_mark("102:1341", "hash_abc", now + 60_000, 900_000, false));
        // New record id after TTL expires: allowed as fresh repeat notification
        assert!(!st.is_notification_duplicate_or_mark("103:1342", "hash_abc", now + 1_000_000, 900_000, false));

        let _ = std::fs::remove_file(&db);
    }
}
