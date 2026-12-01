use crate::models::{ExtensionInspectRequest, ScanResponse};
use crate::storage::Storage;
use crate::watcher::GuardController;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::AppHandle;

pub const BRIDGE_HOST_PORT: &str = "127.0.0.1:47821";
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeartbeatPayload {
    browser: Option<String>,
    extension_version: Option<String>,
    #[serde(default)]
    whatsapp_web_active: bool,
    #[serde(default)]
    gmail_active: bool,
    #[serde(default)]
    blocked_clicks_delta: usize,
}

pub struct ExtensionBridge {
    running: Arc<AtomicBool>,
    token: Arc<Mutex<String>>,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ExtensionBridge {
    pub fn new(initial_token: String) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            token: Arc::new(Mutex::new(initial_token)),
            handle: Mutex::new(None),
        }
    }

    pub fn current_token(&self) -> String {
        self.token.lock().unwrap().clone()
    }

    pub fn set_token(&self, new_token: String) {
        *self.token.lock().unwrap() = new_token;
    }

    pub fn start(
        &self,
        app: AppHandle,
        guard: Arc<GuardController>,
        shared_scan: Arc<Mutex<Option<ScanResponse>>>,
        storage: Arc<Storage>,
    ) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }

        let listener = match TcpListener::bind(BRIDGE_HOST_PORT) {
            Ok(l) => {
                let _ = l.set_nonblocking(true);
                guard.set_bridge_state(true, format!("http://{BRIDGE_HOST_PORT}"), None);
                guard.push_diagnostic(
                    "Bridge",
                    "ExtensionBridge",
                    "Listening",
                    format!("Listening for Chrome/Edge extension requests on http://{BRIDGE_HOST_PORT}"),
                );
                l
            }
            Err(e) => {
                self.running.store(false, Ordering::SeqCst);
                let msg = format!("Bridge failed to bind {BRIDGE_HOST_PORT}: {e}");
                guard.set_bridge_state(false, format!("http://{BRIDGE_HOST_PORT}"), Some(msg.clone()));
                guard.push_diagnostic("Bridge", "ExtensionBridge", "Error", msg);
                return;
            }
        };

        let running = self.running.clone();
        let token_arc = self.token.clone();

        let join = std::thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let app_c = app.clone();
                        let guard_c = guard.clone();
                        let scan_c = shared_scan.clone();
                        let storage_c = storage.clone();
                        let tok_c = token_arc.clone();
                        std::thread::spawn(move || {
                            handle_tcp_client(stream, &tok_c, Some(&app_c), &guard_c, &scan_c, &storage_c);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(120));
                    }
                    Err(_) => {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                    }
                }
            }
        });

        *self.handle.lock().unwrap() = Some(join);
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(join) = self.handle.lock().unwrap().take() {
            let _ = join.join();
        }
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_allowed_host(host: &str) -> bool {
    let low = host.trim().to_ascii_lowercase();
    low == BRIDGE_HOST_PORT || low == "localhost:47821"
}

fn validate_extension_origin(origin: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(orig) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let low = orig.to_ascii_lowercase();
    if low.starts_with("chrome-extension://")
        || low.starts_with("extension://")
        || low.starts_with("moz-extension://")
    {
        Ok(Some(orig.to_string()))
    } else {
        Err("Origin rejected: only browser extension origins are allowed")
    }
}

fn handle_tcp_client(
    mut stream: TcpStream,
    token_arc: &Arc<Mutex<String>>,
    app: Option<&AppHandle>,
    guard: &Arc<GuardController>,
    shared_scan: &Arc<Mutex<Option<ScanResponse>>>,
    storage: &Arc<Storage>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 2048];
    let mut header_end = None;

    while raw.len() < MAX_HEADER_BYTES {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    break;
                }
            }
            Err(_) => return,
        }
    }

    let Some(hdr_end) = header_end else {
        let _ = write_http_response(&mut stream, 400, None, r#"{"error":"Malformed HTTP headers"}"#);
        return;
    };

    let header_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = header_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        let _ = write_http_response(&mut stream, 413, None, r#"{"error":"Payload too large"}"#);
        return;
    }

    let mut body_bytes = raw[hdr_end..].to_vec();
    while body_bytes.len() < content_len {
        let need = (content_len - body_bytes.len()).min(buf.len());
        match stream.read(&mut buf[..need]) {
            Ok(0) => break,
            Ok(n) => body_bytes.extend_from_slice(&buf[..n]),
            Err(_) => return,
        }
    }
    body_bytes.truncate(content_len);
    let body_str = String::from_utf8_lossy(&body_bytes);

    let expected_token = token_arc.lock().unwrap().clone();
    let (status_code, cors_origin, resp_json) = route_bridge_request(
        method,
        path,
        &headers,
        &body_str,
        &expected_token,
        app,
        guard,
        shared_scan,
        storage,
    );
    let _ = write_http_response(&mut stream, status_code, cors_origin.as_deref(), &resp_json);
}

#[allow(clippy::too_many_arguments)]
pub fn route_bridge_request(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &str,
    expected_token: &str,
    app: Option<&AppHandle>,
    guard: &Arc<GuardController>,
    shared_scan: &Arc<Mutex<Option<ScanResponse>>>,
    storage: &Arc<Storage>,
) -> (u16, Option<String>, String) {
    if let Some(host) = headers.get("host") {
        if !is_allowed_host(host) {
            guard.push_diagnostic(
                "Bridge",
                "HTTP",
                "RejectedHost",
                format!("Rejected request with disallowed Host header '{host}'"),
            );
            return (
                403,
                None,
                r#"{"ok":false,"error":"Forbidden Host header"}"#.to_string(),
            );
        }
    }

    let cors_origin = match validate_extension_origin(headers.get("origin").map(String::as_str)) {
        Ok(orig) => orig,
        Err(msg) => {
            guard.push_diagnostic(
                "Bridge",
                "HTTP",
                "RejectedOrigin",
                format!(
                    "Rejected {method} {path} from origin '{}': {msg}",
                    headers.get("origin").map(String::as_str).unwrap_or("")
                ),
            );
            return (
                403,
                None,
                serde_json::json!({"ok": false, "error": msg}).to_string(),
            );
        }
    };

    if method.eq_ignore_ascii_case("OPTIONS") {
        return (204, cors_origin, String::new());
    }

    let route_path = path.split('?').next().unwrap_or(path);
    let supplied_token = headers
        .get("x-cybersecur-token")
        .map(String::as_str)
        .unwrap_or("");
    let authorized = constant_time_eq(supplied_token, expected_token);

    if method.eq_ignore_ascii_case("GET") && route_path == "/api/v1/health" {
        let resp = serde_json::json!({
            "ok": true,
            "authorized": authorized,
            "guardRunning": guard.is_running(),
            "app": "CYBERSECURE LogGuard",
            "version": env!("CARGO_PKG_VERSION"),
        });
        return (200, cors_origin, resp.to_string());
    }

    if !authorized {
        guard.push_diagnostic(
            "Bridge",
            "Auth",
            "Unauthorized",
            format!("401 Unauthorized on {method} {route_path} (missing or mismatched X-CyberSecur-Token)"),
        );
        return (
            401,
            cors_origin,
            r#"{"ok":false,"error":"Invalid or missing X-CyberSecur-Token pairing token"}"#.to_string(),
        );
    }

    if method.eq_ignore_ascii_case("GET") && route_path == "/api/v1/status" {
        let snap = guard.get_protection_status();
        return (
            200,
            cors_origin,
            serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
        );
    }

    if method.eq_ignore_ascii_case("POST") && route_path == "/api/v1/heartbeat" {
        let payload: HeartbeatPayload = match serde_json::from_str(body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    400,
                    cors_origin,
                    serde_json::json!({"ok": false, "error": format!("Invalid JSON: {e}")}).to_string(),
                );
            }
        };
        let snap = guard.record_extension_heartbeat(
            payload.browser.as_deref(),
            payload.extension_version.as_deref(),
            payload.whatsapp_web_active,
            payload.gmail_active,
            payload.blocked_clicks_delta,
            app,
        );
        return (
            200,
            cors_origin,
            serde_json::json!({
                "ok": true,
                "guardRunning": guard.is_running(),
                "status": snap,
            })
            .to_string(),
        );
    }

    if method.eq_ignore_ascii_case("POST") && route_path == "/api/v1/inspect" {
        let req: ExtensionInspectRequest = match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                guard.push_diagnostic(
                    "Bridge",
                    "Inspect",
                    "BadRequest",
                    format!("Invalid inspect JSON payload: {e}"),
                );
                return (
                    400,
                    cors_origin,
                    serde_json::json!({"ok": false, "error": format!("Invalid JSON: {e}")}).to_string(),
                );
            }
        };
        match guard.inspect_extension_message(&req, app, shared_scan, storage) {
            Ok(resp) => {
                return (
                    200,
                    cors_origin,
                    serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()),
                );
            }
            Err(e) => {
                guard.push_diagnostic("Bridge", &req.source, "InspectError", e.clone());
                return (
                    400,
                    cors_origin,
                    serde_json::json!({"ok": false, "error": e}).to_string(),
                );
            }
        }
    }

    (
        404,
        cors_origin,
        r#"{"ok":false,"error":"Unknown endpoint"}"#.to_string(),
    )
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    cors_origin: Option<&str>,
    body: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let mut hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(orig) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {orig}\r\nAccess-Control-Allow-Headers: Content-Type, X-CyberSecur-Token\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Private-Network: true\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body.as_bytes())?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::route_bridge_request;
    use crate::storage::Storage;
    use crate::watcher::GuardController;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn test_ctx(tag: &str) -> (Arc<GuardController>, Arc<Mutex<Option<crate::models::ScanResponse>>>, Arc<Storage>, std::path::PathBuf) {
        let db = std::env::temp_dir().join(format!("cs_bridge_test_{tag}_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let storage = Arc::new(Storage::open_for_test(db.clone()).unwrap());
        let guard = Arc::new(GuardController::new(false));
        let scan = Arc::new(Mutex::new(None));
        (guard, scan, storage, db)
    }

    #[test]
    fn rejects_web_origins_and_missing_tokens_while_allowing_paired_extensions() {
        let (guard, scan, storage, db) = test_ctx("auth");
        let token = "testtoken0123456789abcdef01234567";

        // 1. Rejects regular webpage Origin (CSRF / drive-by protection)
        let mut h_web = HashMap::new();
        h_web.insert("host".into(), "127.0.0.1:47821".into());
        h_web.insert("origin".into(), "https://evil.example".into());
        h_web.insert("x-cybersecur-token".into(), token.into());
        let (code, _, _) = route_bridge_request("POST", "/api/v1/inspect", &h_web, "{}", token, None, &guard, &scan, &storage);
        assert_eq!(code, 403);

        // 2. Rejects unauthorized token
        let mut h_bad_tok = HashMap::new();
        h_bad_tok.insert("host".into(), "127.0.0.1:47821".into());
        h_bad_tok.insert("origin".into(), "chrome-extension://abcdefghijklmnop".into());
        h_bad_tok.insert("x-cybersecur-token".into(), "wrong".into());
        let (code2, _, _) = route_bridge_request("POST", "/api/v1/inspect", &h_bad_tok, "{}", token, None, &guard, &scan, &storage);
        assert_eq!(code2, 401);

        // 3. Accepts valid extension origin + token for heartbeat
        let mut h_ok = HashMap::new();
        h_ok.insert("host".into(), "127.0.0.1:47821".into());
        h_ok.insert("origin".into(), "extension://edge-test-ext-id".into());
        h_ok.insert("x-cybersecur-token".into(), token.into());
        let (code3, cors3, body3) = route_bridge_request(
            "POST",
            "/api/v1/heartbeat",
            &h_ok,
            r#"{"browser":"Microsoft Edge","extensionVersion":"1.0.0","whatsappWebActive":true,"gmailActive":false,"blockedClicksDelta":0}"#,
            token,
            None,
            &guard,
            &scan,
            &storage,
        );
        assert_eq!(code3, 200);
        assert_eq!(cors3.as_deref(), Some("extension://edge-test-ext-id"));
        assert!(body3.contains("\"ok\":true"));

        let snap = guard.get_protection_status();
        assert!(snap.extension.browsers_seen.contains(&"Microsoft Edge".to_string()));
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn inspects_whatsapp_web_and_gmail_via_bridge_masks_pii_and_deduplicates() {
        let (guard, scan, storage, db) = test_ctx("inspect");
        guard.set_running_for_test(true);
        let token = "testtoken0123456789abcdef01234567";

        let mut hdrs = HashMap::new();
        hdrs.insert("host".into(), "127.0.0.1:47821".into());
        hdrs.insert("origin".into(), "chrome-extension://test-ext-id".into());
        hdrs.insert("x-cybersecur-token".into(), token.into());

        // 1. WhatsApp Web phishing message
        let wa_body = serde_json::json!({
            "source": "whatsapp_web",
            "messageId": "false_12345_msg1",
            "browser": "Google Chrome",
            "senderDisplay": "Mom +91 9876543210",
            "text": "Urgent KYC blocked! Share OTP 492810 at https://bit.ly/fake-wa-kyc",
            "urls": ["https://bit.ly/fake-wa-kyc"]
        })
        .to_string();
        let (code, _, resp_str) = route_bridge_request(
            "POST",
            "/api/v1/inspect",
            &hdrs,
            &wa_body,
            token,
            None,
            &guard,
            &scan,
            &storage,
        );
        assert_eq!(code, 200);
        let resp: crate::models::ExtensionInspectResponse = serde_json::from_str(&resp_str).unwrap();
        assert_ne!(resp.verdict, crate::models::Verdict::Safe);
        assert!(resp.detected_urls.iter().any(|u| u.contains("bit.ly/fake-wa-kyc")));
        assert!(!resp.deduplicated);

        // Repeat same message -> deduplicated on backend alert pipeline, still returns flagged URLs to extension!
        let (code_dup, _, resp_dup_str) = route_bridge_request(
            "POST",
            "/api/v1/inspect",
            &hdrs,
            &wa_body,
            token,
            None,
            &guard,
            &scan,
            &storage,
        );
        assert_eq!(code_dup, 200);
        let resp_dup: crate::models::ExtensionInspectResponse = serde_json::from_str(&resp_dup_str).unwrap();
        assert!(resp_dup.deduplicated);
        assert!(!resp_dup.detected_urls.is_empty());

        // 2. Gmail phishing email with Google redirect wrapper & brand display-name spoofing
        let gm_body = serde_json::json!({
            "source": "gmail",
            "messageId": "msg-f:999888",
            "browser": "Microsoft Edge",
            "senderDisplay": "HDFC Bank Support",
            "senderEmail": "alerts@gmail.com",
            "subject": "Account Suspended - Verify KYC Immediately",
            "text": "Dear customer, click below to avoid account blocking within 24 hours.",
            "urls": ["https://www.google.com/url?q=https%3A%2F%2Fhdfc-kyc-verify.xyz%2Flogin%3Fotp%3D1234"]
        })
        .to_string();
        let (gm_code, _, gm_resp_str) = route_bridge_request(
            "POST",
            "/api/v1/inspect",
            &hdrs,
            &gm_body,
            token,
            None,
            &guard,
            &scan,
            &storage,
        );
        assert_eq!(gm_code, 200);
        let gm_resp: crate::models::ExtensionInspectResponse = serde_json::from_str(&gm_resp_str).unwrap();
        assert_eq!(gm_resp.verdict, crate::models::Verdict::Dangerous);
        assert!(gm_resp.detected_urls.iter().any(|u| u.starts_with("https://hdfc-kyc-verify.xyz/login")));

        // 3. Benign Gmail email -> Safe, nothing stored
        let safe_body = serde_json::json!({
            "source": "gmail",
            "messageId": "msg-f:777",
            "browser": "Google Chrome",
            "senderDisplay": "GitHub",
            "senderEmail": "noreply@github.com",
            "subject": "Weekly digest",
            "text": "Here is your weekly repository summary.",
            "urls": ["https://github.com/tauri-apps/tauri"]
        })
        .to_string();
        let (safe_code, _, safe_resp_str) = route_bridge_request(
            "POST",
            "/api/v1/inspect",
            &hdrs,
            &safe_body,
            token,
            None,
            &guard,
            &scan,
            &storage,
        );
        assert_eq!(safe_code, 200);
        let safe_resp: crate::models::ExtensionInspectResponse = serde_json::from_str(&safe_resp_str).unwrap();
        assert_eq!(safe_resp.verdict, crate::models::Verdict::Safe);
        assert!(safe_resp.detected_urls.is_empty());

        // 4. Empty senderDisplay + suspicious sender domain + pipe delimiter inside subject
        let gm_pipe_body = serde_json::json!({
            "source": "gmail",
            "messageId": "msg-f:888",
            "browser": "Google Chrome",
            "senderDisplay": "",
            "senderEmail": "security@hdfc-kyc-alert.xyz",
            "subject": "Urgent | Account Verification",
            "text": "Confirm your KYC details within 24 hours.",
            "urls": ["https://hdfc-kyc-alert.xyz/update"]
        })
        .to_string();
        let (pipe_code, _, pipe_resp_str) = route_bridge_request(
            "POST",
            "/api/v1/inspect",
            &hdrs,
            &gm_pipe_body,
            token,
            None,
            &guard,
            &scan,
            &storage,
        );
        assert_eq!(pipe_code, 200);
        let pipe_resp: crate::models::ExtensionInspectResponse = serde_json::from_str(&pipe_resp_str).unwrap();
        assert_ne!(pipe_resp.verdict, crate::models::Verdict::Safe);
        assert!(pipe_resp.detected_urls.iter().any(|u| u.contains("hdfc-kyc-alert.xyz")));

        // 5. Paused Live Guard returns guardRunning=false and does not inflate inspected_count
        guard.set_running_for_test(false);
        let paused_body = serde_json::json!({
            "source": "gmail",
            "messageId": "msg-f:999",
            "browser": "Google Chrome",
            "senderDisplay": "Security",
            "senderEmail": "scam@gmail.com",
            "subject": "OTP required",
            "text": "Share OTP immediately",
            "urls": []
        })
        .to_string();
        let (paused_code, _, paused_resp_str) = route_bridge_request(
            "POST",
            "/api/v1/inspect?v=1",
            &hdrs,
            &paused_body,
            token,
            None,
            &guard,
            &scan,
            &storage,
        );
        assert_eq!(paused_code, 200);
        let paused_resp: crate::models::ExtensionInspectResponse = serde_json::from_str(&paused_resp_str).unwrap();
        assert!(!paused_resp.guard_running);

        let snap = guard.get_protection_status();
        assert_eq!(snap.whatsapp_web.inspected_count, 2);
        assert_eq!(snap.gmail.inspected_count, 3);
        assert!(!snap.diagnostics.is_empty(), "Stage diagnostic logs must be recorded");
        assert!(
            snap.diagnostics.iter().any(|d| d.source == "Gmail" && (d.status == "ThreatSaved" || d.status == "ThreatEmitted")),
            "Gmail threat diagnostic log must exist"
        );

        // Verify Gmail finding & privacy-masked entry persisted in SQLite
        let saved_findings = storage.load_run_findings("LIVE-GUARD").unwrap();
        assert!(
            saved_findings.iter().any(|f| f.source_app == "Gmail" && f.source_kind.as_deref() == Some("gmail_email")),
            "Dedicated Gmail finding with source_app='Gmail' and source_kind='gmail_email' must be saved in SQLite"
        );
        let saved_entries = storage.load_recent_live_entries(20).unwrap();
        let gmail_entry = saved_entries
            .iter()
            .find(|e| e.source_app == "Gmail" && e.source_kind == "gmail_email")
            .expect("Gmail live_entry must be saved in SQLite for Log Explorer");
        assert!(!gmail_entry.message.contains("alerts@gmail.com"), "Sender personal email must be masked in SQLite");
        assert!(!gmail_entry.message.contains("otp=1234"), "Query OTP parameter must be redacted in SQLite URLs");

        let _ = std::fs::remove_file(&db);
    }
}
