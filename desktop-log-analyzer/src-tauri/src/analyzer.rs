use crate::artifacts::detect_double_extension;
use crate::models::{
    Finding, LogEntry, RedFlag, Severity, TimelineCorrelation, Verdict,
};
use crate::privacy::{inspect_and_mask, mask_url_pii};
use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};

static RE_POWERSHELL_OBF: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:powershell(?:\.exe)?|pwsh(?:\.exe)?).{0,160}(?:-enc(?:odedcommand)?\b|frombase64string|invoke-expression|\biex\b|downloadstring|net\.webclient|-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass|bypass\s+-noprofile)").unwrap()
});
static RE_LOLBIN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:\bmshta(?:\.exe)?\b|\brundll32(?:\.exe)?\b|\bregsvr32(?:\.exe)?\b|\bcertutil(?:\.exe)?\b.{0,80}-urlcache|\bbitsadmin(?:\.exe)?\b|\bwmic(?:\.exe)?\b.{0,80}process\s+call\s+create|(?:cscript|wscript)(?:\.exe)?.{0,120}(?:\\temp\\|\\appdata\\|\\users\\public\\))").unwrap()
});
static RE_RANSOM_CMD: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit(?:\.exe)?\s+/set.{0,40}recoveryenabled\s+no|wmic\s+shadowcopy\s+delete)").unwrap()
});
static RE_PERSISTENCE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:schtasks(?:\.exe)?\s+/create|reg(?:\.exe)?\s+add.{0,80}\\currentversion\\run|sc(?:\.exe)?\s+create\b|audit\s+log\s+was\s+cleared)").unwrap()
});
static RE_ANY_URL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(?:https?|hxxps?)://[^\s"'<>|)\]]+"#).unwrap()
});
static RE_BARE_URL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:^|[\s(\[:"'])((?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{2,5})?(?:/[^\s"'<>|)\]]*)?|\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?(?:/[^\s"'<>|)\]]*)?)"#).unwrap()
});
static RE_QR_LOG_HINT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:\bupi://pay\b|\botpauth://|\bqr_?(?:url|code|payload)\s*[:=]|\bWIFI:S:)").unwrap()
});
static RE_AUTH_FAIL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:authentication\s+failed|invalid\s+password|logon\s+failure|unknown\s+user\s+name\s+or\s+bad\s+password|failed\s+login\s+attempt|unauthorized\s+access)").unwrap()
});
static RE_CRASH_SIG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:0xc0000005|0xe0434352|0xc0000409|status_stack_overflow|access\s+violation|faulting\s+application\s+name|unhandled\s*exception|sigsegv|gpu\s+process\s+exited\s+unexpectedly|application\s+hang|crash\s+dump\s+written)").unwrap()
});
static RE_TLS_ERR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:cert_has_expired|unable_to_verify_leaf_signature|sec_e_untrusted_root|ssl\s+handshake\s+failed|certificate\s+verify\s+failed|x509:\s+certificate)").unwrap()
});
static RE_PERM_ERR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:access\s+is\s+denied|\beacces\b|sharing\s+violation|eperm:\s+operation\s+not\s+permitted|permission\s+denied)").unwrap()
});
static RE_IPV4_HOST: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\d{1,3}(?:\.\d{1,3}){3}$").unwrap());

const PROTECTED_BRANDS: &[&str] = &[
    "paypal", "google", "microsoft", "apple", "amazon", "netflix", "sbi", "hdfcbank", "hdfc",
    "icicibank", "icici", "axisbank", "kotak", "paytm", "phonepe", "gpay", "npci", "whatsapp",
    "facebook", "instagram", "telegram", "dhl", "fedex", "bluedart", "delhivery", "indiapost",
    "incometax", "uidai", "aadhaar", "epfindia", "binance", "coinbase", "metamask", "chase",
    "wellsfargo",
];

const OFFICIAL_DOMAIN_SUFFIXES: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "microsoft.com",
    "microsoftonline.com",
    "msauth.net",
    "msftauth.net",
    "aka.ms",
    "windows.com",
    "windowsupdate.com",
    "windows.net",
    "azure.com",
    "azureedge.net",
    "visualstudio.com",
    "live.com",
    "office.com",
    "office365.com",
    "sharepoint.com",
    "onedrive.com",
    "bing.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "pki.goog",
    "youtube.com",
    "apple.com",
    "amazon.com",
    "netflix.com",
    "npmjs.org",
    "crates.io",
    "pypi.org",
    "chocolatey.org",
    "huggingface.co",
    "tauri.app",
    "vscode-cdn.net",
    "mozilla.org",
    "wikipedia.org",
    "rust-lang.org",
    "nodejs.org",
    "paypal.com",
    "whatsapp.com",
    "whatsapp.net",
    "wa.me",
    "dhl.com",
    "fedex.com",
    "digicert.com",
    "letsencrypt.org",
    "verisign.com",
    "sectigo.com",
    "globalsign.com",
];

const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "t.ly",
    "short.io",
    "s.id",
    "v.gd",
    "lnkd.in",
    "buff.ly",
    "bl.ink",
    "bit.do",
    "clk.im",
    "dub.sh",
    "shrtco.de",
    "gg.gg",
    "tr.im",
    "ouo.io",
    "adf.ly",
];

const HIGH_RISK_TLDS: &[&str] = &[
    "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga", "work", "zip", "mov", "buzz", "icu",
    "rest", "cfd", "sbs", "cam", "loan", "win", "bid",
];

const HOSTING_TUNNEL_SUFFIXES: &[&str] = &[
    "ngrok-free.app",
    "ngrok.io",
    "trycloudflare.com",
    "duckdns.org",
    "serveo.net",
    "localtunnel.me",
    "pages.dev",
    "workers.dev",
    "firebaseapp.com",
    "web.app",
    "blogspot.com",
    "000webhostapp.com",
    "glitch.me",
];

const NON_URL_FILE_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "webp",
    "gif", "mp4", "mp3", "wav", "zip", "rar", "7z", "tar", "gz", "exe", "msi", "apk", "bat",
    "cmd", "ps1", "vbs", "hta", "scr", "lnk", "iso", "img", "reg", "log", "csv", "json", "xml",
    "wer", "evtx", "dll", "sys", "ini", "cfg", "js", "ts", "tsx", "rs", "py", "html", "css", "md",
];

const RISKY_PAYLOAD_EXTS: &[&str] = &[
    "exe", "msi", "ps1", "bat", "cmd", "vbs", "vbe", "hta", "scr", "lnk", "iso", "img", "jse",
    "docm", "xlsm", "pptm", "reg", "apk",
];

#[derive(Debug, Clone)]
pub struct ExtractedUrl {
    pub raw: String,
    pub normalized: String,
    pub was_truncated: bool,
}

struct RuleHit<'a> {
    rule_id: &'static str,
    category: &'static str,
    title: &'static str,
    verdict: Verdict,
    risk_score: u8,
    severity: Severity,
    what_we_found: String,
    why_it_matters: &'static str,
    next_steps: Vec<&'static str>,
    entry: &'a LogEntry,
}

struct FindingAccumulator {
    rule_id: String,
    category: String,
    source_app: String,
    source_kind: String,
    title: String,
    verdict: Verdict,
    risk_score: u8,
    severity: Severity,
    what_we_found: String,
    sample_detail: String,
    why_it_matters: String,
    next_steps: Vec<String>,
    entry_ids: Vec<String>,
    occurrence_count: usize,
    first_epoch: i64,
    last_epoch: i64,
    first_seen: String,
    last_seen: String,
    detected_urls: BTreeSet<String>,
}

pub struct AnalysisOutput {
    pub findings: Vec<Finding>,
    pub correlations: Vec<TimelineCorrelation>,
    pub overall_score: u8,
    pub grade: String,
    pub dangerous_count: usize,
    pub suspicious_count: usize,
    pub safe_count: usize,
}

fn clean_excerpt(entry: &LogEntry) -> String {
    let raw = entry.masked_message.replace('\n', " ");
    let trimmed = if let Some(idx) = raw.find("Host Application =") {
        raw[idx..].trim()
    } else if let Some(idx) = raw.find("ScriptBlockText=") {
        raw[idx..].trim()
    } else {
        raw.trim()
    };
    if trimmed.chars().count() > 160 {
        let short: String = trimmed.chars().take(160).collect();
        format!("{short}…")
    } else {
        trimmed.to_string()
    }
}

fn normalize_homoglyphs(input: &str) -> String {
    input
        .to_ascii_lowercase()
        .replace('0', "o")
        .replace('1', "l")
        .replace('3', "e")
        .replace('5', "s")
        .replace('4', "a")
        .replace("rn", "m")
        .replace("vv", "w")
        .replace('а', "a")
        .replace('е', "e")
        .replace('о', "o")
        .replace('р', "p")
        .replace('с', "c")
        .replace('х', "x")
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(n + 1) {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
        }
    }
    dp[m][n]
}

fn is_known_shortener(host: &str) -> bool {
    URL_SHORTENERS
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

fn is_hosting_tunnel_domain(host: &str) -> bool {
    HOSTING_TUNNEL_SUFFIXES
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

fn is_decimal_or_hex_ip(host: &str) -> bool {
    if host.starts_with("0x") && host.len() > 4 && host[2..].chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    if host.len() >= 8 && host.chars().all(|c| c.is_ascii_digit()) {
        return host.parse::<u32>().map(|v| v >= 16_777_216).unwrap_or(false);
    }
    false
}

fn is_ipv6_bracketed_host(host: &str) -> bool {
    host.starts_with('[') && host.ends_with(']') && host.contains(':')
}

fn is_local_or_private_host(host: &str) -> bool {
    let low = host.to_ascii_lowercase();
    if is_ipv6_bracketed_host(&low) {
        let inner = &low[1..low.len() - 1];
        return inner == "::1"
            || inner.starts_with("fe80:")
            || inner.starts_with("fc")
            || inner.starts_with("fd");
    }
    low == "localhost"
        || low.ends_with(".local")
        || low.ends_with(".internal")
        || low == "127.0.0.1"
        || low == "0.0.0.0"
        || low.starts_with("192.168.")
        || low.starts_with("10.")
        || low.starts_with("172.16.")
        || low.starts_with("172.17.")
        || low.starts_with("172.18.")
}

fn is_official_domain(host: &str) -> bool {
    let low = host.to_ascii_lowercase();
    OFFICIAL_DOMAIN_SUFFIXES
        .iter()
        .any(|suf| low == *suf || low.ends_with(&format!(".{suf}")))
}

fn trim_url_preserving_truncation(raw: &str) -> (&str, bool) {
    let mut s = raw.trim();
    let mut truncated = false;
    loop {
        if let Some(stripped) = s.strip_suffix('\u{2026}') {
            s = stripped;
            truncated = true;
            continue;
        }
        if let Some(stripped) = s.strip_suffix("...") {
            s = stripped;
            truncated = true;
            continue;
        }
        let next = s.trim_end_matches([',', '.', ';', ')', ']', '"', '\'', '!', '?']);
        if next.len() < s.len() {
            s = next;
            continue;
        }
        break;
    }
    (s, truncated)
}

fn normalize_scheme(url: &str) -> String {
    let low = url.to_ascii_lowercase();
    if low.starts_with("hxxps://") {
        format!("https://{}", &url[8..])
    } else if low.starts_with("hxxp://") {
        format!("http://{}", &url[7..])
    } else {
        url.to_string()
    }
}

fn percent_decode_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unwraps Google / Gmail / WhatsApp redirect URLs purely via local string parsing
/// (never making any network request) so phishing target URLs are analyzed accurately.
pub fn unwrap_redirect_url(url: &str) -> String {
    let low = url.to_ascii_lowercase();
    let is_google_redir = low.starts_with("https://www.google.com/url?")
        || low.starts_with("http://www.google.com/url?")
        || low.starts_with("https://google.com/url?");
    let is_wa_redir = low.starts_with("https://l.whatsapp.net/l.php?")
        || low.starts_with("https://l.wl.co/l?");
    if !is_google_redir && !is_wa_redir {
        return url.to_string();
    }
    if let Some((_, query)) = url.split_once('?') {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if matches!(k.to_ascii_lowercase().as_str(), "q" | "url" | "u") {
                    let decoded = percent_decode_basic(v);
                    let dec_low = decoded.to_ascii_lowercase();
                    if dec_low.starts_with("https://") || dec_low.starts_with("http://") {
                        return decoded;
                    }
                }
            }
        }
    }
    url.to_string()
}

/// Extracts HTTP(S), defanged hxxp(s), and schemeless/bare or truncated URLs from
/// notification, email, or message content without ever opening or resolving them.
pub fn extract_urls_from_text(text: &str) -> Vec<ExtractedUrl> {
    let mut out: Vec<ExtractedUrl> = Vec::new();
    let mut covered_spans: Vec<(usize, usize)> = Vec::new();
    let mut seen_norm: BTreeSet<String> = BTreeSet::new();

    for m in RE_ANY_URL.find_iter(text) {
        covered_spans.push((m.start(), m.end()));
        let (clean, was_truncated) = trim_url_preserving_truncation(m.as_str());
        if clean.len() < 10 {
            continue;
        }
        let normalized = unwrap_redirect_url(&normalize_scheme(clean));
        let key = normalized.to_ascii_lowercase();
        if seen_norm.insert(key) {
            out.push(ExtractedUrl {
                raw: m.as_str().to_string(),
                normalized,
                was_truncated,
            });
        }
    }

    for cap in RE_BARE_URL.captures_iter(text) {
        let Some(m) = cap.get(1) else {
            continue;
        };
        let start = m.start();
        if covered_spans
            .iter()
            .any(|(cs, ce)| start >= *cs && start < *ce)
        {
            continue;
        }
        if start > 0 {
            if let Some(prev) = text[..start].chars().next_back() {
                if prev == '@' || prev == '/' || prev == '.' || prev.is_alphanumeric() {
                    continue;
                }
            }
        }
        let (clean, was_truncated) = trim_url_preserving_truncation(m.as_str());
        if clean.len() < 5 {
            continue;
        }
        let low = clean.to_ascii_lowercase();
        let authority = low.split('/').next().unwrap_or("");
        let host = authority.split(':').next().unwrap_or("");
        let has_slash = low.contains('/');
        let has_port = authority.contains(':');
        let starts_www = low.starts_with("www.");
        let tld = host.rsplit('.').next().unwrap_or("");
        let is_ip = RE_IPV4_HOST.is_match(host);

        if is_ip {
            if is_local_or_private_host(host) || (!has_slash && !has_port) {
                continue;
            }
        } else {
            if !tld.chars().all(|c| c.is_ascii_alphabetic()) || tld.len() < 2 {
                continue;
            }
            if !has_slash && !starts_www && NON_URL_FILE_EXTS.contains(&tld) {
                continue;
            }
            let qualifies = starts_www
                || has_slash
                || is_known_shortener(host)
                || HIGH_RISK_TLDS.contains(&tld);
            if !qualifies {
                continue;
            }
        }

        let normalized = format!("http://{clean}");
        let key = normalized.to_ascii_lowercase();
        if seen_norm.insert(key) {
            out.push(ExtractedUrl {
                raw: m.as_str().to_string(),
                normalized,
                was_truncated,
            });
        }
    }

    out
}

fn registrable_label(labels: &[&str]) -> usize {
    if labels.len() >= 3 {
        let last = labels[labels.len() - 1];
        let second_last = labels[labels.len() - 2];
        if last.len() == 2 && matches!(second_last, "co" | "com" | "org" | "net" | "gov" | "ac" | "edu") {
            return labels.len() - 3;
        }
    }
    if labels.len() >= 2 {
        labels.len() - 2
    } else {
        0
    }
}

pub fn analyze_url_risk(raw_url: &str) -> (u8, Vec<String>) {
    let (trimmed, was_truncated) = trim_url_preserving_truncation(raw_url);
    if trimmed.chars().any(|c| c == '\u{FFFD}' || c.is_control()) {
        return (0, Vec::new());
    }
    let normalized_scheme = normalize_scheme(trimmed);
    let lower = normalized_scheme.to_ascii_lowercase();
    let Some(after_scheme) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    else {
        return (0, Vec::new());
    };
    let is_http = lower.starts_with("http://");
    let authority = after_scheme.split('/').next().unwrap_or("");
    let path_and_query = &after_scheme[authority.len()..];

    let (has_userinfo, host_with_port) = match authority.rsplit_once('@') {
        Some((_, h)) => (true, h),
        None => (false, authority),
    };
    let host = if host_with_port.starts_with('[') {
        if let Some(close_idx) = host_with_port.find(']') {
            &host_with_port[..=close_idx]
        } else {
            return (0, Vec::new());
        }
    } else {
        host_with_port.split(':').next().unwrap_or("")
    };
    let is_ipv6 = is_ipv6_bracketed_host(host);
    if host.is_empty()
        || (!is_ipv6
            && !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        || is_local_or_private_host(host)
    {
        return (0, Vec::new());
    }
    let is_ipv4 = RE_IPV4_HOST.is_match(host);
    let is_obf_ip = is_decimal_or_hex_ip(host);
    let tld = host.rsplit('.').next().unwrap_or("");
    if !is_ipv4
        && !is_ipv6
        && !is_obf_ip
        && !tld.starts_with("xn--")
        && !tld.chars().all(|c| c.is_ascii_alphabetic())
    {
        return (0, Vec::new());
    }
    if host == "w3.org"
        || host.ends_with(".w3.org")
        || host == "schemas.microsoft.com"
        || host == "example.com"
        || host == "example.org"
    {
        return (0, Vec::new());
    }

    let mut score: u16 = 0;
    let mut reasons = Vec::new();

    if has_userinfo {
        score += 50;
        reasons.push("Contains '@' userinfo spoofing trick to disguise destination domain".into());
    }

    let official = is_official_domain(host);
    if official && !has_userinfo {
        return (0, Vec::new());
    }

    if host.contains("xn--") {
        score += 42;
        reasons.push("Uses Punycode (xn--) internationalized domain lookalike encoding".into());
    }

    if is_ipv4 || is_ipv6 || is_obf_ip {
        score += if is_obf_ip { 52 } else { 46 };
        reasons.push("Connects directly to a raw IP-based URL instead of a registered domain".into());
    }

    if is_known_shortener(host) {
        score += 34;
        reasons.push("Uses a URL shortener that hides the true destination".into());
    }

    if !is_ipv4 && !is_ipv6 && !is_obf_ip && HIGH_RISK_TLDS.contains(&tld) {
        score += 32;
        reasons.push(format!("Uses high-risk top-level domain (.{tld})"));
    }

    // Brand lookalike & homoglyph detection across domain labels (registrable domain + subdomains)
    if !is_ipv4 && !is_ipv6 && !is_obf_ip {
        let labels: Vec<&str> = host.split('.').collect();
        let main_idx = registrable_label(&labels);
        let main_label = labels.get(main_idx).copied().unwrap_or(host);
        let normalized_main = normalize_homoglyphs(main_label);
        let mut brand_hit = false;

        for brand in PROTECTED_BRANDS {
            if normalized_main == *brand && !official {
                score += 58;
                reasons.push(format!(
                    "Homoglyph impersonation of trusted brand '{brand}' in domain '{host}'"
                ));
                brand_hit = true;
                break;
            }
            let dist = levenshtein_distance(&normalized_main, brand);
            if (1..=2).contains(&dist) && brand.len() >= 5 {
                score += 54;
                reasons.push(format!(
                    "Lookalike typosquatting domain '{host}' closely mimics '{brand}'"
                ));
                brand_hit = true;
                break;
            }
            if normalized_main.contains(brand)
                && (normalized_main.contains('-')
                    || host.contains("login")
                    || host.contains("verify")
                    || host.contains("kyc")
                    || host.contains("secure")
                    || host.contains("support")
                    || host.contains("account"))
            {
                score += 46;
                reasons.push(format!(
                    "Domain '{host}' embeds trusted brand '{brand}' with phishing keywords"
                ));
                brand_hit = true;
                break;
            }
        }

        if !brand_hit && labels.len() > 2 && !official {
            for (idx, lbl) in labels.iter().enumerate() {
                if idx >= main_idx {
                    continue;
                }
                let norm_sub = normalize_homoglyphs(lbl);
                if let Some(brand) = PROTECTED_BRANDS.iter().find(|b| {
                    norm_sub == **b || (b.len() >= 4 && norm_sub.contains(**b))
                }) {
                    score += 48;
                    reasons.push(format!(
                        "Subdomain impersonates trusted brand '{brand}' on non-official domain '{host}'"
                    ));
                    brand_hit = true;
                    break;
                }
            }
        }

        if is_hosting_tunnel_domain(host)
            && (brand_hit
                || [
                    "login", "signin", "verify", "kyc", "otp", "update", "bank", "whatsapp",
                    "claim", "refund",
                ]
                .iter()
                .any(|kw| lower.contains(kw)))
        {
            score += 36;
            reasons.push(format!(
                "Phishing-style path or brand lure hosted on dynamic/tunnel domain '{host}'"
            ));
        }
    }

    // Check risky executable file URLs
    let path_clean = path_and_query.split('?').next().unwrap_or("");
    let url_ext = path_clean.rsplit('.').next().unwrap_or("");
    if RISKY_PAYLOAD_EXTS.contains(&url_ext) {
        score += if is_http { 52 } else { 32 };
        reasons.push(format!(
            "Points directly to executable/script payload (.{url_ext}){}",
            if is_http { " over unencrypted HTTP" } else { "" }
        ));
    }

    // Lure keywords add weight when paired with another suspicious signal or unencrypted HTTP login/verify
    let lure_words = [
        "verify", "kyc", "otp", "signin", "login", "suspend", "refund", "urgent", "claim",
        "wallet", "unlock", "prize", "account", "pan",
    ];
    let has_lure_in_url = lure_words.iter().any(|w| lower.contains(w));
    if score >= 25 && has_lure_in_url {
        score += 18;
        reasons.push("Contains credential/urgency lure terms".into());
    } else if is_http && has_lure_in_url && !official {
        score += 34;
        reasons.push("Unencrypted HTTP link containing credential or verification terms".into());
    }

    if was_truncated && score >= 25 {
        reasons.push("URL path was truncated inside notification preview".into());
    }

    (score.min(98) as u8, reasons)
}

/// Detects phishing language, credential/OTP lures, fake banking/govt/courier alerts,
/// remote-access scams, and WhatsApp/brand impersonation indicators in message previews and emails.
pub fn detect_message_threat_signals(text: &str) -> (Vec<&'static str>, bool) {
    let low = text.to_ascii_lowercase();
    let lure_signals = [
        "kyc",
        "re-kyc",
        "account blocked",
        "will be blocked",
        "suspended",
        "will be suspended",
        "account limited",
        "unusual activity",
        "unauthorized login",
        "deactivated",
        "otp",
        "verification code",
        "6-digit code",
        "pin",
        "cvv",
        "netbanking",
        "debit card",
        "credit card",
        "lottery",
        "prize",
        "refund",
        "tax refund",
        "claim",
        "urgent",
        "urgent payment",
        "pay immediately",
        "processing fee",
        "overdue",
        "immediately",
        "within 24 hours",
        "action required",
        "verify",
        "pan update",
        "aadhaar",
        "e-challan",
        "traffic challan",
        "customs",
        "customs duty",
        "parcel held",
        "delivery failed",
        "reschedule delivery",
        "anydesk",
        "teamviewer",
        "quicksupport",
        "rustdesk",
        "ultraviewer",
        "ammyy",
        ".apk",
        ".exe",
        ".bat",
        ".cmd",
        ".scr",
        ".vbs",
        ".msi",
        "upi://pay",
    ];
    let mut matched: Vec<&'static str> = lure_signals
        .iter()
        .copied()
        .filter(|kw| low.contains(*kw))
        .collect();

    let mut impersonation_hit = false;

    let wa_impersonation = [
        "whatsapp support",
        "whatsapp security",
        "whatsapp team",
        "whatsapp verification",
        "whatsapp gold",
        "whatsapp pink",
        "verify your whatsapp",
        "whatsapp will expire",
        "whatsapp account will be",
    ];
    if wa_impersonation.iter().any(|pat| low.contains(pat)) {
        impersonation_hit = true;
        matched.push("whatsapp impersonation");
    }

    let emergency_impersonation = (low.contains("new number")
        || low.contains("changed my number")
        || low.contains("lost my phone")
        || low.contains("broke my phone"))
        && (low.contains("send money")
            || low.contains("transfer")
            || low.contains("urgent")
            || low.contains("gift card")
            || low.contains("bank")
            || low.contains("pay "));
    if emergency_impersonation {
        impersonation_hit = true;
        matched.push("emergency contact impersonation");
    }

    let mentions_brand = [
        "sbi",
        "hdfc",
        "icici",
        "axis bank",
        "kotak",
        "chase",
        "wellsfargo",
        "wells fargo",
        "bank of america",
        "citibank",
        "hsbc",
        "barclays",
        "paytm",
        "phonepe",
        "income tax",
        "irs",
        "hmrc",
        "epfo",
        "uidai",
        "rbi",
        "paypal",
        "amazon",
        "microsoft",
        "apple",
        "fedex",
        "dhl",
        "india post",
        "indiapost",
        "usps",
    ]
    .iter()
    .any(|b| low.contains(b));
    let urgency_or_action = [
        "verify",
        "blocked",
        "suspended",
        "limited",
        "kyc",
        "update",
        "urgent",
        "claim",
        "refund",
        "fee",
        "otp",
        "expire",
        "click",
        "confirm",
        "unauthorized",
        "challan",
        "parcel",
    ]
    .iter()
    .any(|w| low.contains(w));
    if mentions_brand && urgency_or_action {
        impersonation_hit = true;
        matched.push("brand impersonation lure");
    }

    (matched, impersonation_hit)
}

/// Checks Gmail sender display name vs sender email domain for brand impersonation
/// (e.g., "HDFC Bank Security" sending from gmail.com or hdfc-verify.xyz).
pub fn detect_email_sender_impersonation(
    sender_display: &str,
    sender_domain: &str,
) -> Option<String> {
    let disp_low = sender_display.trim().to_ascii_lowercase();
    let dom_low = sender_domain.trim().to_ascii_lowercase();
    if dom_low.is_empty() {
        return None;
    }

    let free_mail_domains = [
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
        "icloud.com",
        "yandex.com",
    ];
    let brand_domains: &[(&str, &[&str])] = &[
        ("paypal", &["paypal.com"]),
        ("whatsapp", &["whatsapp.com", "whatsapp.net"]),
        ("microsoft", &["microsoft.com", "microsoftonline.com", "live.com", "office.com"]),
        ("google", &["google.com", "accounts.google.com", "youtube.com"]),
        ("apple", &["apple.com", "icloud.com"]),
        ("amazon", &["amazon.com", "amazon.in", "amazon.co.uk"]),
        ("netflix", &["netflix.com"]),
        ("sbi", &["sbi.co.in", "onlinesbi.sbi", "sbi.co"]),
        ("hdfc", &["hdfcbank.com", "hdfcbank.net"]),
        ("icici", &["icicibank.com"]),
        ("axis bank", &["axisbank.com"]),
        ("paytm", &["paytm.com", "paytmbank.com"]),
        ("phonepe", &["phonepe.com"]),
        ("fedex", &["fedex.com"]),
        ("dhl", &["dhl.com"]),
        ("income tax", &["incometax.gov.in", "incometaxindia.gov.in"]),
        ("irs", &["irs.gov"]),
        ("uidai", &["uidai.gov.in"]),
    ];

    if !disp_low.is_empty() {
        for (brand, official_list) in brand_domains {
            if disp_low.contains(brand) {
                let matches_official = official_list
                    .iter()
                    .any(|d| dom_low == *d || dom_low.ends_with(&format!(".{d}")));
                if !matches_official {
                    if free_mail_domains.iter().any(|fm| dom_low == *fm) {
                        return Some(format!(
                            "Sender display '{sender_display}' impersonates '{brand}' from a free webmail domain ({sender_domain})"
                        ));
                    }
                    return Some(format!(
                        "Sender display '{sender_display}' impersonates '{brand}' using mismatched sender domain '{sender_domain}'"
                    ));
                }
            }
        }
    }

    let (dom_sc, dom_reasons) = analyze_url_risk(&format!("https://{dom_low}"));
    if dom_sc >= 30 {
        return Some(format!(
            "Suspicious sender domain '{sender_domain}' ({})",
            dom_reasons.join("; ")
        ));
    }

    None
}

fn extract_field<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    let pos = msg.find(&needle)?;
    let rest = &msg[pos + needle.len()..];
    let end = rest.find(" | ").unwrap_or(rest.len());
    let val = rest[..end].trim();
    if val.is_empty() || val == "none" || val == "unknown" {
        None
    } else {
        Some(val)
    }
}

pub fn analyze_entries(run_id: &str, entries: &[LogEntry]) -> AnalysisOutput {
    let mut grouped: HashMap<(String, String, String), FindingAccumulator> = HashMap::new();
    let mut auth_fail_entries: HashMap<String, Vec<&LogEntry>> = HashMap::new();
    let mut err_entries_by_app: HashMap<String, Vec<&LogEntry>> = HashMap::new();
    let mut perm_entries_by_app: HashMap<String, Vec<&LogEntry>> = HashMap::new();

    let latest_defender_reenabled_ms = entries
        .iter()
        .filter(|e| {
            e.source_path
                .eq_ignore_ascii_case("Microsoft-Windows-Windows Defender/Operational")
                && e.event_id == Some(5000)
        })
        .map(|e| e.timestamp_epoch_ms)
        .max()
        .unwrap_or(0);

    for entry in entries {
        let text = &entry.message;
        let is_defender_channel = entry
            .source_path
            .eq_ignore_ascii_case("Microsoft-Windows-Windows Defender/Operational");
        let is_app_channel = entry.source_path.eq_ignore_ascii_case("Application");

        if entry.level.is_problem() && entry.has_explicit_timestamp {
            err_entries_by_app
                .entry(entry.source_app.clone())
                .or_default()
                .push(entry);
        }

        // A. Automatic QR Code Detection (decoded QR images + QR log payloads)
        if entry.source_kind == "qr_image" || RE_QR_LOG_HINT.is_match(text) {
            let payload = extract_field(text, "Payload")
                .or_else(|| RE_ANY_URL.find(text).map(|m| m.as_str()))
                .unwrap_or(text.as_str());
            let low_payload = payload.to_ascii_lowercase();
            let mut max_url_score = 0u8;
            let mut url_reasons = Vec::new();
            for m in RE_ANY_URL.find_iter(payload) {
                let (sc, rsn) = analyze_url_risk(m.as_str());
                if sc > max_url_score {
                    max_url_score = sc;
                    url_reasons = rsn;
                }
            }

            let is_upi = low_payload.starts_with("upi://pay");
            let is_wifi = low_payload.starts_with("wifi:");
            let (verdict, risk_score, severity, title, what) = if max_url_score >= 70 {
                (
                    Verdict::Dangerous,
                    max_url_score.max(85),
                    Severity::High,
                    "Dangerous Phishing or Malicious Link Inside QR Code",
                    format!(
                        "{} decoded a dangerous QR payload ({}): {}",
                        entry.source_app,
                        url_reasons.join("; "),
                        payload
                    ),
                )
            } else if max_url_score >= 30 {
                (
                    Verdict::Suspicious,
                    max_url_score.max(60),
                    Severity::Medium,
                    "Suspicious URL Decoded From QR Code",
                    format!(
                        "{} found a QR code pointing to a suspicious URL ({})",
                        entry.source_app,
                        url_reasons.join("; ")
                    ),
                )
            } else if is_upi {
                let urgent_upi = low_payload.contains("kyc")
                    || low_payload.contains("refund")
                    || low_payload.contains("claim")
                    || low_payload.contains("prize");
                (
                    if urgent_upi {
                        Verdict::Dangerous
                    } else {
                        Verdict::Suspicious
                    },
                    if urgent_upi { 82 } else { 54 },
                    if urgent_upi {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    "Payment QR Code (UPI) Found — Verify Payee Before Paying",
                    format!(
                        "{} detected a UPI payment QR payload automatically",
                        entry.source_app
                    ),
                )
            } else {
                (
                    Verdict::Suspicious,
                    if is_wifi { 38 } else { 42 },
                    Severity::Low,
                    "QR Code Detected in Local File / Log — Verify Before Scanning",
                    format!(
                        "{} decoded a QR code automatically on your device",
                        entry.source_app
                    ),
                )
            };

            let qr_urls: Vec<String> = extract_urls_from_text(payload)
                .into_iter()
                .map(|u| mask_url_pii(&u.normalized))
                .collect();

            record_hit_with_urls(
                &mut grouped,
                RuleHit {
                    rule_id: "QR-SUSPICIOUS",
                    category: "qr",
                    title,
                    verdict,
                    risk_score,
                    severity,
                    what_we_found: what,
                    why_it_matters: "Scammers hide phishing websites, malware downloads, and unauthorized payment requests inside QR codes because users cannot read the URL before scanning.",
                    next_steps: vec![
                        "Inspect the decoded QR destination in the evidence rows below before opening or paying.",
                        "If it mimics a bank, courier, or payment claim, delete the QR image and do not proceed.",
                    ],
                    entry,
                },
                qr_urls,
            );
        }

        // B. Automatic Suspicious / Risky Downloaded or WhatsApp-Transferred File Detection
        if entry.source_kind == "download_ads"
            || entry.source_kind == "browser_download"
            || entry.source_kind == "whatsapp_transfer"
        {
            let file_name = entry
                .message
                .split('[')
                .nth(1)
                .and_then(|s| s.split(']').next())
                .unwrap_or("downloaded file");
            let ext = extract_field(text, "Ext")
                .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
                .unwrap_or_else(|| {
                    file_name
                        .rsplit('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                });
            let host_url = extract_field(text, "HostUrl")
                .or_else(|| extract_field(text, "Url"))
                .unwrap_or("");
            let danger_type = extract_field(text, "DangerType")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let zone_id = extract_field(text, "ZoneId").unwrap_or("3");

            let has_double_ext = detect_double_extension(file_name);
            let is_risky_ext = RISKY_PAYLOAD_EXTS.contains(&ext.as_str());
            let is_archive_ext = matches!(ext.as_str(), "zip" | "rar" | "7z" | "tar" | "gz");
            let is_whatsapp_file = entry.source_kind == "whatsapp_transfer";
            let (url_score, url_reasons) = if host_url.is_empty() {
                (0, Vec::new())
            } else {
                analyze_url_risk(host_url)
            };

            if has_double_ext
                || danger_type > 0
                || (is_risky_ext && (is_whatsapp_file || zone_id == "3" || entry.source_kind == "browser_download"))
                || (is_whatsapp_file && is_archive_ext)
            {
                let (verdict, risk_score, severity, title, reason_desc) = if has_double_ext {
                    (
                        Verdict::Dangerous,
                        if is_whatsapp_file { 94 } else { 92 },
                        Severity::High,
                        if is_whatsapp_file {
                            "Disguised Double-Extension File Received via WhatsApp"
                        } else {
                            "Disguised Double-Extension Executable Downloaded"
                        },
                        format!("'{file_name}' hides an executable extension behind a document/media name"),
                    )
                } else if is_whatsapp_file && is_risky_ext {
                    (
                        Verdict::Dangerous,
                        90,
                        Severity::High,
                        "Executable, Script, or Android APK Received via WhatsApp",
                        format!("'{file_name}' (.{ext}) was received inside WhatsApp Desktop transfers and can execute code or install malware if opened"),
                    )
                } else if danger_type > 0 {
                    (
                        Verdict::Dangerous,
                        88,
                        Severity::High,
                        "Browser Flagged Downloaded File as Dangerous",
                        format!("Browser safety check flagged '{file_name}' (DangerType={danger_type})"),
                    )
                } else if url_score >= 55 || host_url.to_ascii_lowercase().starts_with("http://") {
                    (
                        Verdict::Dangerous,
                        86,
                        Severity::High,
                        "Executable/Script Downloaded From Suspicious or Unencrypted Source",
                        format!(
                            "'{file_name}' (.{ext}) was downloaded from suspicious/insecure origin {}",
                            if url_reasons.is_empty() {
                                host_url.to_string()
                            } else {
                                url_reasons.join("; ")
                            }
                        ),
                    )
                } else if is_whatsapp_file && is_archive_ext {
                    (
                        Verdict::Suspicious,
                        54,
                        Severity::Medium,
                        "Compressed Archive Received via WhatsApp — Scan Before Extracting",
                        format!("'{file_name}' (.{ext}) arrived in WhatsApp Desktop transfers; attackers use ZIP/RAR archives to bypass extension warnings"),
                    )
                } else {
                    (
                        Verdict::Suspicious,
                        56,
                        Severity::Medium,
                        "Executable or Script Downloaded From the Internet",
                        format!(
                            "'{file_name}' (.{ext}) carries Internet Zone.Identifier (source: {})",
                            if host_url.is_empty() { "Internet" } else { host_url }
                        ),
                    )
                };

                let dl_urls = if host_url.starts_with("http://") || host_url.starts_with("https://") {
                    vec![mask_url_pii(host_url)]
                } else {
                    Vec::new()
                };
                record_hit_with_urls(
                    &mut grouped,
                    RuleHit {
                        rule_id: "DOWNLOAD-RISKY-FILE",
                        category: "download",
                        title,
                        verdict,
                        risk_score,
                        severity,
                        what_we_found: reason_desc,
                        why_it_matters: "Downloaded executables, APKs, scripts, and disguised double-extension files are the #1 way malware and stealers enter laptops and phones.",
                        next_steps: vec![
                            "Do not open or run this file even if it came from a known contact—accounts are often hijacked to forward malware.",
                            "Right-click the file and scan with Microsoft Defender or delete it immediately if unexpected.",
                        ],
                        entry,
                    },
                    dl_urls,
                );
            }
        }

        // C. Automatic Phishing & Lookalike Link Detection across ALL Logs, Messages, Emails, Browser History & Zone.Identifier
        let is_msg_channel = matches!(
            entry.source_kind.as_str(),
            "whatsapp_notification" | "whatsapp_web" | "gmail_email" | "sms_notification" | "clipboard"
        );
        let sender_imp_reason = if entry.source_kind == "gmail_email" {
            let s_disp = extract_field(text, "SenderDisplay").unwrap_or("");
            let s_dom = extract_field(text, "SenderDomain").unwrap_or("");
            detect_email_sender_impersonation(s_disp, s_dom)
        } else {
            None
        };
        let msg_signals = if is_msg_channel {
            Some(detect_message_threat_signals(text))
        } else {
            None
        };
        let extracted_msg_urls = if is_msg_channel {
            extract_urls_from_text(text)
        } else {
            Vec::new()
        };

        if entry.source_kind != "qr_image" {
            let mut best_url: Option<(String, u8, Vec<String>)> = None;
            let mut flagged_urls: Vec<String> = Vec::new();

            if is_msg_channel {
                let (ref signals, imp_hit) = msg_signals.as_ref().unwrap();
                let effective_imp = *imp_hit || sender_imp_reason.is_some();
                for eu in &extracted_msg_urls {
                    let (mut sc, mut reasons) = analyze_url_risk(&eu.normalized);
                    let host_part = eu
                        .normalized
                        .split("://")
                        .nth(1)
                        .unwrap_or("")
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .split(':')
                        .next()
                        .unwrap_or("");
                    let official = is_official_domain(host_part);
                    if !official && (!signals.is_empty() || effective_imp) {
                        if sc >= 30 {
                            sc = sc.saturating_add(16).min(98);
                            reasons.push("Paired with phishing or impersonation text".into());
                        } else if signals.len() >= 2 || effective_imp {
                            sc = 58;
                            reasons.push("Non-official link combined with phishing/impersonation lure wording".into());
                        }
                    }
                    if eu.was_truncated && sc >= 30 && !reasons.iter().any(|r| r.contains("truncated")) {
                        reasons.push("URL preview was truncated by Windows notifications".into());
                    }
                    if sc >= 30 {
                        let masked_u = mask_url_pii(&eu.normalized);
                        if !flagged_urls.contains(&masked_u) {
                            flagged_urls.push(masked_u.clone());
                        }
                        if best_url.as_ref().map(|b| sc > b.1).unwrap_or(true) {
                            best_url = Some((masked_u, sc, reasons));
                        }
                    }
                }
            } else {
                for m in RE_ANY_URL.find_iter(text) {
                    let url = m.as_str();
                    let (sc, reasons) = analyze_url_risk(url);
                    if sc >= 30 {
                        let masked_u = mask_url_pii(url);
                        if !flagged_urls.contains(&masked_u) {
                            flagged_urls.push(masked_u.clone());
                        }
                        if best_url.as_ref().map(|b| sc > b.1).unwrap_or(true) {
                            best_url = Some((masked_u, sc, reasons));
                        }
                    }
                }
            }

            if let Some((url, sc, reasons)) = best_url {
                let is_danger = sc >= 70;
                let link_title = match entry.source_kind.as_str() {
                    "whatsapp_notification" | "whatsapp_web" => {
                        if is_danger {
                            "Dangerous Pre-Click Link Detected in WhatsApp"
                        } else {
                            "Suspicious Pre-Click Link Detected in WhatsApp"
                        }
                    }
                    "gmail_email" => {
                        if is_danger {
                            "Dangerous Phishing Link Detected in Gmail"
                        } else {
                            "Suspicious Link Detected in Gmail"
                        }
                    }
                    "sms_notification" => {
                        if is_danger {
                            "Dangerous Pre-Click Link Detected in SMS (Phone Link)"
                        } else {
                            "Suspicious Pre-Click Link Detected in SMS (Phone Link)"
                        }
                    }
                    _ => {
                        if is_danger {
                            "Dangerous Phishing, Lookalike, or Payload Link Detected"
                        } else {
                            "Suspicious Link Detected in Logs / Browser History"
                        }
                    }
                };
                record_hit_with_urls(
                    &mut grouped,
                    RuleHit {
                        rule_id: "LINK-PHISH-URL",
                        category: "link",
                        title: link_title,
                        verdict: if is_danger {
                            Verdict::Dangerous
                        } else {
                            Verdict::Suspicious
                        },
                        risk_score: sc,
                        severity: if is_danger {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        what_we_found: format!(
                            "{} recorded suspicious URL {} ({})",
                            entry.source_app,
                            url,
                            reasons.join("; ")
                        ),
                        why_it_matters: "Phishing URLs impersonate trusted brands with lookalike spellings, shorteners, Punycode, raw IP hosts, or risky TLDs to steal passwords, OTPs, or drop malware without needing any file download.",
                        next_steps: vec![
                            "Do NOT click or visit this link.",
                            "If you already opened it or entered credentials, change your password immediately and enable 2FA.",
                        ],
                        entry,
                    },
                    flagged_urls,
                );
            }
        }

        // D. WhatsApp / Gmail / SMS / Clipboard Social-Engineering, Impersonation & APK/OTP Scam Lure Detection
        if is_msg_channel {
            let low = text.to_ascii_lowercase();
            let (mut matched_signals, mut impersonation_hit) = msg_signals.unwrap();
            if sender_imp_reason.is_some() {
                impersonation_hit = true;
                matched_signals.push("sender domain impersonation");
            }
            let has_url = !extracted_msg_urls.is_empty() || RE_ANY_URL.is_match(text);
            let risky_ext_mention = [".apk", ".exe", ".bat", ".cmd", ".scr", ".vbs", ".msi"]
                .iter()
                .any(|ext| low.contains(ext));
            let remote_access_mention = [
                "anydesk",
                "teamviewer",
                "quicksupport",
                "rustdesk",
                "ultraviewer",
                "ammyy",
            ]
            .iter()
            .any(|t| low.contains(t));

            let high_risk_combo = matched_signals.len() >= 2
                || impersonation_hit
                || (has_url && !matched_signals.is_empty())
                || risky_ext_mention
                || remote_access_mention;
            if high_risk_combo {
                let is_danger = matched_signals.len() >= 3
                    || risky_ext_mention
                    || remote_access_mention
                    || (impersonation_hit && (has_url || matched_signals.len() >= 2))
                    || (has_url && matched_signals.len() >= 2);
                let masked_urls: Vec<String> = extracted_msg_urls
                    .iter()
                    .filter(|u| {
                        let host_part = u
                            .normalized
                            .split("://")
                            .nth(1)
                            .unwrap_or("")
                            .split('/')
                            .next()
                            .unwrap_or("")
                            .split(':')
                            .next()
                            .unwrap_or("");
                        !is_official_domain(host_part)
                    })
                    .map(|u| mask_url_pii(&u.normalized))
                    .collect();
                let mut reason_parts = format!(
                    "{} flagged social-engineering indicators ({})",
                    entry.source_app,
                    matched_signals.join(", ")
                );
                if let Some(ref imp_reason) = sender_imp_reason {
                    reason_parts.push_str(&format!(" — {imp_reason}"));
                }
                reason_parts.push_str(&format!(": {}", clean_excerpt(entry)));
                record_hit_with_urls(
                    &mut grouped,
                    RuleHit {
                        rule_id: "MSG-SCAM-LURE",
                        category: "security",
                        title: if entry.source_kind == "gmail_email" {
                            if is_danger {
                                "Dangerous Phishing or Impersonation Email Detected in Gmail"
                            } else {
                                "Suspicious Phishing / Urgency Email Detected in Gmail"
                            }
                        } else if entry.source_kind == "sms_notification" {
                            if is_danger {
                                "Dangerous Scam or Phishing SMS Detected (Phone Link)"
                            } else {
                                "Suspicious SMS Lure Detected (Phone Link)"
                            }
                        } else if is_danger {
                            "Dangerous Scam, Phishing, or Impersonation Message Received"
                        } else {
                            "Suspicious Urgency / Impersonation / Credential Message Detected"
                        },
                        verdict: if is_danger {
                            Verdict::Dangerous
                        } else {
                            Verdict::Suspicious
                        },
                        risk_score: if is_danger { 84 } else { 64 },
                        severity: if is_danger {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        what_we_found: reason_parts,
                        why_it_matters: "Chat, SMS, and email scams impersonate banks, couriers, government agencies, or contacts to pressure recipients into clicking phishing links, installing rogue .apk/.exe files, sharing OTPs, or granting remote access.",
                        next_steps: vec![
                            "Do not click links, share OTPs/PINs, send money, or install APK/EXE files from this message.",
                            "Verify independently through an official helpline or known contact before taking any action.",
                        ],
                        entry,
                    },
                    masked_urls,
                );
            }
        }

        // 1. Obfuscated PowerShell
        if RE_POWERSHELL_OBF.is_match(text) {
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "SEC-PS-ENCODED",
                    category: "security",
                    title: "Obfuscated or Encoded PowerShell Execution",
                    verdict: Verdict::Dangerous,
                    risk_score: 90,
                    severity: Severity::High,
                    what_we_found: format!(
                        "{} logged an encoded, hidden, or download-and-execute PowerShell command",
                        entry.source_app
                    ),
                    why_it_matters: "Attackers frequently hide malicious scripts inside Base64-encoded PowerShell commands or hidden windows to bypass casual inspection.",
                    next_steps: vec![
                        "Inspect the command line in the evidence rows below to verify whether you or your IT team ran it.",
                        "If unrecognized, disconnect from the network and run a full Windows Defender offline scan.",
                        "Rotate passwords for accounts active on this laptop if unknown remote scripts executed.",
                    ],
                    entry,
                },
            );
        }

        // 2. LOLBins
        if RE_LOLBIN.is_match(text) {
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "SEC-LOLBIN",
                    category: "security",
                    title: "Suspicious Windows System Utility (LOLBin) Usage",
                    verdict: Verdict::Dangerous,
                    risk_score: 84,
                    severity: Severity::High,
                    what_we_found: format!(
                        "{} recorded execution of a built-in Windows script or download utility (mshta, certutil, rundll32, regsvr32, or wmic)",
                        entry.source_app
                    ),
                    why_it_matters: "Malware often abuses trusted built-in Windows tools to download payloads or execute code without dropping an obvious .exe first.",
                    next_steps: vec![
                        "Check which parent application triggered this command.",
                        "Inspect %TEMP% and %APPDATA% for unfamiliar scripts or binaries created at the same timestamp.",
                    ],
                    entry,
                },
            );
        }

        // 3a. Ransomware command or Defender malware alert (1116/1117)
        let is_defender_malware = is_defender_channel && matches!(entry.event_id, Some(1116) | Some(1117));
        if RE_RANSOM_CMD.is_match(text) || is_defender_malware {
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "SEC-RANSOM-TAMPER",
                    category: "security",
                    title: if is_defender_malware {
                        "Microsoft Defender Detected & Acted on Malware"
                    } else {
                        "Shadow Copy Deletion or Recovery Tampering Command"
                    },
                    verdict: Verdict::Dangerous,
                    risk_score: 95,
                    severity: Severity::High,
                    what_we_found: format!(
                        "{} logged {} (EventID {})",
                        entry.source_app,
                        if is_defender_malware {
                            "a malware detection event"
                        } else {
                            "shadow-copy or recovery tampering"
                        },
                        entry.event_id.map(|id| id.to_string()).unwrap_or_else(|| "N/A".into())
                    ),
                    why_it_matters: "Deleting Volume Shadow Copies or active Defender malware detections indicate high-risk security activity that should be verified immediately.",
                    next_steps: vec![
                        "Verify Microsoft Defender Protection History to confirm the detected item was quarantined or removed.",
                        "Confirm no unauthorized script is deleting backups or modifying recovery settings.",
                    ],
                    entry,
                },
            );
        }

        // 3b. Defender Real-time Protection disabled (5001 / 5010 / 5012)
        let is_defender_disabled = is_defender_channel && matches!(entry.event_id, Some(5001) | Some(5010) | Some(5012));
        if is_defender_disabled {
            let later_reenabled = latest_defender_reenabled_ms > entry.timestamp_epoch_ms;
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "SEC-DEFENDER-OFF",
                    category: "security",
                    title: if later_reenabled {
                        "Microsoft Defender Protection Was Temporarily Disabled (Later Re-enabled)"
                    } else {
                        "Microsoft Defender Real-Time Protection Was Disabled"
                    },
                    verdict: Verdict::Suspicious,
                    risk_score: if later_reenabled { 42 } else { 78 },
                    severity: if later_reenabled {
                        Severity::Low
                    } else {
                        Severity::High
                    },
                    what_we_found: format!(
                        "Windows Defender logged EventID {} (protection turned off){}",
                        entry.event_id.unwrap_or(5001),
                        if later_reenabled {
                            ", though EventID 5000 shows real-time scanning was re-enabled afterward"
                        } else {
                            ""
                        }
                    ),
                    why_it_matters: "Real-time protection can be paused manually during troubleshooting, or turned off by unauthorized software.",
                    next_steps: vec![
                        "Confirm whether you manually toggled Windows Security Real-time Protection around this timestamp.",
                        "Open Windows Security → Virus & threat protection to ensure all shields are currently On.",
                    ],
                    entry,
                },
            );
        }

        // 4. Persistence / Audit log cleared
        let is_persist_event = matches!(entry.event_id, Some(4698) | Some(7045) | Some(1102));
        if RE_PERSISTENCE.is_match(text) || is_persist_event {
            let cleared = entry.event_id == Some(1102)
                || text.to_ascii_lowercase().contains("audit log was cleared");
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "SEC-PERSISTENCE",
                    category: "security",
                    title: if cleared {
                        "Windows Security Audit Log Was Cleared"
                    } else {
                        "New Background Service or Scheduled Persistence Registered"
                    },
                    verdict: if cleared {
                        Verdict::Dangerous
                    } else {
                        Verdict::Suspicious
                    },
                    risk_score: if cleared { 88 } else { 58 },
                    severity: if cleared {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    what_we_found: format!(
                        "{} recorded {} (EventID {})",
                        entry.source_app,
                        if cleared {
                            "an audit-log clearing event"
                        } else {
                            "a new background service or scheduled task"
                        },
                        entry.event_id.map(|id| id.to_string()).unwrap_or_else(|| "N/A".into())
                    ),
                    why_it_matters: "Legitimate installers (like Visual Studio or Edge/Copilot updates) register services, while unexpected services or cleared audit logs require verification.",
                    next_steps: vec![
                        "Inspect the service/executable path in the evidence rows below to verify it belongs to a trusted program.",
                        "Open Services.msc or Task Scheduler if the executable path looks unfamiliar.",
                    ],
                    entry,
                },
            );
        }

        // 5. Secret / Credential Leak
        let (_, secret_hits) = inspect_and_mask(text);
        if !secret_hits.is_empty() {
            let titles: BTreeSet<&str> = secret_hits.iter().map(|h| h.title).collect();
            let joined = titles.into_iter().collect::<Vec<_>>().join("; ");
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "LEAK-CREDENTIAL",
                    category: "secret_leak",
                    title: "Sensitive Credential or API Token Logged in Plaintext",
                    verdict: Verdict::Dangerous,
                    risk_score: 78,
                    severity: Severity::High,
                    what_we_found: format!(
                        "{} wrote sensitive secrets to disk logs ({})",
                        entry.source_app, joined
                    ),
                    why_it_matters: "Any local user or malware with read access to %AppData% or %LocalAppData% can harvest plaintext tokens and passwords from unencrypted logs.",
                    next_steps: vec![
                        "Rotate the exposed API key, token, or password immediately.",
                        "Keep PII/Secret Masking enabled in this app before sharing or exporting logs.",
                        "Disable verbose debug logging in the affected desktop app once troubleshooting finishes.",
                    ],
                    entry,
                },
            );
        }

        // 6. Real Crash signatures & WER faults
        let is_radar_telemetry = text.contains("RADAR_PRE_LEAK");
        let is_app_crash_event = is_app_channel
            && matches!(entry.event_id, Some(1000) | Some(1001))
            && !is_radar_telemetry;
        let is_wer_crash = entry.source_kind == "wer" && !is_radar_telemetry;
        let has_crash_sig = !is_radar_telemetry
            && RE_CRASH_SIG.is_match(text)
            && (entry.level.is_problem() || is_app_channel);

        if is_app_crash_event || is_wer_crash || has_crash_sig {
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "CRASH-APP-FAULT",
                    category: "crash",
                    title: "Desktop Application Crash or Unhandled Fatal Exception",
                    verdict: Verdict::Suspicious,
                    risk_score: 56,
                    severity: Severity::Medium,
                    what_we_found: format!(
                        "{} recorded an application crash or fault report",
                        entry.source_app
                    ),
                    why_it_matters: "Repeated crashes can corrupt unsaved work, point to broken DLL/driver updates, or reflect memory corruption.",
                    next_steps: vec![
                        "Check the faulting application/module name and exception code in the evidence rows below.",
                        "Update the application or GPU/audio driver if the same module faults repeatedly.",
                    ],
                    entry,
                },
            );
        }

        // 7. TLS / Certificate failures
        if RE_TLS_ERR.is_match(text) {
            record_hit(
                &mut grouped,
                RuleHit {
                    rule_id: "ANOM-TLS-CERT",
                    category: "anomaly",
                    title: "TLS / SSL Certificate Verification Failure",
                    verdict: Verdict::Suspicious,
                    risk_score: 50,
                    severity: Severity::Medium,
                    what_we_found: format!(
                        "{} failed to verify a secure TLS certificate during a network connection",
                        entry.source_app
                    ),
                    why_it_matters: "Certificate verification errors happen when a server cert expired, a proxy intercepts HTTPS traffic, or your system clock is inaccurate.",
                    next_steps: vec![
                        "Verify your Windows system date and time are accurate.",
                        "If on public Wi-Fi or a corporate proxy, avoid entering sensitive credentials until verified.",
                    ],
                    entry,
                },
            );
        }

        if (entry.source_path.eq_ignore_ascii_case("Security") && entry.event_id == Some(4625))
            || RE_AUTH_FAIL.is_match(text)
        {
            auth_fail_entries
                .entry(entry.source_app.clone())
                .or_default()
                .push(entry);
        }

        if RE_PERM_ERR.is_match(text) {
            perm_entries_by_app
                .entry(entry.source_app.clone())
                .or_default()
                .push(entry);
        }
    }

    // 8. Auth failure burst detector (>= 4 hits)
    for (app, list) in auth_fail_entries {
        if list.len() >= 4 {
            let count = list.len();
            let score = if count >= 15 { 84 } else { 66 };
            let verdict = if count >= 15 {
                Verdict::Dangerous
            } else {
                Verdict::Suspicious
            };
            let sev = if count >= 15 {
                Severity::High
            } else {
                Severity::Medium
            };
            for entry in list {
                record_hit(
                    &mut grouped,
                    RuleHit {
                        rule_id: "SEC-AUTH-BRUTE",
                        category: "security",
                        title: "Repeated Login or Authentication Failures",
                        verdict: verdict.clone(),
                        risk_score: score,
                        severity: sev.clone(),
                        what_we_found: format!(
                            "{} recorded {} failed login or credential validation attempts",
                            app, count
                        ),
                        why_it_matters: "Rapid authentication failures can signal automated password guessing, a misconfigured background service, or stale cached credentials.",
                        next_steps: vec![
                            "Review whether a background app is retrying an expired password.",
                            "Check the source IP or process name; enable MFA if remote desktop/accounts are involved.",
                        ],
                        entry,
                    },
                );
            }
        }
    }

    // 9. Error burst detector (>= 10 real-timestamped errors within 60 seconds, finding TRUE peak window)
    for (app, mut list) in err_entries_by_app {
        if list.len() < 10 {
            continue;
        }
        list.sort_by_key(|e| e.timestamp_epoch_ms);
        let mut left = 0usize;
        let mut best_range: Option<(usize, usize)> = None;
        for right in 0..list.len() {
            while list[right].timestamp_epoch_ms - list[left].timestamp_epoch_ms > 60_000 {
                left += 1;
            }
            let win_len = right - left + 1;
            let distinct_times = list[right].timestamp_epoch_ms > list[left].timestamp_epoch_ms;
            if win_len >= 10 && distinct_times {
                if best_range.map(|(a, b)| win_len > (b - a + 1)).unwrap_or(true) {
                    best_range = Some((left, right));
                }
            }
        }
        if let Some((a, b)) = best_range {
            let peak_entries = &list[a..=b];
            let count = peak_entries.len();
            for entry in peak_entries {
                record_hit(
                    &mut grouped,
                    RuleHit {
                        rule_id: "ANOM-ERROR-BURST",
                        category: "anomaly",
                        title: "Sudden Error Spike Detected Within 60 Seconds",
                        verdict: Verdict::Suspicious,
                        risk_score: if count >= 50 { 68 } else { 52 },
                        severity: Severity::Medium,
                        what_we_found: format!(
                            "{} emitted {} error/critical entries within a single 60-second window",
                            app, count
                        ),
                        why_it_matters: "Sudden error storms often precede crashes, infinite retry loops, or disk/network exhaustion.",
                        next_steps: vec![
                            "Check the first error in the burst to find the root trigger before downstream retries.",
                            "Use the embedded Local AI explanation button on this finding for a plain-language root-cause summary.",
                        ],
                        entry,
                    },
                );
            }
        }
    }

    // 10. Repeated Access Denied / File Lock detector (>= 3 hits)
    for (app, list) in perm_entries_by_app {
        if list.len() >= 3 {
            let count = list.len();
            for entry in list {
                record_hit(
                    &mut grouped,
                    RuleHit {
                        rule_id: "ANOM-ACCESS-LOCK",
                        category: "anomaly",
                        title: "Repeated File Lock or Permission Denied Failures",
                        verdict: Verdict::Suspicious,
                        risk_score: 40,
                        severity: Severity::Low,
                        what_we_found: format!(
                            "{} encountered {} access-denied or file-sharing lock errors",
                            app, count
                        ),
                        why_it_matters: "Locked files or missing folder permissions frequently cause silent sync failures or broken app updates.",
                        next_steps: vec![
                            "Check whether antivirus, Controlled Folder Access, or another running instance is holding the file.",
                            "Inspect the blocked file path in the evidence viewer.",
                        ],
                        entry,
                    },
                );
            }
        }
    }

    let now_str = Utc::now().to_rfc3339();
    let mut findings: Vec<Finding> = grouped
        .into_values()
        .enumerate()
        .map(|(idx, acc)| {
            let mut risk_score = acc.risk_score;
            let mut verdict = acc.verdict;
            if acc.rule_id == "CRASH-APP-FAULT" && acc.occurrence_count >= 5 {
                risk_score = 72;
                verdict = Verdict::Dangerous;
            }
            Finding {
                id: format!("FND-{}-{:03}", &run_id[..run_id.len().min(6)], idx + 1),
                run_id: run_id.to_string(),
                created_at: now_str.clone(),
                title: acc.title,
                category: acc.category,
                source_app: acc.source_app,
                source_kind: if acc.source_kind.is_empty() {
                    None
                } else {
                    Some(acc.source_kind)
                },
                verdict,
                risk_score,
                confidence: compute_confidence(&acc.rule_id, acc.occurrence_count),
                what_we_found: format!(
                    "{} ({} occurrence{}). Sample: \"{}\"",
                    acc.what_we_found,
                    acc.occurrence_count,
                    if acc.occurrence_count == 1 { "" } else { "s" },
                    acc.sample_detail
                ),
                why_it_matters: acc.why_it_matters,
                next_steps: acc.next_steps,
                red_flags: vec![RedFlag {
                    id: format!("RF-{:03}", idx + 1),
                    rule_id: acc.rule_id,
                    title: format!("Triggered {}x", acc.occurrence_count),
                    severity: acc.severity.clone(),
                    explanation: format!(
                        "First seen at {}, latest at {}.",
                        acc.first_seen, acc.last_seen
                    ),
                }],
                evidence_entry_ids: acc.entry_ids,
                occurrence_count: acc.occurrence_count,
                first_seen: acc.first_seen,
                last_seen: acc.last_seen,
                ai_explanation: None,
                severity: Some(acc.severity),
                detected_urls: acc.detected_urls.into_iter().collect(),
            }
        })
        .collect();

    findings.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.occurrence_count.cmp(&a.occurrence_count))
    });

    let correlations = build_correlations(&findings);
    let (dangerous_count, suspicious_count, safe_count, overall_score, grade) =
        recompute_hygiene_score(&findings);

    AnalysisOutput {
        findings,
        correlations,
        overall_score,
        grade,
        dangerous_count,
        suspicious_count,
        safe_count,
    }
}

pub fn recompute_hygiene_score(findings: &[Finding]) -> (usize, usize, usize, u8, String) {
    let dangerous_count = findings
        .iter()
        .filter(|f| f.verdict == Verdict::Dangerous)
        .count();
    let suspicious_count = findings
        .iter()
        .filter(|f| f.verdict == Verdict::Suspicious)
        .count();
    let safe_count = findings.iter().filter(|f| f.verdict == Verdict::Safe).count();

    let penalty: u32 = (dangerous_count as u32 * 18).min(72) + (suspicious_count as u32 * 6).min(28);
    let overall_score = 100u8.saturating_sub(penalty as u8);
    let grade = match overall_score {
        90..=100 => "A",
        75..=89 => "B",
        55..=74 => "C",
        35..=54 => "D",
        _ => "F",
    }
    .to_string();

    (dangerous_count, suspicious_count, safe_count, overall_score, grade)
}

fn record_hit(grouped: &mut HashMap<(String, String, String), FindingAccumulator>, hit: RuleHit<'_>) {
    record_hit_with_urls(grouped, hit, Vec::new());
}

fn record_hit_with_urls(
    grouped: &mut HashMap<(String, String, String), FindingAccumulator>,
    hit: RuleHit<'_>,
    urls: Vec<String>,
) {
    let key = (
        hit.rule_id.to_string(),
        hit.entry.source_app.clone(),
        hit.entry.source_kind.clone(),
    );
    let entry_epoch = hit.entry.timestamp_epoch_ms;
    let entry_ts = hit.entry.timestamp.clone();

    grouped
        .entry(key)
        .and_modify(|acc| {
            acc.occurrence_count += 1;
            for u in &urls {
                if !u.trim().is_empty() && acc.detected_urls.len() < 12 {
                    acc.detected_urls.insert(u.clone());
                }
            }
            if acc.entry_ids.len() < 30 {
                acc.entry_ids.push(hit.entry.id.clone());
            }
            if entry_epoch > 0 && (acc.first_epoch == 0 || entry_epoch < acc.first_epoch) {
                acc.first_epoch = entry_epoch;
                acc.first_seen = entry_ts.clone();
            }
            if entry_epoch >= acc.last_epoch {
                acc.last_epoch = entry_epoch;
                acc.last_seen = entry_ts.clone();
            }
            if hit.risk_score > acc.risk_score {
                acc.risk_score = hit.risk_score;
                acc.verdict = hit.verdict.clone();
                acc.severity = hit.severity.clone();
                acc.title = hit.title.to_string();
                acc.what_we_found = hit.what_we_found.clone();
                acc.sample_detail = clean_excerpt(hit.entry);
            }
        })
        .or_insert_with(|| {
            let mut detected_urls = BTreeSet::new();
            for u in urls {
                if !u.trim().is_empty() && detected_urls.len() < 12 {
                    detected_urls.insert(u);
                }
            }
            FindingAccumulator {
                rule_id: hit.rule_id.to_string(),
                category: hit.category.to_string(),
                source_app: hit.entry.source_app.clone(),
                source_kind: hit.entry.source_kind.clone(),
                title: hit.title.to_string(),
                verdict: hit.verdict,
                risk_score: hit.risk_score,
                severity: hit.severity,
                what_we_found: hit.what_we_found,
                sample_detail: clean_excerpt(hit.entry),
                why_it_matters: hit.why_it_matters.to_string(),
                next_steps: hit.next_steps.into_iter().map(|s| s.to_string()).collect(),
                entry_ids: vec![hit.entry.id.clone()],
                occurrence_count: 1,
                first_epoch: entry_epoch,
                last_epoch: entry_epoch,
                first_seen: entry_ts.clone(),
                last_seen: entry_ts,
                detected_urls,
            }
        });
}

fn compute_confidence(rule_id: &str, count: usize) -> u8 {
    let base: u8 = match rule_id {
        "SEC-RANSOM-TAMPER" | "SEC-PS-ENCODED" | "LEAK-CREDENTIAL" | "DOWNLOAD-RISKY-FILE" => 92,
        "SEC-LOLBIN" | "CRASH-APP-FAULT" | "LINK-PHISH-URL" | "QR-SUSPICIOUS" => 88,
        "SEC-AUTH-BRUTE" | "SEC-PERSISTENCE" => 82,
        _ => 76,
    };
    let boost = (count.min(10) as u8).saturating_sub(1);
    (base + boost).min(99)
}

fn build_correlations(findings: &[Finding]) -> Vec<TimelineCorrelation> {
    let mut timed: Vec<(&Finding, i64)> = findings
        .iter()
        .filter_map(|f| {
            DateTime::parse_from_rfc3339(&f.last_seen)
                .ok()
                .map(|dt| (f, dt.timestamp_millis()))
        })
        .collect();

    timed.sort_by_key(|(_, ts)| *ts);

    let mut out = Vec::new();
    let mut used = vec![false; timed.len()];

    for i in 0..timed.len() {
        if used[i] {
            continue;
        }
        let (seed_f, seed_ts) = timed[i];
        let mut cluster = vec![i];
        let mut apps = BTreeSet::new();
        apps.insert(seed_f.source_app.clone());

        for j in (i + 1)..timed.len() {
            if (timed[j].1 - seed_ts).abs() <= 120_000 {
                cluster.push(j);
                apps.insert(timed[j].0.source_app.clone());
            } else {
                break;
            }
        }

        if apps.len() >= 2 && cluster.len() >= 2 {
            for &idx in &cluster {
                used[idx] = true;
            }
            let max_risk = cluster
                .iter()
                .map(|&idx| timed[idx].0.risk_score)
                .max()
                .unwrap_or(50);
            let severity = if max_risk >= 75 {
                Severity::High
            } else {
                Severity::Medium
            };
            let apps_vec: Vec<String> = apps.into_iter().collect();
            let finding_ids: Vec<String> =
                cluster.iter().map(|&idx| timed[idx].0.id.clone()).collect();
            let window_start = timed[*cluster.first().unwrap()].0.last_seen.clone();
            let window_end = timed[*cluster.last().unwrap()].0.last_seen.clone();

            out.push(TimelineCorrelation {
                id: format!("CORR-{:03}", out.len() + 1),
                window_start,
                window_end,
                summary: format!(
                    "{} correlated events across {} within a 2-minute window.",
                    cluster.len(),
                    apps_vec.join(" + ")
                ),
                apps_involved: apps_vec,
                severity,
                finding_ids,
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::{analyze_entries, analyze_url_risk, extract_urls_from_text};
    use crate::models::{LogEntry, LogLevel, Verdict};

    fn make_entry(id: &str, app: &str, path: &str, event_id: Option<u32>, ts_ms: i64, msg: &str) -> LogEntry {
        LogEntry {
            id: id.into(),
            source_app: app.into(),
            source_path: path.into(),
            source_kind: "evtx".into(),
            timestamp: "2026-11-28T10:00:00Z".into(),
            timestamp_epoch_ms: ts_ms,
            level: LogLevel::Error,
            event_id,
            process_name: None,
            pid: None,
            category: "Test".into(),
            message: msg.into(),
            masked_message: msg.into(),
            raw_preview: msg.into(),
            line_number: 1,
            has_explicit_timestamp: true,
        }
    }

    #[test]
    fn detects_lookalike_links_qr_and_risky_downloads() {
        let (sc, _) = analyze_url_risk("https://paypa1-verify.xyz/login");
        assert!(sc >= 70);

        let (benign, _) = analyze_url_risk("https://github.com/login");
        assert_eq!(benign, 0);

        let (entra, _) = analyze_url_risk("https://login.microsoftonline.com/common/login");
        assert_eq!(entra, 0);

        let (asn_garbage, _) = analyze_url_risk("http://ocsp.digicert.com0@\u{FFFD}test");
        assert_eq!(asn_garbage, 0);

        let entries = vec![
            LogEntry {
                source_kind: "qr_image".into(),
                level: LogLevel::Info,
                ..make_entry(
                    "Q1",
                    "QR Scanner (Auto)",
                    r"C:\Users\Demo\Downloads\prize_qr.png",
                    None,
                    1795860000000,
                    "QR Code Decoded [prize_qr.png]: Payload=https://paypa1-verify.xyz/otp",
                )
            },
            LogEntry {
                source_kind: "download_ads".into(),
                level: LogLevel::Critical,
                ..make_entry(
                    "DL1",
                    "Windows Downloads",
                    r"C:\Users\Demo\Downloads\invoice.pdf.exe",
                    None,
                    1795860020000,
                    "Downloaded File [invoice.pdf.exe]: Ext=.exe | ZoneId=3 | HostUrl=http://bit.ly/fake | ReferrerUrl=none",
                )
            },
        ];

        let out = analyze_entries("RUN-LINK-QR-DL", &entries);
        assert!(out.findings.iter().any(|f| f.category == "qr" && f.verdict == Verdict::Dangerous));
        assert!(out.findings.iter().any(|f| f.category == "download" && f.verdict == Verdict::Dangerous));
        assert!(out.findings.iter().any(|f| f.category == "link"));
    }

    #[test]
    fn detects_whatsapp_transfers_notifications_and_ignores_benign_chats() {
        let entries = vec![
            LogEntry {
                source_kind: "whatsapp_transfer".into(),
                level: LogLevel::Critical,
                ..make_entry(
                    "WA1",
                    "WhatsApp Desktop",
                    r"C:\Users\Demo\AppData\Local\Packages\5319275A.WhatsAppDesktop_x\LocalState\sessions\S1\transfers\gift.apk",
                    None,
                    1795860000000,
                    "WhatsApp Transfer [gift.apk]: Ext=.apk | ZoneId=3 | HostUrl=WhatsApp Transfer | ReferrerUrl=WhatsApp Desktop",
                )
            },
            LogEntry {
                source_kind: "whatsapp_transfer".into(),
                level: LogLevel::Info,
                ..make_entry(
                    "WA2",
                    "WhatsApp Desktop",
                    r"C:\Users\Demo\AppData\Local\Packages\5319275A.WhatsAppDesktop_x\LocalState\sessions\S1\transfers\notes.docx",
                    None,
                    1795860005000,
                    "WhatsApp Transfer [notes.docx]: Ext=.docx | ZoneId=3 | HostUrl=WhatsApp Transfer | ReferrerUrl=WhatsApp Desktop",
                )
            },
            LogEntry {
                source_kind: "whatsapp_notification".into(),
                level: LogLevel::Warning,
                ..make_entry(
                    "WA3",
                    "WhatsApp Desktop",
                    r"C:\Users\Demo\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db",
                    None,
                    1795860010000,
                    "Notification Toast [WhatsApp Desktop]: Friend | Urgent KYC blocked verify now: https://sbi-kyc-update.xyz/otp",
                )
            },
        ];

        let out = analyze_entries("RUN-WHATSAPP", &entries);
        assert!(out.findings.iter().any(|f| f.category == "download" && f.verdict == Verdict::Dangerous && f.what_we_found.contains("gift.apk")));
        assert!(!out.findings.iter().any(|f| f.what_we_found.contains("notes.docx")));
        assert!(out.findings.iter().any(|f| f.category == "link" && f.verdict == Verdict::Dangerous));
        assert!(out.findings.iter().any(|f| f.category == "security" && f.what_we_found.contains("social-engineering")));
    }

    #[test]
    fn detects_encoded_powershell_and_secret_leak() {
        let entries = vec![
            LogEntry {
                level: LogLevel::Warning,
                ..make_entry(
                    "E1",
                    "Windows PowerShell",
                    "Microsoft-Windows-PowerShell/Operational",
                    Some(4104),
                    1795860000000,
                    "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA",
                )
            },
            LogEntry {
                source_kind: "app_log".into(),
                timestamp: "2026-11-28T10:00:45Z".into(),
                masked_message: "Auth failed token=[REDACTED] [REDACTED_AWS_KEY]".into(),
                ..make_entry(
                    "E2",
                    "SampleApp",
                    r"C:\Users\Alice\AppData\Local\SampleApp\app.log",
                    None,
                    1795860045000,
                    "Auth failed token=AKIA1234567890ABCDEF",
                )
            },
        ];

        let out = analyze_entries("RUN123", &entries);
        assert!(out.findings.len() >= 2);
        assert!(out.dangerous_count >= 2);
        assert_eq!(out.correlations.len(), 1);
        assert!(out.overall_score < 70);
    }

    #[test]
    fn ignores_defender_scan_events_and_radar_telemetry_and_localhost() {
        let entries = vec![
            LogEntry {
                level: LogLevel::Info,
                ..make_entry(
                    "D1",
                    "Microsoft Defender Log",
                    "Microsoft-Windows-Windows Defender/Operational",
                    Some(1000),
                    1795860000000,
                    "Microsoft Defender Antivirus scan has started.",
                )
            },
            LogEntry {
                level: LogLevel::Info,
                ..make_entry(
                    "D2",
                    "Microsoft Defender Log",
                    "Microsoft-Windows-Windows Defender/Operational",
                    Some(1001),
                    1795860010000,
                    "Microsoft Defender Antivirus scan has finished.",
                )
            },
            LogEntry {
                level: LogLevel::Info,
                ..make_entry(
                    "A1",
                    "Windows Application Log",
                    "Application",
                    Some(1001),
                    1795860020000,
                    "Fault bucket 123, type 5 Event Name: RADAR_PRE_LEAK_64 P1: rustc.exe",
                )
            },
            LogEntry {
                level: LogLevel::Info,
                source_kind: "app_log".into(),
                ..make_entry(
                    "V1",
                    "Microsoft VS Code",
                    "renderer.log",
                    None,
                    1795860030000,
                    "Connected to http://127.0.0.1:1420/index.html",
                )
            },
        ];

        let out = analyze_entries("RUN-CLEAN", &entries);
        assert_eq!(out.findings.len(), 0);
        assert_eq!(out.overall_score, 100);
    }

    #[test]
    fn counts_true_peak_burst_and_ignores_synthetic_timestamps() {
        let mut real_burst = Vec::new();
        for i in 0..17 {
            real_burst.push(make_entry(
                &format!("B{i}"),
                "SyncApp",
                "sync.log",
                None,
                1795860000000 + (i as i64 * 1000),
                "Timeout connecting to sync endpoint",
            ));
        }
        for i in 0..12 {
            real_burst.push(LogEntry {
                has_explicit_timestamp: false,
                ..make_entry(
                    &format!("S{i}"),
                    "LegacyApp",
                    "legacy.log",
                    None,
                    1795860000000,
                    "Legacy error line without timestamp",
                )
            });
        }

        let out = analyze_entries("RUN-BURST", &real_burst);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].source_app, "SyncApp");
        assert_eq!(out.findings[0].occurrence_count, 17);
        assert!(out.findings[0].what_we_found.contains("17 error/critical entries"));
    }

    #[test]
    fn detects_whatsapp_preclick_shorteners_ips_impersonation_and_truncated_urls() {
        // Truncated phishing URL ending with Unicode ellipsis
        let (trunc_sc, trunc_reasons) = analyze_url_risk("https://paypa1-verify.xyz/auth/otp\u{2026}");
        assert!(trunc_sc >= 70, "expected >=70, got {trunc_sc}: {trunc_reasons:?}");

        // Subdomain impersonation & ccSLD impersonation
        let (sub_sc, _) = analyze_url_risk("https://whatsapp.verify-account.net/login");
        assert!(sub_sc >= 48, "expected subdomain impersonation, got {sub_sc}");
        let (cc_sc, _) = analyze_url_risk("https://paypa1.co.uk/signin");
        assert!(cc_sc >= 54, "expected ccSLD lookalike, got {cc_sc}");

        // IP-based URLs (IPv4 & IPv6)
        let (ip4_sc, _) = analyze_url_risk("http://198.51.100.42/verify");
        assert!(ip4_sc >= 60, "expected IPv4 lure >=60, got {ip4_sc}");
        let (ip6_sc, _) = analyze_url_risk("http://[2001:db8::1]/login");
        assert!(ip6_sc >= 46, "expected IPv6 >=46, got {ip6_sc}");

        // Bare schemeless URLs without visiting or false-positiving filenames
        let urls = extract_urls_from_text("Check bit.ly/3x9k2 and ignore notes.pdf and invoice.zip");
        assert_eq!(urls.len(), 1);
        assert_eq!(urls[0].normalized, "http://bit.ly/3x9k2");

        let entries = vec![
            LogEntry {
                source_kind: "whatsapp_notification".into(),
                level: LogLevel::Warning,
                ..make_entry(
                    "WP1",
                    "WhatsApp Desktop",
                    r"C:\Users\Demo\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db",
                    None,
                    1795860000000,
                    "Notification Toast [WhatsApp Desktop]: WhatsApp Support: Your WhatsApp account will be suspended! Verify immediately at bit.ly/wa-sec-check\u{2026}",
                )
            },
            LogEntry {
                source_kind: "whatsapp_notification".into(),
                level: LogLevel::Warning,
                ..make_entry(
                    "WP2",
                    "WhatsApp Desktop",
                    r"C:\Users\Demo\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db",
                    None,
                    1795860005000,
                    "Notification Toast [WhatsApp Desktop]: Hi, I broke my phone and have a new number, urgent send money to bank",
                )
            },
        ];
        let out = analyze_entries("RUN-WA-PRECLICK", &entries);
        assert!(out.findings.iter().any(|f| f.category == "link" && !f.detected_urls.is_empty()));
        assert!(out.findings.iter().any(|f| f.category == "security" && f.verdict == Verdict::Dangerous));
    }

    #[test]
    fn detects_three_source_whatsapp_web_gmail_and_sms_phishing() {
        let entries = vec![
            LogEntry {
                source_kind: "whatsapp_web".into(),
                level: LogLevel::Warning,
                ..make_entry(
                    "WW1",
                    "WhatsApp Web",
                    "https://web.whatsapp.com",
                    None,
                    1795860000000,
                    "WhatsApp Web Message: Urgent KYC blocked, verify at https://tinyurl.com/fake-kyc-demo",
                )
            },
            LogEntry {
                source_kind: "gmail_email".into(),
                level: LogLevel::Warning,
                ..make_entry(
                    "GM1",
                    "Gmail",
                    "https://mail.google.com",
                    None,
                    1795860005000,
                    "Gmail Email | SenderDisplay=HDFC Bank Security | SenderDomain=gmail.com | Subject=Account Suspended Verify Immediately | Body=Click https://www.google.com/url?q=https%3A%2F%2Fhdfc-kyc-verify.xyz%2Flogin to avoid suspension",
                )
            },
            LogEntry {
                source_kind: "sms_notification".into(),
                level: LogLevel::Warning,
                ..make_entry(
                    "SM1",
                    "SMS (Phone Link)",
                    r"C:\Users\Demo\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db",
                    None,
                    1795860010000,
                    "Notification Toast [SMS (Phone Link)]: [REDACTED_SENDER] | Your FedEx parcel held for customs duty. Urgent payment at http://198.51.100.42/pay",
                )
            },
        ];

        let out = analyze_entries("RUN-3SRC", &entries);
        assert!(out.findings.iter().any(|f| f.source_app == "WhatsApp Web" && f.category == "link"));
        assert!(out.findings.iter().any(|f| f.source_app == "Gmail" && f.category == "link" && f.detected_urls.iter().any(|u| u.contains("hdfc-kyc-verify.xyz"))));
        assert!(out.findings.iter().any(|f| f.source_app == "Gmail" && f.category == "security" && f.what_we_found.contains("sender domain impersonation")));
        assert!(out.findings.iter().any(|f| f.source_app == "SMS (Phone Link)" && f.category == "link" && f.detected_urls.iter().any(|u| u.contains("198.51.100.42"))));
    }
}
