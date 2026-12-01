use once_cell::sync::Lazy;
use regex::Regex;

#[derive(Debug, Clone)]
pub struct SecretHit {
    pub kind: &'static str,
    pub title: &'static str,
}

static RE_AWS_KEY: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap());
static RE_GITHUB_TOKEN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b").unwrap());
static RE_GOOGLE_KEY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap());
static RE_OPENAI_OR_STRIPE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:sk-[A-Za-z0-9\-_]{24,}|rk_live_[A-Za-z0-9]{20,})\b").unwrap());
static RE_BEARER_JWT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(Bearer\s+)(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|[A-Za-z0-9_\-\.]{24,})").unwrap()
});
static RE_PEM_KEY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap());
static RE_KV_SECRET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(password|passwd|pwd|api_?key|secret|client_secret|access_token|refresh_token|auth_token|api_?token|token)(\s*[:=]\s*["']?)([^\s"',;]{4,})"#).unwrap()
});
static RE_WIN_USER_PATH: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)([A-Z]:\\Users\\)([^\\/:*?\x22<>|\r\n]+)").unwrap());
static RE_EMAIL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").unwrap()
});
static RE_CARD_LIKE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:\d{4}[-\s]?){3}\d{4}\b").unwrap());
static RE_INTL_PHONE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(^|[\s:(,])(\+\d{1,3}[\s\-]?(?:\(?\d{2,5}\)?[\s\-]?){2,4}\d{2,5})\b").unwrap()
});
static RE_LOCAL_PHONE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(^|[\s:(,])(\(?\d{3}\)?[\s\-]\d{3}[\s\-]\d{4}|[6-9]\d{4}[\s\-]?\d{5})\b").unwrap()
});
static RE_OTP_CODE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(otp|verification\s+code|security\s+code|passcode|pin|cvv)(\s*(?:is|:|=|-)?\s*)(\d{4,8})\b").unwrap()
});
static RE_UPI_VPA: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b[A-Za-z0-9._\-]{2,}@(?:ok[a-z]+|ybl|ibl|axl|paytm|upi|sbi|hdfcbank|icici|apl|pingpay|fbl)\b").unwrap()
});
static RE_QUERY_PII: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)([?&](?:otp|code|token|auth|auth_token|access_token|key|api_key|secret|password|passwd|pwd|email|mail|phone|mobile|tel|pan|aadhaar|upi|session|sid|user|username)=)([^&#\s]+)").unwrap()
});

/// Detects leaked credentials/secrets and produces a PII-masked copy safe for display,
/// local LLM prompts, and exported reports.
pub fn inspect_and_mask(input: &str) -> (String, Vec<SecretHit>) {
    let mut hits = Vec::new();
    let mut masked = input.to_string();

    if RE_AWS_KEY.is_match(&masked) {
        hits.push(SecretHit {
            kind: "aws_access_key",
            title: "AWS Access Key ID exposed in log",
        });
        masked = RE_AWS_KEY.replace_all(&masked, "[REDACTED_AWS_KEY]").into_owned();
    }

    if RE_GITHUB_TOKEN.is_match(&masked) {
        hits.push(SecretHit {
            kind: "github_token",
            title: "GitHub Personal Access Token exposed in log",
        });
        masked = RE_GITHUB_TOKEN
            .replace_all(&masked, "[REDACTED_GH_TOKEN]")
            .into_owned();
    }

    if RE_GOOGLE_KEY.is_match(&masked) {
        hits.push(SecretHit {
            kind: "google_api_key",
            title: "Google / Gemini API Key exposed in log",
        });
        masked = RE_GOOGLE_KEY
            .replace_all(&masked, "[REDACTED_GOOGLE_KEY]")
            .into_owned();
    }

    if RE_OPENAI_OR_STRIPE.is_match(&masked) {
        hits.push(SecretHit {
            kind: "api_secret_token",
            title: "API Secret Token exposed in log",
        });
        masked = RE_OPENAI_OR_STRIPE
            .replace_all(&masked, "[REDACTED_API_KEY]")
            .into_owned();
    }

    if RE_BEARER_JWT.is_match(&masked) {
        hits.push(SecretHit {
            kind: "bearer_jwt",
            title: "Bearer / JWT authorization token written to log",
        });
        masked = RE_BEARER_JWT
            .replace_all(&masked, "$1[REDACTED_TOKEN]")
            .into_owned();
    }

    if RE_PEM_KEY.is_match(&masked) {
        hits.push(SecretHit {
            kind: "private_key",
            title: "Private cryptographic key header written to log",
        });
        masked = RE_PEM_KEY
            .replace_all(&masked, "[REDACTED_PRIVATE_KEY_HEADER]")
            .into_owned();
    }

    if RE_KV_SECRET.is_match(&masked) {
        // Ignore obvious placeholder words like "<redacted>", "null", "true", "false", "***"
        let has_real_secret = RE_KV_SECRET.captures_iter(&masked).any(|cap| {
            let val = cap.get(3).map(|m| m.as_str()).unwrap_or("");
            let lower = val.to_lowercase();
            !lower.starts_with('[')
                && !lower.starts_with('<')
                && !lower.contains('*')
                && lower != "null"
                && lower != "none"
                && lower != "true"
                && lower != "false"
                && lower != "undefined"
                && lower != "redacted"
        });
        if has_real_secret {
            hits.push(SecretHit {
                kind: "plaintext_credential",
                title: "Plaintext password or credential parameter logged",
            });
            masked = RE_KV_SECRET
                .replace_all(&masked, "$1$2[REDACTED]")
                .into_owned();
        }
    }

    masked = RE_WIN_USER_PATH
        .replace_all(&masked, "$1<USER>")
        .into_owned();
    masked = RE_EMAIL.replace_all(&masked, "[REDACTED_EMAIL]").into_owned();
    masked = RE_CARD_LIKE
        .replace_all(&masked, "[REDACTED_NUMBER]")
        .into_owned();

    (masked, hits)
}

/// Masks personal information commonly found in messaging notifications (phone numbers,
/// OTP/PIN codes, UPI VPAs, emails, card numbers, and tokens) while preserving domain/URL
/// structure for security analysis.
pub fn mask_message_pii(input: &str) -> String {
    let (mut masked, _) = inspect_and_mask(input);
    masked = RE_UPI_VPA
        .replace_all(&masked, "[REDACTED_UPI]")
        .into_owned();
    masked = RE_OTP_CODE
        .replace_all(&masked, "$1$2[REDACTED_CODE]")
        .into_owned();
    masked = RE_INTL_PHONE
        .replace_all(&masked, "${1}[REDACTED_PHONE]")
        .into_owned();
    masked = RE_LOCAL_PHONE
        .replace_all(&masked, "${1}[REDACTED_PHONE]")
        .into_owned();
    masked
}

/// Masks sensitive PII/secret query parameters inside an extracted URL while leaving
/// the scheme, host, and path intact so security alerts remain actionable without leaking
/// personal tokens, OTPs, phones, or emails.
pub fn mask_url_pii(raw_url: &str) -> String {
    let mut masked = RE_QUERY_PII
        .replace_all(raw_url.trim(), "${1}[REDACTED]")
        .into_owned();
    if let Some((before_q, query)) = masked.split_once('?') {
        let q_masked = RE_EMAIL.replace_all(query, "[REDACTED_EMAIL]");
        let q_masked = RE_UPI_VPA.replace_all(&q_masked, "[REDACTED_UPI]");
        masked = format!("{before_q}?{q_masked}");
    }
    masked
}

#[cfg(test)]
mod tests {
    use super::{inspect_and_mask, mask_message_pii, mask_url_pii};

    #[test]
    fn masks_tokens_and_paths() {
        let raw = r#"2026-11-28 ERROR auth failed for alice@example.com in C:\Users\Alice\AppData\Local\app.log token=mysecret12345 AKIA1234567890ABCDEF"#;
        let (masked, hits) = inspect_and_mask(raw);
        assert!(hits.len() >= 2);
        assert!(!masked.contains("Alice"));
        assert!(!masked.contains("alice@example.com"));
        assert!(!masked.contains("mysecret12345"));
        assert!(!masked.contains("AKIA1234567890ABCDEF"));
    }

    #[test]
    fn masks_whatsapp_pii_without_breaking_urls_or_ips() {
        let raw = "Urgent! Your OTP is 492810. Pay via rahul@okicici or call +91 98765 43210. Verify at https://198.51.100.42/kyc?email=alice@example.com&otp=492810";
        let masked = mask_message_pii(raw);
        assert!(!masked.contains("492810"));
        assert!(!masked.contains("rahul@okicici"));
        assert!(!masked.contains("98765"));
        assert!(!masked.contains("alice@example.com"));
        assert!(masked.contains("https://198.51.100.42/kyc"));

        let url_masked = mask_url_pii("https://paypa1-verify.xyz/login?email=alice@example.com&token=secret123");
        assert!(url_masked.starts_with("https://paypa1-verify.xyz/login?"));
        assert!(!url_masked.contains("alice@example.com"));
        assert!(!url_masked.contains("secret123"));
    }
}
