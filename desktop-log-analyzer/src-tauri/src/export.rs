use crate::models::{LogEntry, ScanResponse, Verdict};
use std::path::Path;

pub fn export_report_to_file(
    scan: &ScanResponse,
    format: &str,
    mask_pii: bool,
    out_path: &Path,
) -> Result<(), String> {
    let content = match format {
        "json" => render_json(scan, mask_pii)?,
        "csv" => render_csv(scan, mask_pii),
        "html" => render_html(scan, mask_pii),
        other => return Err(format!("Unsupported export format: {other}")),
    };

    std::fs::write(out_path, content).map_err(|e| format!("Failed writing export file: {e}"))
}

fn render_json(scan: &ScanResponse, mask_pii: bool) -> Result<String, String> {
    if !mask_pii {
        return serde_json::to_string_pretty(scan)
            .map_err(|e| format!("JSON serialization error: {e}"));
    }

    let mut cloned = scan.clone();
    for e in &mut cloned.entries {
        e.message = e.masked_message.clone();
        e.raw_preview = e.masked_message.clone();
    }
    serde_json::to_string_pretty(&cloned).map_err(|e| format!("JSON serialization error: {e}"))
}

fn csv_escape(val: &str) -> String {
    let needs_quote =
        val.contains(',') || val.contains('"') || val.contains('\n') || val.contains('\r');
    if !needs_quote {
        return val.to_string();
    }
    format!("\"{}\"", val.replace('"', "\"\""))
}

fn render_csv(scan: &ScanResponse, mask_pii: bool) -> String {
    let mut out = String::from(
        "Section,ID,Timestamp,App,Category,Verdict_Or_Level,RiskScore,Title_Or_Message,Details\n",
    );
    for f in &scan.findings {
        out.push_str(&format!(
            "Finding,{},{},{},{},{:?},{},{},{}\n",
            csv_escape(&f.id),
            csv_escape(&f.last_seen),
            csv_escape(&f.source_app),
            csv_escape(&f.category),
            f.verdict,
            f.risk_score,
            csv_escape(&f.title),
            csv_escape(&f.what_we_found),
        ));
    }
    for e in scan.entries.iter().take(5000) {
        let msg = if mask_pii {
            &e.masked_message
        } else {
            &e.message
        };
        out.push_str(&format!(
            "LogEntry,{},{},{},{},{},,{},{}\n",
            csv_escape(&e.id),
            csv_escape(&e.timestamp),
            csv_escape(&e.source_app),
            csv_escape(&e.source_kind),
            csv_escape(e.level.as_str()),
            csv_escape(msg),
            csv_escape(&e.source_path),
        ));
    }
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_html(scan: &ScanResponse, mask_pii: bool) -> String {
    let finding_cards: String = if scan.findings.is_empty() {
        "<p class=\"empty\">No security threats, crash faults, or error spikes were flagged in this scan.</p>".to_string()
    } else {
        scan.findings
            .iter()
            .map(|f| {
                let badge_cls = match f.verdict {
                    Verdict::Dangerous => "badge-danger",
                    Verdict::Suspicious => "badge-warn",
                    Verdict::Safe => "badge-safe",
                };
                let steps: String = f
                    .next_steps
                    .iter()
                    .map(|s| format!("<li>{}</li>", html_escape(s)))
                    .collect();
                let ai_block = f
                    .ai_explanation
                    .as_ref()
                    .map(|ai| {
                        format!(
                            "<div class=\"ai-box\"><strong>Local AI Explanation:</strong> {}</div>",
                            html_escape(ai)
                        )
                    })
                    .unwrap_or_default();
                format!(
                    r#"<div class="card">
                        <div class="card-head">
                            <div>
                                <span class="badge {badge_cls}">{:?} · Risk {}/100</span>
                                <h3>{}</h3>
                                <div class="meta">App: {} · Category: {} · Occurrences: {} · Last seen: {}</div>
                            </div>
                        </div>
                        <p><strong>What we found:</strong> {}</p>
                        <p><strong>Why this matters:</strong> {}</p>
                        {}
                        <p><strong>What to do next:</strong></p>
                        <ol>{}</ol>
                    </div>"#,
                    f.verdict,
                    f.risk_score,
                    html_escape(&f.title),
                    html_escape(&f.source_app),
                    html_escape(&f.category),
                    f.occurrence_count,
                    html_escape(&f.last_seen),
                    html_escape(&f.what_we_found),
                    html_escape(&f.why_it_matters),
                    ai_block,
                    steps
                )
            })
            .collect()
    };

    let sample_rows: String = scan
        .entries
        .iter()
        .filter(|e| e.level.is_problem() || e.level == crate::models::LogLevel::Warning)
        .take(150)
        .map(|e: &LogEntry| {
            let msg = if mask_pii {
                &e.masked_message
            } else {
                &e.message
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                html_escape(&e.timestamp),
                html_escape(&e.source_app),
                html_escape(e.level.as_str()),
                html_escape(msg)
            )
        })
        .collect();

    let s = &scan.summary;
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CYBERSECURE AI — Desktop Log Incident Report ({})</title>
<style>
  body {{ font-family: "Segoe UI", system-ui, sans-serif; color: #171412; background: #faf8f6; margin: 0; padding: 32px; line-height: 1.55; }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  header {{ border-bottom: 2px solid #E84A1A; padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 22px; }}
  .sub {{ color: #57534e; font-size: 13px; margin-top: 6px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ background: #fff; border: 1px solid #e7e5e4; border-radius: 8px; padding: 14px; }}
  .kpi-num {{ font-size: 22px; font-weight: 700; color: #171412; }}
  .kpi-lbl {{ font-size: 12px; color: #57534e; }}
  .card {{ background: #fff; border: 1px solid #e7e5e4; border-radius: 8px; padding: 16px; margin-bottom: 14px; page-break-inside: avoid; }}
  .card h3 {{ margin: 8px 0 4px; font-size: 16px; }}
  .meta {{ font-size: 12px; color: #57534e; margin-bottom: 10px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge-danger {{ background: #fee2e2; color: #b91c1c; }}
  .badge-warn {{ background: #fef3c7; color: #b45309; }}
  .badge-safe {{ background: #d1fae5; color: #047857; }}
  .ai-box {{ background: #fff7ed; border-left: 3px solid #E84A1A; padding: 10px 12px; margin: 10px 0; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; background: #fff; }}
  th, td {{ border: 1px solid #e7e5e4; padding: 7px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f5f3f0; }}
  code {{ font-family: Consolas, monospace; font-size: 11px; word-break: break-word; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .no-print {{ display: none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>CYBERSECURE AI — Desktop Log Analysis Report</h1>
    <div class="sub">Run ID: {} · Generated: {} · Scope: {} · PII Masking: {}</div>
  </header>
  <div class="kpis">
    <div class="kpi"><div class="kpi-num">{}/100 ({})</div><div class="kpi-lbl">Log Hygiene Score</div></div>
    <div class="kpi"><div class="kpi-num">{}</div><div class="kpi-lbl">Dangerous Findings</div></div>
    <div class="kpi"><div class="kpi-num">{}</div><div class="kpi-lbl">Suspicious Findings</div></div>
    <div class="kpi"><div class="kpi-num">{}</div><div class="kpi-lbl">Entries Analyzed</div></div>
  </div>
  <h2>Diagnostic &amp; Security Findings ({})</h2>
  {}
  <h2>Sample Warning &amp; Error Log Entries (up to 150)</h2>
  <table>
    <thead><tr><th>Timestamp</th><th>App / Channel</th><th>Level</th><th>Message</th></tr></thead>
    <tbody>{}</tbody>
  </table>
  <p class="sub" style="margin-top:20px;">Generated 100% locally on your Windows device. Press Ctrl+P to save as PDF.</p>
</div>
</body>
</html>"#,
        html_escape(&s.run_id),
        html_escape(&s.run_id),
        html_escape(&s.created_at),
        html_escape(&s.scope_label),
        if mask_pii { "Enabled" } else { "Disabled" },
        s.overall_score,
        html_escape(&s.grade),
        s.dangerous_count,
        s.suspicious_count,
        s.entries_parsed,
        scan.findings.len(),
        finding_cards,
        sample_rows
    )
}
