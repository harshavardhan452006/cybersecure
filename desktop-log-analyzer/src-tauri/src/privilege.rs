use crate::discovery::{collect_entries_from_files, query_windows_event_channels};
use crate::models::LogEntry;
use std::path::PathBuf;
use walkdir::WalkDir;

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Security::{
            AllocateAndInitializeSid, CheckTokenMembership, FreeSid, PSID,
            SECURITY_NT_AUTHORITY,
        };
        const SECURITY_BUILTIN_DOMAIN_RID: u32 = 0x00000020;
        const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x00000220;

        let mut admin_sid: PSID = std::ptr::null_mut();
        let alloc_ok = AllocateAndInitializeSid(
            &SECURITY_NT_AUTHORITY,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut admin_sid,
        );
        if alloc_ok == 0 || admin_sid.is_null() {
            return false;
        }
        let mut is_member: i32 = 0;
        let check_ok = CheckTokenMembership(std::ptr::null_mut(), admin_sid, &mut is_member);
        FreeSid(admin_sid);
        check_ok != 0 && is_member != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Handles headless CLI subcommands (`--collect-protected <out_json>` or `--self-test <out_json>`)
/// before initializing the GUI window.
pub fn handle_elevated_cli_if_present() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();

    if let Some(idx) = args.iter().position(|a| a == "--self-test") {
        let Some(out_path) = args.get(idx + 1) else {
            return Some(2);
        };
        return Some(run_exe_self_test(out_path));
    }

    let idx = args.iter().position(|a| a == "--collect-protected")?;
    let Some(out_path) = args.get(idx + 1) else {
        return Some(2);
    };

    let mut entries: Vec<LogEntry> = query_windows_event_channels(true, 400);
    // Also check protected ProgramData log files inaccessible to standard users
    if let Some(pd) = std::env::var_os("PROGRAMDATA") {
        let pd_path = PathBuf::from(pd);
        let mut files = Vec::new();
        for entry in WalkDir::new(&pd_path)
            .max_depth(3)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                let p = entry.path().to_path_buf();
                if crate::discovery::is_supported_log_file(&p) {
                    files.push(p);
                    if files.len() >= 45 {
                        break;
                    }
                }
            }
        }
        let mut pd_entries = collect_entries_from_files(&files, 600, None);
        entries.append(&mut pd_entries);
    }

    match serde_json::to_string(&entries) {
        Ok(json) => {
            if std::fs::write(out_path, json).is_ok() {
                Some(0)
            } else {
                Some(3)
            }
        }
        Err(_) => Some(4),
    }
}

fn run_exe_self_test(out_path: &str) -> i32 {
    let start = std::time::Instant::now();
    let elevated = is_elevated();
    let (sources, files) = crate::discovery::discover_sources(elevated);
    let mut entries = collect_entries_from_files(&files, 2500, None);
    let mut evtx_entries = query_windows_event_channels(elevated, 350);
    entries.append(&mut evtx_entries);
    entries.extend(crate::artifacts::collect_automatic_entries());
    entries.sort_by(|a, b| b.timestamp_epoch_ms.cmp(&a.timestamp_epoch_ms));

    let run_id = format!("SELFTEST-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    let analysis = crate::analyzer::analyze_entries(&run_id, &entries);
    let capped = crate::cap_entries_preserving_evidence(entries, &analysis.findings, 4000);

    let ggufs = crate::local_ai::scan_local_gguf_models();
    let report = serde_json::json!({
        "isElevated": elevated,
        "durationMs": start.elapsed().as_millis(),
        "sourcesCount": sources.len(),
        "eventChannels": sources.iter().filter(|s| s.category == "windows_event").collect::<Vec<_>>(),
        "appSourcesSample": sources.iter().filter(|s| s.category != "windows_event").take(12).collect::<Vec<_>>(),
        "entriesReturned": capped.len(),
        "findingsCount": analysis.findings.len(),
        "dangerousCount": analysis.dangerous_count,
        "suspiciousCount": analysis.suspicious_count,
        "overallScore": analysis.overall_score,
        "grade": analysis.grade,
        "findings": analysis.findings,
        "correlations": analysis.correlations,
        "discoveredGgufs": ggufs,
        "sampleFormattedEvtx": capped.iter().filter(|e| e.source_kind == "evtx").take(5).map(|e| {
            serde_json::json!({
                "channel": e.source_path,
                "eventId": e.event_id,
                "level": e.level,
                "message": e.masked_message,
            })
        }).collect::<Vec<_>>(),
    });

    match serde_json::to_string_pretty(&report) {
        Ok(json) => {
            if std::fs::write(out_path, json).is_ok() {
                0
            } else {
                3
            }
        }
        _ => 3,
    }
}

pub fn extract_cli_analyze_target() -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(idx) = args.iter().position(|a| a == "--analyze") {
        return args.get(idx + 1).cloned();
    }
    // Also support direct path drop onto .exe icon
    args.get(1)
        .filter(|a| !a.starts_with("--") && PathBuf::from(a).exists())
        .cloned()
}

pub fn started_minimized() -> bool {
    std::env::args().any(|a| a == "--minimized")
}

/// Spawns an elevated helper process via UAC (`ShellExecuteExW` "runas") while keeping
/// the main UI unprivileged so Explorer drag-and-drop continues working seamlessly.
#[cfg(windows)]
pub fn collect_protected_logs_via_uac() -> Result<Vec<LogEntry>, String> {
    if is_elevated() {
        return Ok(query_windows_event_channels(true, 400));
    }

    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|e| format!("Cannot locate current .exe: {e}"))?;
    let temp_file = std::env::temp_dir().join(format!(
        "cs_protected_{}_{}.json",
        std::process::id(),
        chrono::Utc::now().timestamp_millis()
    ));

    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params = format!("--collect-protected \"{}\"", temp_file.to_string_lossy());
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = file_w.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = SW_HIDE;

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched == 0 || sei.hProcess.is_null() {
        let _ = std::fs::remove_file(&temp_file);
        return Err("UAC elevation was cancelled or denied by user.".to_string());
    }

    let wait_res = unsafe { WaitForSingleObject(sei.hProcess, 60_000) };
    let mut exit_code: u32 = 1;
    unsafe {
        GetExitCodeProcess(sei.hProcess, &mut exit_code);
        CloseHandle(sei.hProcess);
    }

    if wait_res != WAIT_OBJECT_0 || exit_code != 0 {
        let _ = std::fs::remove_file(&temp_file);
        return Err(format!(
            "Elevated collector did not succeed (exit code {exit_code})."
        ));
    }

    let raw = std::fs::read_to_string(&temp_file)
        .map_err(|e| format!("Failed reading protected snapshot: {e}"))?;
    let _ = std::fs::remove_file(&temp_file);

    serde_json::from_str::<Vec<LogEntry>>(&raw)
        .map_err(|e| format!("Failed parsing protected snapshot JSON: {e}"))
}

#[cfg(not(windows))]
pub fn collect_protected_logs_via_uac() -> Result<Vec<LogEntry>, String> {
    Err("UAC elevation is only supported on Windows.".to_string())
}

#[cfg(windows)]
pub fn set_windows_autostart(enabled: bool) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        .encode_utf16()
        .collect();
    let val_name: Vec<u16> = "CyberSecureLogGuard\0".encode_utf16().collect();

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("Failed opening HKCU Run registry key (code {rc})"));
        }

        let res = if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Cannot resolve exe path: {e}"))?;
            let cmd = format!("\"{}\" --minimized", exe.to_string_lossy());
            let cmd_w: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
            let rc2 = RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                cmd_w.as_ptr() as *const u8,
                (cmd_w.len() * 2) as u32,
            );
            if rc2 != 0 {
                Err(format!("Failed setting Run registry value (code {rc2})"))
            } else {
                Ok(())
            }
        } else {
            let _ = RegDeleteValueW(hkey, val_name.as_ptr());
            Ok(())
        };

        RegCloseKey(hkey);
        res
    }
}

#[cfg(not(windows))]
pub fn set_windows_autostart(_enabled: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn set_explorer_context_menu(enabled: bool) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let targets = [
        "Software\\Classes\\Directory\\shell\\CyberSecureLogGuard",
        "Software\\Classes\\*\\shell\\CyberSecureLogGuard",
    ];

    if !enabled {
        unsafe {
            for key in targets {
                let k_w: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, k_w.as_ptr());
            }
        }
        return Ok(());
    }

    let exe = std::env::current_exe().map_err(|e| format!("Cannot resolve exe path: {e}"))?;
    let exe_str = exe.to_string_lossy().to_string();
    let command_str = format!("\"{exe_str}\" --analyze \"%1\"");

    unsafe {
        for key in targets {
            let key_w: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("Failed creating Explorer menu key (code {rc})"));
            }

            let label_w: Vec<u16> = "Analyze Logs with CYBERSECURE AI\0".encode_utf16().collect();
            let _ = RegSetValueExW(
                hkey,
                std::ptr::null(),
                0,
                REG_SZ,
                label_w.as_ptr() as *const u8,
                (label_w.len() * 2) as u32,
            );

            let icon_name: Vec<u16> = "Icon\0".encode_utf16().collect();
            let icon_val: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
            let _ = RegSetValueExW(
                hkey,
                icon_name.as_ptr(),
                0,
                REG_SZ,
                icon_val.as_ptr() as *const u8,
                (icon_val.len() * 2) as u32,
            );
            RegCloseKey(hkey);

            let cmd_key = format!("{key}\\command");
            let cmd_key_w: Vec<u16> = cmd_key.encode_utf16().chain(std::iter::once(0)).collect();
            let mut cmd_hkey: HKEY = std::ptr::null_mut();
            let rc2 = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                cmd_key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut cmd_hkey,
                std::ptr::null_mut(),
            );
            if rc2 != 0 {
                return Err(format!("Failed creating Explorer command key (code {rc2})"));
            }
            let cmd_w: Vec<u16> = command_str.encode_utf16().chain(std::iter::once(0)).collect();
            let _ = RegSetValueExW(
                cmd_hkey,
                std::ptr::null(),
                0,
                REG_SZ,
                cmd_w.as_ptr() as *const u8,
                (cmd_w.len() * 2) as u32,
            );
            RegCloseKey(cmd_hkey);
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn set_explorer_context_menu(_enabled: bool) -> Result<(), String> {
    Ok(())
}
