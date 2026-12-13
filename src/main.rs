//! Console front-end mirroring the original `Debug Injector.exe` workflow:
//! single-instance guard, admin warning, DLL discovery/validation/preview,
//! Discord variant selection, renderer polling, injection, and the
//! `[R]einject / [S]witch DLL / [K]ill Discord / [Q]uit` control loop.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use debug_injector::pe::ensure_injectable;
use debug_injector::{
    enable_virtual_terminal, find_renderer, inject, inspect, is_elevated, is_supported,
    kill_discord, process_alive, process_memory_bytes, refresh_discord, set_console_title, ui,
    DiscordVariant, DllError, DllInfo, InstanceGuard,
};

const MUTEX_NAME: &str = "Global\\DebugInjectorV3_SingleInstance";
const INJECT_TIMEOUT_MS: u32 = 10_000;

enum Command {
    Reinject,
    Switch,
    Kill,
    Quit,
    Unknown,
}

/// Outcome of DLL resolution, so the caller can print the right message.
enum DllChoice {
    Selected(PathBuf),
    Invalid,
    None,
}

fn main() {
    ui::set_color(enable_virtual_terminal());
    set_console_title("Debug Injector");
    ui::banner();

    let _guard = match InstanceGuard::acquire(MUTEX_NAME) {
        Some(guard) => guard,
        None => {
            ui::err("Another Debug Injector is already running.");
            ui::info("Close it first to avoid two injectors fighting over the same renderer.");
            return;
        }
    };

    if !is_elevated() {
        ui::warn("Not running as administrator.");
        ui::info("Injection can sometimes fail without it.");
        match ui::prompt("Continue anyway? (y/N): ") {
            Some(answer) if answer.eq_ignore_ascii_case("y") => {}
            _ => {
                println!("Aborted by user.");
                return;
            }
        }
    }

    if !is_supported() {
        ui::err("Non-Windows host: discovery and injection are unavailable in this build.");
        ui::info("DLL validation and the UI still work so the logic can be exercised.");
    }

    let mut dll = match resolve_dll() {
        DllChoice::Selected(path) => path,
        DllChoice::Invalid => return,
        DllChoice::None => {
            ui::err("No .dll found next to the injector.");
            ui::info("Place your DLL in the same folder, or drag one onto the .exe, and rerun.");
            return;
        }
    };

    let variant = match ui::select_variant() {
        Some(v) => v,
        None => {
            println!("Aborted by user.");
            return;
        }
    };

    ui::info(&format!("Target: {}", variant.label()));
    ui::menu();

    let (tx, rx) = mpsc::channel::<Command>();
    thread::spawn(move || input_loop(tx));

    run(variant, &mut dll, &rx);
}

// ---------------------------------------------------------------------------
// DLL discovery / validation
// ---------------------------------------------------------------------------

fn resolve_dll() -> DllChoice {
    if let Some(arg) = std::env::args_os().nth(1) {
        let path = PathBuf::from(arg);
        if path.is_file() {
            return validate_dll(&path);
        }
        ui::warn(&format!(
            "Argument path not found, falling back to folder scan: {}",
            path.display()
        ));
    }

    let dir = exe_dir();
    ui::info(&format!("Injector dir: {}", dir.display()));

    let dlls = scan_dlls(&dir);
    match dlls.len() {
        0 => DllChoice::None,
        1 => validate_dll(&dlls[0]),
        _ => match ui::select_dll(&dlls) {
            Some(picked) => validate_dll(&picked),
            None => DllChoice::None,
        },
    }
}

fn choose_dll_interactive() -> DllChoice {
    let dlls = scan_dlls(&exe_dir());
    match dlls.len() {
        0 => DllChoice::None,
        1 => validate_dll(&dlls[0]),
        _ => match ui::select_dll(&dlls) {
            Some(picked) => validate_dll(&picked),
            None => DllChoice::None,
        },
    }
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn scan_dlls(dir: &Path) -> Vec<PathBuf> {
    let mut dlls: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .map(|ext| ext.eq_ignore_ascii_case("dll"))
                            .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    dlls.sort();
    dlls
}

fn validate_dll(path: &Path) -> DllChoice {
    match inspect(path) {
        Ok(info) => {
            if let Err(e) = ensure_injectable(info.header) {
                ui::err("Provided DLL is not a valid x64 PE DLL.");
                ui::err(&e.to_string());
                if matches!(e, DllError::NotX64(_)) {
                    ui::err("DLL is not x64 -- target Discord renderers are x64.");
                }
                return DllChoice::Invalid;
            }
            print_preview(&info);
            DllChoice::Selected(path.to_path_buf())
        }
        Err(e) => {
            ui::err("DLL validation failed -- cannot continue.");
            ui::err(&e.to_string());
            DllChoice::Invalid
        }
    }
}

fn print_preview(info: &DllInfo) {
    println!();
    ui::info("DLL Integrity Preview");
    println!("    File         {}", info.path.display());
    println!("    Architecture x64 (0x{:04X})", info.machine());
    println!("    Size         {}", human_size(info.size));
    if let Some(modified) = info.modified {
        println!("    Modified     {}", format_time(modified));
    }
    println!();
}

// ---------------------------------------------------------------------------
// Control loop
// ---------------------------------------------------------------------------

fn input_loop(tx: mpsc::Sender<Command>) {
    loop {
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let cmd = match line.trim().chars().next().map(|c| c.to_ascii_lowercase()) {
            Some('r') => Command::Reinject,
            Some('s') => Command::Switch,
            Some('k') => Command::Kill,
            Some('q') => Command::Quit,
            _ => Command::Unknown,
        };
        if tx.send(cmd).is_err() {
            break;
        }
    }
}

fn run(variant: DiscordVariant, dll: &mut PathBuf, rx: &Receiver<Command>) {
    let mut current: Option<u32> = None;
    let mut pending_reinject = false;

    loop {
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                Command::Quit => {
                    println!();
                    println!("Quit requested.");
                    return;
                }
                Command::Kill => {
                    println!();
                    ui::warn("Killing Discord...");
                    let count = kill_discord(variant);
                    if count == 0 {
                        ui::info("No Discord processes found to close.");
                    } else {
                        println!("Closed {count} process(es).");
                        println!(
                            "{} fully closed. Waiting for it to launch again...",
                            variant.label()
                        );
                    }
                    current = None;
                    pending_reinject = false;
                }
                Command::Switch => {
                    println!();
                    ui::warn("Switching DLL...");
                    match choose_dll_interactive() {
                        DllChoice::Selected(path) => {
                            *dll = path;
                            ui::warn("Triggering Discord refresh (Ctrl+R)...");
                            if refresh_discord(variant) {
                                ui::info("Refresh sent -- waiting for fresh renderer.");
                            } else {
                                ui::info("Could not locate Discord main window to refresh.");
                                ui::info("Falling back: focus Discord and press Ctrl+R manually.");
                            }
                            current = None;
                            pending_reinject = false;
                        }
                        DllChoice::Invalid => {}
                        DllChoice::None => ui::info("No DLLs found to switch to."),
                    }
                }
                Command::Reinject => pending_reinject = true,
                Command::Unknown => {}
            }
        }

        if let Some(pid) = current {
            if process_alive(pid) {
                if pending_reinject {
                    pending_reinject = false;
                    do_inject(pid, dll);
                }
                thread::sleep(Duration::from_millis(400));
                continue;
            }
            println!();
            ui::warn("Renderer terminated -- watching for relaunch...");
            current = None;
        }

        if let Some(pid) = find_renderer(variant) {
            println!();
            ui::ok(&format!("Renderer ready -- PID {pid}"));
            do_inject(pid, dll);
            current = Some(pid);
        }

        thread::sleep(Duration::from_millis(700));
    }
}

fn do_inject(pid: u32, dll: &Path) {
    println!("Injecting...");
    match inject(pid, dll, INJECT_TIMEOUT_MS) {
        Ok(module) => {
            ui::ok(&format!("Injected -> 0x{module:X} into PID {pid}"));
            if let Some(bytes) = process_memory_bytes(pid) {
                ui::info(&format!(
                    "Renderer working set: {}",
                    human_size(bytes as u64)
                ));
            }
        }
        Err(e) => {
            ui::err(&format!("Injection failed: {e}"));
            ui::info(
                "Injection failed. Common causes: missing dependencies, wrong arch, no admin.",
            );
            ui::info("Will retry on next renderer launch.");
        }
    }
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

fn human_size(n: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let value = n as f64;
    if value >= MB {
        format!("{:.2} MB", value / MB)
    } else if value >= KB {
        format!("{:.2} KB", value / KB)
    } else {
        format!("{n} B")
    }
}

fn format_time(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's `civil_from_days` (public-domain date algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(2048), "2.00 KB");
        assert_eq!(human_size(3 * 1024 * 1024), "3.00 MB");
    }

    #[test]
    fn formats_epoch() {
        assert_eq!(format_time(UNIX_EPOCH), "1970-01-01 00:00:00");
    }

    #[test]
    fn civil_roundtrip_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1)); // 2024-01-01
    }
}
