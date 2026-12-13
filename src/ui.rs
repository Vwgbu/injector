//! Console presentation layer: ANSI true-colour banner, status lines, prompts,
//! and the numbered selection menus used by the reference tool.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::DiscordVariant;

static COLOR: AtomicBool = AtomicBool::new(false);

/// Enable/disable ANSI colour output. The Windows backend turns this on after
/// `ENABLE_VIRTUAL_TERMINAL_PROCESSING` succeeds; other platforms keep it on.
pub fn set_color(on: bool) {
    COLOR.store(on, Ordering::Relaxed);
}

fn color_on() -> bool {
    COLOR.load(Ordering::Relaxed)
}

pub fn rgb(r: u8, g: u8, b: u8) -> String {
    if color_on() {
        format!("\x1b[38;2;{r};{g};{b}m")
    } else {
        String::new()
    }
}

pub fn reset() -> &'static str {
    if color_on() {
        "\x1b[0m"
    } else {
        ""
    }
}

fn dim() -> String {
    if color_on() {
        "\x1b[90m".to_string()
    } else {
        String::new()
    }
}

fn lerp(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t)
        .round()
        .clamp(0.0, 255.0) as u8
}

fn gradient(text: &str, from: (u8, u8, u8), to: (u8, u8, u8)) -> String {
    if !color_on() {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let last = (chars.len().saturating_sub(1)).max(1) as f32;
    let mut out = String::new();
    for (i, c) in chars.iter().enumerate() {
        let t = i as f32 / last;
        out.push_str(&format!(
            "\x1b[38;2;{};{};{}m{}",
            lerp(from.0, to.0, t),
            lerp(from.1, to.1, t),
            lerp(from.2, to.2, t),
            c
        ));
    }
    out.push_str(reset());
    out
}

pub fn banner() {
    println!();
    println!("  {}", gradient("F I N A L", (0, 210, 255), (140, 90, 255)));
    println!(
        "  {}",
        gradient("D E B U G   I N J E C T O R", (0, 210, 255), (140, 90, 255))
    );
    println!();
}

pub fn info(msg: &str) {
    println!("  {}::{} {}", dim(), reset(), msg);
}

pub fn ok(msg: &str) {
    println!("  {}{}{}", rgb(80, 220, 120), msg, reset());
}

pub fn warn(msg: &str) {
    println!("  {}{}{}", rgb(240, 190, 60), msg, reset());
}

pub fn err(msg: &str) {
    println!("  {}{}{}", rgb(240, 70, 70), msg, reset());
}

/// Read one trimmed line. Returns `None` on EOF or empty input.
pub fn prompt(msg: &str) -> Option<String> {
    print!("  {msg}");
    io::stdout().flush().ok();
    let mut s = String::new();
    if io::stdin().read_line(&mut s).ok()? == 0 {
        return None;
    }
    let t = s.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

pub fn select_variant() -> Option<DiscordVariant> {
    println!();
    println!("  Select Discord variant");
    for (i, v) in DiscordVariant::all().iter().enumerate() {
        println!("    {}) {}", i + 1, v.label());
    }
    loop {
        let choice = prompt("Choice (1-3): ")?;
        match choice.trim() {
            "1" => return Some(DiscordVariant::Stable),
            "2" => return Some(DiscordVariant::Ptb),
            "3" => return Some(DiscordVariant::Canary),
            _ => err("Invalid choice."),
        }
    }
}

/// Numbered DLL picker for the "Switch DLL" action and multi-DLL startup.
pub fn select_dll(dlls: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    println!();
    println!("  Select DLL");
    for (i, p) in dlls.iter().enumerate() {
        println!(
            "    {}) {}",
            i + 1,
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string())
        );
    }
    loop {
        let choice = prompt(&format!("Choice (1-{}): ", dlls.len()))?;
        if let Ok(n) = choice.trim().parse::<usize>() {
            if n >= 1 && n <= dlls.len() {
                return Some(dlls[n - 1].clone());
            }
        }
        err("Invalid choice.");
    }
}

pub fn menu() {
    let c = rgb(0, 220, 255);
    let r = reset();
    println!();
    println!("  {c}[R]{r}einject   {c}[S]{r}witch DLL   {c}[K]{r}ill Discord   {c}[Q]{r}uit");
    println!("  {}Press Q at any time to quit.{}", dim(), reset());
}
