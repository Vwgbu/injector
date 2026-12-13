//! Clean-room Rust reimplementation of `Debug Injector.exe`.
//!
//! The reference binary is a 64-bit Windows console tool that injects a
//! user-supplied x64 DLL into Discord's Electron **renderer** process using the
//! classic `CreateRemoteThread` + `LoadLibraryW` technique.
//!
//! The reference PE has **no export table**, so there are no exported symbols
//! to remain ABI-compatible with. Instead the public API below mirrors the
//! internal routines reconstructed from the original image (addresses noted on
//! each item), and the `debug-injector` binary reproduces the console workflow.

pub mod error;
pub mod pe;
pub mod ui;

#[cfg(any(windows, feature = "wincheck"))]
#[path = "platform_windows.rs"]
mod platform;
#[cfg(not(any(windows, feature = "wincheck")))]
#[path = "platform_stub.rs"]
mod platform;

#[cfg(any(windows, feature = "wincheck"))]
#[path = "sys_windows.rs"]
mod sys;

pub use error::{DllError, InjectError};
pub use pe::{inspect, validate_bytes, DllInfo, PeHeader};
pub use platform::*;

/// Discord release channel. The reference binary hard-codes the three Electron
/// host executables (see strings at `0x140048af8`..`0x140048b50`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscordVariant {
    Stable,
    Ptb,
    Canary,
}

impl DiscordVariant {
    /// Executable name used by this channel.
    pub const fn exe_name(self) -> &'static str {
        match self {
            DiscordVariant::Stable => "Discord.exe",
            DiscordVariant::Ptb => "DiscordPTB.exe",
            DiscordVariant::Canary => "DiscordCanary.exe",
        }
    }

    /// Human readable channel label (matches the original UI strings).
    pub const fn label(self) -> &'static str {
        match self {
            DiscordVariant::Stable => "Discord (Stable)",
            DiscordVariant::Ptb => "Discord PTB",
            DiscordVariant::Canary => "Discord Canary",
        }
    }

    pub const fn all() -> [DiscordVariant; 3] {
        [
            DiscordVariant::Stable,
            DiscordVariant::Ptb,
            DiscordVariant::Canary,
        ]
    }
}
