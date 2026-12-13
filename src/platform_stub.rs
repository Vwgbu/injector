//! Non-Windows fallback.
//!
//! Lets the crate type-check and unit-test on any host. All process and
//! injection operations report `Unsupported` (or a neutral default) so nothing
//! silently pretends to have worked.

use std::path::Path;

use crate::{DiscordVariant, InjectError};

pub const IS_WINDOWS: bool = false;

pub struct InstanceGuard;

impl InstanceGuard {
    pub fn acquire(_name: &str) -> Option<Self> {
        Some(InstanceGuard)
    }
}

pub fn is_supported() -> bool {
    IS_WINDOWS
}

pub fn enable_virtual_terminal() -> bool {
    true
}

pub fn set_console_title(_title: &str) {}

pub fn is_elevated() -> bool {
    false
}

pub fn process_image_name(_pid: u32) -> Option<String> {
    None
}

pub fn process_alive(_pid: u32) -> bool {
    false
}

pub fn process_memory_bytes(_pid: u32) -> Option<usize> {
    None
}

pub fn read_command_line(_pid: u32) -> Option<String> {
    None
}

pub fn find_renderer(_variant: DiscordVariant) -> Option<u32> {
    None
}

pub fn inject(_pid: u32, _dll: &Path, _timeout_ms: u32) -> Result<usize, InjectError> {
    Err(InjectError::Unsupported)
}

pub fn kill_discord(_variant: DiscordVariant) -> usize {
    0
}

pub fn refresh_discord(_variant: DiscordVariant) -> bool {
    false
}
