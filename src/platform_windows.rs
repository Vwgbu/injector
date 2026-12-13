//! Windows backend: process discovery, remote PEB command-line reading, the
//! `CreateRemoteThread`/`LoadLibraryW` injector, and the Discord kill/refresh
//! helpers.

use core::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

use crate::sys::*;
use crate::{DiscordVariant, InjectError};

// PEB / RTL_USER_PROCESS_PARAMETERS offsets for x64.
const PEB_PROCESS_PARAMETERS: usize = 0x20;
const RTL_USER_PROCESS_PARAMETERS_COMMAND_LINE: usize = 0x70;

pub const IS_WINDOWS: bool = true;

pub const fn is_supported() -> bool {
    IS_WINDOWS
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn path_wide(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(not(windows))]
fn path_wide(p: &Path) -> Vec<u16> {
    p.to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

// ---------------------------------------------------------------------------
// Single-instance guard (original `CreateMutexW("Global\\DebugInjectorV3_...")`)
// ---------------------------------------------------------------------------

pub struct InstanceGuard {
    handle: HANDLE,
}

impl InstanceGuard {
    /// Returns `None` when another instance already owns the mutex.
    pub fn acquire(name: &str) -> Option<Self> {
        let wide = to_wide(name);
        unsafe {
            let handle = CreateMutexW(null(), 0, wide.as_ptr());
            if handle.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return None;
            }
            Some(InstanceGuard { handle })
        }
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

// ---------------------------------------------------------------------------
// Console / privilege helpers
// ---------------------------------------------------------------------------

/// Enable ANSI escape processing on the console; returns whether it worked.
pub fn enable_virtual_terminal() -> bool {
    unsafe {
        SetConsoleOutputCP(CP_UTF8);
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: DWORD = 0;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

pub fn set_console_title(title: &str) {
    let wide = to_wide(title);
    unsafe {
        SetConsoleTitleW(wide.as_ptr());
    }
}

/// Token-elevation check (original used `OpenProcessToken` +
/// `GetTokenInformation(TokenElevation)`).
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: DWORD = 0;
        let mut returned: DWORD = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevation as *mut DWORD as *mut c_void,
            std::mem::size_of::<DWORD>() as DWORD,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation != 0
    }
}

// ---------------------------------------------------------------------------
// Process enumeration
// ---------------------------------------------------------------------------

fn snapshot() -> Vec<(DWORD, String)> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as DWORD;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(MAX_PATH);
                out.push((
                    entry.th32ProcessID,
                    String::from_utf16_lossy(&entry.szExeFile[..end]),
                ));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

/// Full image path for a PID, or `None` if it cannot be queried.
pub fn process_image_name(pid: DWORD) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as DWORD;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        }
    }
}

/// Whether a PID is still alive (`GetExitCodeProcess == STILL_ACTIVE`).
pub fn process_alive(pid: DWORD) -> bool {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code: DWORD = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok != 0 && code == STILL_ACTIVE
    }
}

/// Working-set size, used by the original status display.
pub fn process_memory_bytes(pid: DWORD) -> Option<usize> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as DWORD;
        let ok = K32GetProcessMemoryInfo(handle, &mut counters, counters.cb);
        CloseHandle(handle);
        if ok != 0 {
            Some(counters.WorkingSetSize)
        } else {
            None
        }
    }
}

/// Read a remote process command line by walking
/// `PEB -> ProcessParameters -> CommandLine` (the technique behind the
/// `NtQueryInformationProcess` + `ReadProcessMemory` imports in the original).
pub fn read_command_line(pid: DWORD) -> Option<String> {
    unsafe {
        let mut handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle.is_null() {
            handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        }
        if handle.is_null() {
            return None;
        }
        let result = read_command_line_handle(handle);
        CloseHandle(handle);
        result
    }
}

unsafe fn read_command_line_handle(handle: HANDLE) -> Option<String> {
    // PROCESS_BASIC_INFORMATION (x64): 6 machine words, PebBaseAddress at [1].
    let mut pbi = [0usize; 6];
    let mut returned: u32 = 0;
    let status = NtQueryInformationProcess(
        handle,
        0, // ProcessBasicInformation
        pbi.as_mut_ptr() as *mut c_void,
        std::mem::size_of_val(&pbi) as u32,
        &mut returned,
    );
    if status < 0 {
        return None;
    }
    let peb = pbi[1] as *const u8;
    if peb.is_null() {
        return None;
    }

    let mut read = 0usize;
    let mut params: usize = 0;
    if ReadProcessMemory(
        handle,
        peb.add(PEB_PROCESS_PARAMETERS) as *const c_void,
        &mut params as *mut usize as *mut c_void,
        std::mem::size_of::<usize>(),
        &mut read,
    ) == 0
        || params == 0
    {
        return None;
    }

    // UNICODE_STRING { Length: u16, MaximumLength: u16, pad: u32, Buffer: *mut u16 }
    let mut us = [0u8; 16];
    if ReadProcessMemory(
        handle,
        (params as *const u8).add(RTL_USER_PROCESS_PARAMETERS_COMMAND_LINE) as *const c_void,
        us.as_mut_ptr() as *mut c_void,
        us.len(),
        &mut read,
    ) == 0
    {
        return None;
    }

    let len = u16::from_le_bytes([us[0], us[1]]) as usize;
    let buffer = usize::from_le_bytes(us[8..16].try_into().ok()?);
    if len == 0 || len > 0x8000 || len % 2 != 0 || buffer == 0 {
        return None;
    }

    let mut wide = vec![0u16; len / 2];
    if ReadProcessMemory(
        handle,
        buffer as *const c_void,
        wide.as_mut_ptr() as *mut c_void,
        len,
        &mut read,
    ) == 0
    {
        return None;
    }
    Some(String::from_utf16_lossy(&wide))
}

/// Find the renderer PID for a Discord channel.
pub fn find_renderer(variant: DiscordVariant) -> Option<DWORD> {
    let me = unsafe { GetCurrentProcessId() };
    for (pid, name) in snapshot() {
        if pid == me || pid <= 4 || !name.eq_ignore_ascii_case(variant.exe_name()) {
            continue;
        }
        if let Some(cmd) = read_command_line(pid) {
            if cmd.contains("--type=renderer") {
                return Some(pid);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Injection (original core routine @ 0x140007170)
// ---------------------------------------------------------------------------

/// Inject `dll` into `pid`, returning the remote `HMODULE` value.
pub fn inject(pid: DWORD, dll: &Path, timeout_ms: u32) -> Result<usize, InjectError> {
    unsafe {
        let handle = OpenProcess(INJECT_ACCESS, 0, pid);
        if handle.is_null() {
            return Err(InjectError::OpenProcess(GetLastError()));
        }
        let result = inject_into(handle, dll, timeout_ms);
        CloseHandle(handle);
        result
    }
}

unsafe fn inject_into(handle: HANDLE, dll: &Path, timeout_ms: u32) -> Result<usize, InjectError> {
    let mut wow64: BOOL = 0;
    if IsWow64Process(handle, &mut wow64) != 0 && wow64 != 0 {
        return Err(InjectError::Wow64);
    }

    let wide = path_wide(dll);
    let bytes = wide.len() * std::mem::size_of::<u16>();

    let remote = VirtualAllocEx(
        handle,
        null(),
        bytes,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE,
    );
    if remote.is_null() {
        return Err(InjectError::Alloc(GetLastError()));
    }

    let mut written = 0usize;
    if WriteProcessMemory(
        handle,
        remote as *const c_void,
        wide.as_ptr() as *const c_void,
        bytes,
        &mut written,
    ) == 0
    {
        let code = GetLastError();
        VirtualFreeEx(handle, remote, 0, MEM_RELEASE);
        return Err(InjectError::Write(code));
    }

    let kernel32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
    if kernel32.is_null() {
        VirtualFreeEx(handle, remote, 0, MEM_RELEASE);
        return Err(InjectError::Resolve);
    }
    let load_library = GetProcAddress(kernel32, b"LoadLibraryW\0".as_ptr());
    if load_library.is_null() {
        VirtualFreeEx(handle, remote, 0, MEM_RELEASE);
        return Err(InjectError::Resolve);
    }

    let start: unsafe extern "system" fn(*mut c_void) -> DWORD = std::mem::transmute::<
        FARPROC,
        unsafe extern "system" fn(*mut c_void) -> DWORD,
    >(load_library);

    let mut thread_id: DWORD = 0;
    let thread = CreateRemoteThread(handle, null(), 0, Some(start), remote, 0, &mut thread_id);
    if thread.is_null() {
        let code = GetLastError();
        VirtualFreeEx(handle, remote, 0, MEM_RELEASE);
        return Err(InjectError::CreateThread(code));
    }

    let wait = WaitForSingleObject(thread, timeout_ms);
    let mut exit_code: DWORD = 0;
    let got_code = GetExitCodeThread(thread, &mut exit_code);

    CloseHandle(thread);
    VirtualFreeEx(handle, remote, 0, MEM_RELEASE);

    if wait == WAIT_TIMEOUT {
        return Err(InjectError::Timeout);
    }
    if got_code == 0 {
        return Err(InjectError::ThreadExit(GetLastError()));
    }
    if exit_code == 0 {
        return Err(InjectError::RemoteLoadFailed);
    }
    Ok(exit_code as usize)
}

// ---------------------------------------------------------------------------
// Discord kill / refresh
// ---------------------------------------------------------------------------

struct EnumCtx {
    pids: Vec<DWORD>,
    windows: Vec<isize>,
}

unsafe extern "system" fn collect_windows(hwnd: isize, lparam: isize) -> BOOL {
    let ctx = &mut *(lparam as *mut EnumCtx);
    let mut pid: DWORD = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if ctx.pids.contains(&pid) {
        ctx.windows.push(hwnd);
    }
    1
}

unsafe extern "system" fn collect_visible(hwnd: isize, lparam: isize) -> BOOL {
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    collect_windows(hwnd, lparam)
}

fn pids_for(variant: DiscordVariant) -> Vec<DWORD> {
    snapshot()
        .into_iter()
        .filter(|(_, name)| name.eq_ignore_ascii_case(variant.exe_name()))
        .map(|(pid, _)| pid)
        .collect()
}

/// Ask every Discord window to close, then terminate any survivors. Returns
/// the number of matching processes found.
pub fn kill_discord(variant: DiscordVariant) -> usize {
    let pids = pids_for(variant);
    if pids.is_empty() {
        return 0;
    }
    unsafe {
        let mut ctx = EnumCtx {
            pids: pids.clone(),
            windows: Vec::new(),
        };
        EnumWindows(Some(collect_windows), &mut ctx as *mut EnumCtx as isize);
        for hwnd in &ctx.windows {
            PostMessageW(*hwnd, WM_CLOSE, 0, 0);
        }
        for pid in &pids {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, *pid);
            if !handle.is_null() {
                TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }
    pids.len()
}

unsafe fn window_class(hwnd: isize) -> String {
    let mut buf = [0u16; 256];
    let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if n <= 0 {
        String::new()
    } else {
        String::from_utf16_lossy(&buf[..n as usize])
    }
}

unsafe fn send_ctrl_r(hwnd: isize) -> bool {
    let key = |vk: u16, up: bool| INPUT {
        r#type: INPUT_KEYBOARD,
        u: INPUTUNION {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: if up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let events = [
        key(VK_CONTROL, false),
        key(VK_R, false),
        key(VK_R, true),
        key(VK_CONTROL, true),
    ];
    let sent = SendInput(
        events.len() as DWORD,
        events.as_ptr(),
        std::mem::size_of::<INPUT>() as i32,
    );
    if sent == events.len() as DWORD {
        return true;
    }
    // Fallback for sessions where SendInput is blocked (e.g. no input desktop).
    PostMessageW(hwnd, 0x0100, VK_CONTROL as usize, 0);
    PostMessageW(hwnd, 0x0100, VK_R as usize, 0);
    PostMessageW(hwnd, 0x0101, VK_R as usize, 0);
    PostMessageW(hwnd, 0x0101, VK_CONTROL as usize, 0);
    true
}

/// Focus Discord's main window and press Ctrl+R so Electron recreates the
/// renderer (original "Triggering Discord refresh (Ctrl+R)..." path).
pub fn refresh_discord(variant: DiscordVariant) -> bool {
    let pids = pids_for(variant);
    if pids.is_empty() {
        return false;
    }
    unsafe {
        let mut ctx = EnumCtx {
            pids,
            windows: Vec::new(),
        };
        EnumWindows(Some(collect_visible), &mut ctx as *mut EnumCtx as isize);
        if ctx.windows.is_empty() {
            return false;
        }
        let target = ctx
            .windows
            .iter()
            .copied()
            .find(|hwnd| window_class(*hwnd).contains("Chrome_WidgetWin"))
            .unwrap_or(ctx.windows[0]);

        if IsIconic(target) != 0 {
            ShowWindow(target, SW_RESTORE);
        }
        SetForegroundWindow(target);
        send_ctrl_r(target)
    }
}
