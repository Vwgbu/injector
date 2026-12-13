use std::fmt;

/// Errors produced by [`crate::inspect`].
///
/// Messages intentionally match the original binary's "DLL Integrity Preview"
/// diagnostics so operators see the same explanations.
#[derive(Debug)]
pub enum DllError {
    Io(std::io::Error),
    TooShort,
    BadDosSignature,
    BadNtSignature,
    BadFileHeader,
    NotDll,
    NotX64(u16),
}

impl fmt::Display for DllError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DllError::Io(e) => write!(f, "cannot open file ({e})"),
            DllError::TooShort => write!(f, "read DOS header failed"),
            DllError::BadDosSignature => write!(f, "not a PE file (bad DOS signature)"),
            DllError::BadNtSignature => write!(f, "not a PE file (bad NT signature)"),
            DllError::BadFileHeader => write!(f, "read file header failed"),
            DllError::NotDll => write!(f, "PE is not flagged as a DLL"),
            DllError::NotX64(machine) => {
                write!(f, "machine=0x{machine:04X} (not x64)")
            }
        }
    }
}

impl std::error::Error for DllError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DllError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for DllError {
    fn from(e: std::io::Error) -> Self {
        DllError::Io(e)
    }
}

/// Errors produced by [`crate::platform::inject`].
///
/// Each variant carries the Win32 status that caused it where applicable, and
/// the display strings are the ones used by the original console output.
#[derive(Debug)]
pub enum InjectError {
    OpenProcess(u32),
    Wow64,
    Alloc(u32),
    Write(u32),
    Resolve,
    CreateThread(u32),
    Timeout,
    ThreadExit(u32),
    RemoteLoadFailed,
    Unsupported,
}

impl fmt::Display for InjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InjectError::OpenProcess(code) => write!(f, "OpenProcess failed ({code})"),
            InjectError::Wow64 => write!(f, "target is 32-bit (WOW64); cannot inject a 64-bit DLL"),
            InjectError::Alloc(code) => write!(f, "VirtualAllocEx failed ({code})"),
            InjectError::Write(code) => write!(f, "WriteProcessMemory failed ({code})"),
            InjectError::Resolve => write!(f, "GetProcAddress(LoadLibraryW) failed"),
            InjectError::CreateThread(code) => {
                write!(f, "CreateRemoteThread failed ({code})")
            }
            InjectError::Timeout => {
                write!(f, "remote thread timed out (target may be frozen)")
            }
            InjectError::ThreadExit(code) => {
                write!(f, "GetExitCodeThread failed ({code})")
            }
            InjectError::RemoteLoadFailed => write!(
                f,
                "LoadLibraryW returned NULL -- missing deps, wrong arch, or DLL refused to load"
            ),
            InjectError::Unsupported => {
                write!(f, "this operation is only available on Windows")
            }
        }
    }
}

impl std::error::Error for InjectError {}
