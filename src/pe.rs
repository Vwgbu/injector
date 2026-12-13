//! Minimal PE header validation, equivalent to the original "DLL Integrity
//! Preview" routine at `0x140004530`.
//!
//! The reference implementation only inspects the DOS header, the NT
//! signature, the COFF machine type, and `IMAGE_FILE_DLL`; it never maps or
//! loads the module. This module is pure Rust and therefore unit-testable on
//! any host.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::error::DllError;

pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_DLL: u16 = 0x2000;

/// Parsed COFF header details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeHeader {
    pub machine: u16,
    pub characteristics: u16,
}

impl PeHeader {
    pub fn is_x64(&self) -> bool {
        self.machine == IMAGE_FILE_MACHINE_AMD64
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & IMAGE_FILE_DLL != 0
    }
}

/// Metadata shown in the console preview panel.
#[derive(Clone, Debug)]
pub struct DllInfo {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub header: PeHeader,
}

impl DllInfo {
    pub fn machine(&self) -> u16 {
        self.header.machine
    }
}

/// Validate an on-disk DLL and collect preview metadata.
pub fn inspect(path: &Path) -> Result<DllInfo, DllError> {
    let meta = std::fs::metadata(path)?;
    let size = meta.len();
    let modified = meta.modified().ok();

    let mut file = File::open(path)?;
    let mut dos = [0u8; 0x40];
    file.read_exact(&mut dos).map_err(|_| DllError::TooShort)?;

    let header = parse_at(&mut file, &dos)?;
    Ok(DllInfo {
        path: path.to_path_buf(),
        size,
        modified,
        header,
    })
}

fn parse_at<R: Read + Seek>(rdr: &mut R, dos: &[u8; 0x40]) -> Result<PeHeader, DllError> {
    if u16::from_le_bytes([dos[0], dos[1]]) != 0x5A4D {
        return Err(DllError::BadDosSignature);
    }

    let e_lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    rdr.seek(SeekFrom::Start(e_lfanew))
        .map_err(|_| DllError::BadFileHeader)?;

    let mut nt = [0u8; 4 + 20];
    rdr.read_exact(&mut nt)
        .map_err(|_| DllError::BadFileHeader)?;

    if nt[0..4] != *b"PE\0\0" {
        return Err(DllError::BadNtSignature);
    }

    // COFF file header starts right after the 4-byte signature.
    let machine = u16::from_le_bytes([nt[4], nt[5]]);
    let characteristics = u16::from_le_bytes([nt[4 + 18], nt[4 + 19]]);

    Ok(PeHeader {
        machine,
        characteristics,
    })
}

/// Validate an in-memory buffer (handy for tests and for future drag/drop
/// previews without touching the filesystem).
pub fn validate_bytes(bytes: &[u8]) -> Result<PeHeader, DllError> {
    if bytes.len() < 0x40 {
        return Err(DllError::TooShort);
    }
    let dos: [u8; 0x40] = bytes[..0x40].try_into().unwrap();
    let mut cur = std::io::Cursor::new(bytes);
    parse_at(&mut cur, &dos)
}

/// Full "should this be injected?" gate: x64 + DLL flag.
pub fn ensure_injectable(header: PeHeader) -> Result<PeHeader, DllError> {
    if !header.is_dll() {
        return Err(DllError::NotDll);
    }
    if !header.is_x64() {
        return Err(DllError::NotX64(header.machine));
    }
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_dll(machine: u16, characteristics: u16) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0] = b'M';
        b[1] = b'Z';
        let e_lfanew: u32 = 0x80;
        b[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        let off = e_lfanew as usize;
        b[off..off + 4].copy_from_slice(b"PE\0\0");
        b[off + 4..off + 6].copy_from_slice(&machine.to_le_bytes());
        b[off + 4 + 18..off + 4 + 20].copy_from_slice(&characteristics.to_le_bytes());
        b
    }

    #[test]
    fn accepts_x64_dll() {
        let b = synthetic_dll(IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_DLL);
        let h = validate_bytes(&b).unwrap();
        assert!(h.is_x64());
        assert!(h.is_dll());
    }

    #[test]
    fn rejects_dos_signature() {
        let mut b = synthetic_dll(IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_DLL);
        b[0] = b'X';
        assert!(matches!(validate_bytes(&b), Err(DllError::BadDosSignature)));
    }

    #[test]
    fn rejects_nt_signature() {
        let mut b = synthetic_dll(IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_DLL);
        b[0x80] = b'X';
        assert!(matches!(validate_bytes(&b), Err(DllError::BadNtSignature)));
    }

    #[test]
    fn rejects_x86_machine() {
        let b = synthetic_dll(0x014C, IMAGE_FILE_DLL);
        let h = validate_bytes(&b).unwrap();
        assert!(matches!(
            ensure_injectable(h),
            Err(DllError::NotX64(0x014C))
        ));
    }

    #[test]
    fn rejects_exe_without_dll_flag() {
        let b = synthetic_dll(IMAGE_FILE_MACHINE_AMD64, 0x0022);
        let h = validate_bytes(&b).unwrap();
        assert!(matches!(ensure_injectable(h), Err(DllError::NotDll)));
    }

    #[test]
    fn rejects_truncated_buffer() {
        assert!(matches!(validate_bytes(&[0u8; 8]), Err(DllError::TooShort)));
    }

    #[test]
    fn rejects_missing_file() {
        let err = inspect(Path::new("/definitely/not/here.dll")).unwrap_err();
        assert!(matches!(err, DllError::Io(_)));
    }
}
