# Debug Injector (clean-room Rust reimplementation)

A dependency-free Rust rewrite of the 64-bit `Debug Injector.exe` console tool:
it injects a user-supplied **x64 DLL** into a **Discord Electron renderer**
process with `CreateRemoteThread` + `LoadLibraryW`, then watches the renderer and
offers reinject / switch-DLL / kill-Discord / quit controls.

The implementation was produced from the black-box analysis of the original
binary (REA static evidence + disassembly), not from its source.

---

## Important: there are no exported functions to preserve

The reference `Debug Injector.exe` is a **PE32+ console executable with no
export table** (confirmed by REA: zero exports). It is not a DLL and exposes no
`__declspec(dllexport)` / public ABI, so there are literally no exported function
signatures for a replacement to match.

What *can* be kept compatible is the reconstructed **internal** surface and the
observable CLI behaviour. The crate therefore exposes those internal routines as
a stable Rust API:

| Reconstructed original | Address | Rust item |
|---|---|---|
| DLL validate + "DLL Integrity Preview" | `0x140004530` | `pe::inspect`, `pe::ensure_injectable` |
| Remote PEB / command-line reader (`NtQueryInformationProcess` + `ReadProcessMemory`) | `0x1400053f0` | `read_command_line` |
| Renderer discovery / process scan helpers | `0x140005840`, `0x140005b10`, `0x140005fc0` | `find_renderer`, `process_image_name` |
| Renderer polling / refresh timing | `0x140006d90` | `run` loop + `refresh_discord` |
| Core injector | `0x140007170` | `inject` |
| Kill Discord (EnumWindows + TerminateProcess) | `0x140009840` | `kill_discord` |
| Interactive command loop (`[R] [S] [K] [Q]`) | `0x140009dd0` | `run` in `src/main.rs` |
| DLL picker | `0x14000a4f0` | `ui::select_dll` |
| Entry point / arg parsing / admin gate | `0x14000b110` | `main` + `resolve_dll` |

If you have a concrete export list/ABI that callers depend on, provide it and it
can be added as `#[no_mangle] pub extern "C"` shims — but nothing in the original
image defines one.

---

## Layout

```
Cargo.toml
src/
  lib.rs              public API + DiscordVariant
  main.rs             console workflow / command loop
  error.rs            DllError, InjectError (original wording)
  pe.rs               PE header validation (pure Rust, unit-tested)
  ui.rs               ANSI banner, status, prompts, menus
  platform_windows.rs Windows backend (injection, PEB, kill/refresh)
  platform_stub.rs    non-Windows fallback (Unsupported / neutral values)
  sys_windows.rs      hand-written Win32/NT FFI
```

No external crates are used, so the project builds offline.

---

## Build

### Prebuilt artifact

`dist/debug-injector.exe` is already built:

| Field | Value |
|---|---|
| Format | PE32+ x86-64, console (Windows CUI) |
| Size | 408,064 bytes |
| SHA-256 | `70980433c856d11d57502c117dbfead636887a35dad6e082766e3e792e1fe492` |
| Toolchain | rustc 1.100.1, `x86_64-pc-windows-gnu` |
| Imports | `KERNEL32`, `USER32`, `ADVAPI32`, `ntdll`, `msvcrt`, API-set sync |

It is unsigned. `msvcrt.dll` ships with Windows, so no extra runtime DLLs are
needed. Smoke-tested under Wine (banner, admin gate, DLL preview, variant menu,
quit); the injection path itself needs a real Windows host with Discord.

### From Windows

Windows (MSVC toolchain recommended):

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
# target\x86_64-pc-windows-msvc\release\debug-injector.exe
```

GNU toolchain works too (install `mingw-w64`, then add the
`x86_64-pc-windows-gnu` target).

### Cross-compiling from Linux (how the artifact was produced)

Rust's `windows-gnu` target ships the compiler and `crt2.o`, but not the MinGW
import/CRT libraries. The artifact above was linked with the toolchain's
`rust-lld` against libraries extracted from the Ubuntu packages
`mingw-w64-x86-64-dev` (imports + CRT) and `gcc-mingw-w64-x86-64-win32`
(`libgcc` / `libgcc_eh`):

```bash
cargo build --release --target x86_64-pc-windows-gnu \
  --config 'target.x86_64-pc-windows-gnu.rustflags=[
    "-Clinker=rust-lld",
    "-Clink-self-contained=yes",
    "-Lnative=/path/to/mingw/usr/x86_64-w64-mingw32/lib",
    "-Lnative=/path/to/mingw/usr/lib/gcc/x86_64-w64-mingw32/13-win32"
  ]'
```

(If `rust-lld` is not on `PATH`, pass its absolute path from
`$(rustc --print sysroot)/lib/rustlib/<host>/bin/rust-lld`.)

### Cross-platform sanity checks

```bash
cargo test                       # PE + formatting tests (stub backend)
cargo check --features wincheck  # type-checks the real Win32 backend, no linking
```

`wincheck` compiles the Windows modules on any host: it validates the FFI
signatures and struct layouts but does **not** link `kernel32`/`user32`, so do
not run `cargo test --features wincheck` on Linux.

---

## Usage

```
debug-injector.exe                 # scan the exe's folder for *.dll
debug-injector.exe path\to\x.dll   # use an explicit DLL (drag & drop)
```

Startup:

1. Sets the console title, enables ANSI/UTF-8 output, draws the banner.
2. Acquires the mutex `Global\DebugInjectorV3_SingleInstance`; a second instance
   exits with "Another Debug Injector is already running."
3. Checks token elevation and asks to continue if not elevated.
4. Resolves a DLL: `argv[1]` if it is a file, otherwise `*.dll` next to the exe
   (numbered picker if several).
5. Validates it: `MZ`, `PE\0\0`, `Machine == 0x8664`, `IMAGE_FILE_DLL`; prints a
   preview (File / Architecture / Size / Modified).
6. Prompts for Discord Stable / PTB / Canary.

Runtime keys:

| Key | Action |
|---|---|
| `R` | Reinject into the current renderer |
| `S` | Rescan/pick another DLL, then trigger Discord refresh (Ctrl+R) |
| `K` | Close Discord windows and terminate its processes |
| `Q` | Quit |

The loop polls for the renderer (`--type=renderer` in the remote command line),
injects when a new PID appears, and re-arms when the renderer dies.

---

## Injection technique (parity with the original)

```
OpenProcess(0x43A, FALSE, pid)          // CREATE_THREAD|VM_OPERATION|VM_READ|VM_WRITE|QUERY_INFO
IsWow64Process -> reject 32-bit targets
VirtualAllocEx(size = (len+1)*2, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
WriteProcessMemory(dll_path_utf16)
GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryW")
CreateRemoteThread
WaitForSingleObject(10_000 ms)
GetExitCodeThread  -> HMODULE (nonzero = success)
VirtualFreeEx(MEM_RELEASE)
```

Failure text matches the original: `OpenProcess failed (…)`,
`target is 32-bit (WOW64); cannot inject a 64-bit DLL`,
`CreateRemoteThread failed (…)`, `LoadLibraryW returned NULL -- missing deps,
wrong arch, or DLL refused to load`, etc.

---

## Deliberate limitations

- **x64 only**, mirroring the original; the PEB offsets used for command-line
  reading (`PEB+0x20`, `RTL_USER_PROCESS_PARAMETERS+0x70`) are x64-specific.
  `IsWow64Process` is used for parity (`IsWow64Process2` is the modern call).
- The renderer is identified by the `--type=renderer` switch in its command
  line; Discord could change its process model in a future release.
- No Authenticode signing, no auto-update, no telemetry — same as the original.
- Runtime behaviour of the original was never executed during analysis; this
  rewrite follows the static reconstruction.

## Safety / terms

This is a generic DLL injector. Only inject code you built or trust. Injecting
into Discord violates Discord's Terms of Service and may be detected by
anti-tamper/anti-cheat systems. Use it only where you are authorised to do so.
