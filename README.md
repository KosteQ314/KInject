# KInject

A minimal DLL injector / ejector for Windows using `LoadLibrary` and `FreeLibrary`.
Not aiming for any advanced features, just an open source alternative so you know what you run.

## Features

- Process list (name + PID) with a Refresh button
- DLL selection via file dialog or drag-and-drop onto the window
- Inject / Eject buttons with a timestamped log showing Win32 error codes
- Elevation is requested automatically via the application manifest
- No external dependencies - only the Windows SDK

## Building

Requirements: Windows SDK and either MSVC or MinGW-w64.

### MSVC

Open an **x64 Native Tools Command Prompt for VS** and run:

```bat
build.bat
```

or directly:

```bat
rc kinject.rc
cl /W4 /EHsc /O2 /DUNICODE /D_UNICODE kinject.cpp kinject.res /Fe:KInject.exe /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib comdlg32.lib shell32.lib advapi32.lib
```

### MinGW-w64

```bat
build_mingw.bat
```

or directly:

```bat
windres kinject.rc -O coff -o kinject_res.o
g++ -std=c++17 -O2 -mwindows -DUNICODE -D_UNICODE kinject.cpp kinject_res.o -o KInject.exe -lcomdlg32 -lshell32 -luser32 -lgdi32 -ladvapi32
```

Build for **x64** by default; use the matching toolchain (`-m32` / x86 prompt)
for 32-bit targets.

## Usage

1. Start `KInject.exe` and accept the UAC prompt.
2. Select the target process in the list (Refresh if it is not listed).
3. Pick the DLL with **Browse...** or drag a `.dll` onto the window.
4. Click **Inject**. The log shows the remote module base on success.
5. Click **Eject** to unload a DLL injected during this session.

## How it works

Injection opens the target with `PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION
| PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ`, writes the absolute
DLL path into remote memory with `VirtualAllocEx` + `WriteProcessMemory`, and runs
`LoadLibraryW` in the target via `CreateRemoteThread`. The target's module list is
then used to resolve the full remote `HMODULE` (the thread exit code is only a
32-bit value). Ejection repeats the pattern with `FreeLibrary`.

## Known limitations

- **Bitness must match**: both KInject and the target process must be x64 (or
  both x86). KInject checks this and refuses cross-bitness targets.
- **Elevation**: most processes can only be opened as administrator; the
  manifest requests it. `SeDebugPrivilege` is enabled when available.
- **Protected processes**: anti-cheat / protected processes will reject
  `OpenProcess` or the remote thread. KInject only reports the error.
- **Eject is session-only**: the remote `HMODULE` is kept in KInject's memory,
  so only DLLs injected by the running instance can be ejected.
- **Antivirus / EDR**: this is a well-known injection pattern and will often be
  flagged. This project is for educational use on your own systems and
  processes only.
