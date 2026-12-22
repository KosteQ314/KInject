// =============================================================================
// KInject - minimal DLL injector / ejector with a Win32 GUI.
//
// Technique (classic CreateRemoteThread injection):
//   1. OpenProcess with the rights needed for remote memory writes and remote
//      thread creation.
//   2. VirtualAllocEx + WriteProcessMemory to place the DLL path inside the
//      target process' address space.
//   3. CreateRemoteThread starting at LoadLibraryW with the remote path as the
//      argument. The thread's return value is the remote HMODULE.
//   4. Ejection repeats the same steps with FreeLibrary and the stored HMODULE.
//
// Known limitations:
//   * KInject and the target process must have the same bitness (x64 -> x64,
//     x86 -> x86). A remote thread cannot call into a process of the other
//     architecture.
//   * Running elevated (administrator) is required for most processes. The
//     application manifest requests elevation automatically.
//   * Protected / anti-cheat hardened processes will reject OpenProcess or the
//     remote thread. KInject only reports the corresponding Win32 error.
//   * Eject only works for DLLs injected during this KInject session, because
//     the remote HMODULE is stored in this process' memory.
//   * This is a well-known injection pattern and is commonly flagged by
//     antivirus / EDR software. Educational use only.
// =============================================================================

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0601 // Windows 7+: needed for ChangeWindowMessageFilterEx

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#ifdef _MSC_VER
#pragma warning(disable : 4191) // intentional FARPROC -> LPTHREAD_START_ROUTINE casts
#endif

// Single translation unit: keep qualifiers out of the way for readability.
using namespace std;

// -----------------------------------------------------------------------------
// Control IDs
// -----------------------------------------------------------------------------
enum : int {
    IDC_PROCESS_LIST = 100,
    IDC_REFRESH,
    IDC_DLL_EDIT,
    IDC_BROWSE,
    IDC_INJECT,
    IDC_EJECT,
    IDC_LOG,
    IDC_STATUS,
};

// -----------------------------------------------------------------------------
// Layout constants (pixels at 96 DPI; scaled by DpiScale at runtime)
// -----------------------------------------------------------------------------
static const int kClientWidth = 620;
static const int kClientHeight = 524;

static int g_dpi = 96;

static int DpiScale(int value) {
    return MulDiv(value, g_dpi, 96);
}

// -----------------------------------------------------------------------------
// Application state
// -----------------------------------------------------------------------------
static HWND g_processList = nullptr;
static HWND g_dllEdit = nullptr;
static HWND g_log = nullptr;
static HWND g_status = nullptr;
static HFONT g_uiFont = nullptr;
static HFONT g_logFont = nullptr;

// DLLs injected by this session, keyed by process ID.
struct InjectedModule {
    HMODULE base;
    wstring dllPath;
};
static map<DWORD, InjectedModule> g_injected;

// -----------------------------------------------------------------------------
// Small RAII helpers
// -----------------------------------------------------------------------------
struct ScopedHandle {
    HANDLE h;
    explicit ScopedHandle(HANDLE handle = nullptr) : h(handle) {}
    ~ScopedHandle() {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    operator HANDLE() const { return h; }
};

struct ScopedRemoteMemory {
    HANDLE process;
    void* address;
    ScopedRemoteMemory(HANDLE proc, void* addr) : process(proc), address(addr) {}
    ~ScopedRemoteMemory() {
        if (address) VirtualFreeEx(process, address, 0, MEM_RELEASE);
    }
    ScopedRemoteMemory(const ScopedRemoteMemory&) = delete;
    ScopedRemoteMemory& operator=(const ScopedRemoteMemory&) = delete;
};

// -----------------------------------------------------------------------------
// String / error helpers
// -----------------------------------------------------------------------------
static wstring TwoDigits(WORD value) {
    wstring text = to_wstring(static_cast<unsigned>(value));
    if (text.size() < 2) text.insert(text.begin(), L'0');
    return text;
}

static wstring Win32ErrorText(DWORD error) {
    wchar_t* buffer = nullptr;
    DWORD length = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                      FORMAT_MESSAGE_IGNORE_INSERTS,
                                  nullptr, error, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    wstring text = (length && buffer) ? wstring(buffer, length) : L"Unknown error";
    if (buffer) LocalFree(buffer);
    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ')) {
        text.pop_back();
    }
    return text;
}

static void AppendLog(const wstring& text) {
    if (!g_log) return;
    SYSTEMTIME now;
    GetLocalTime(&now);
    wstring line = L"[" + TwoDigits(now.wHour) + L":" + TwoDigits(now.wMinute) + L":" +
                        TwoDigits(now.wSecond) + L"] " + text + L"\r\n";
    int length = GetWindowTextLengthW(g_log);
    SendMessageW(g_log, EM_SETSEL, static_cast<WPARAM>(length), static_cast<LPARAM>(length));
    SendMessageW(g_log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(line.c_str()));
}

static void SetStatus(const wstring& text) {
    if (g_status) SetWindowTextW(g_status, text.c_str());
}

// Must be called immediately after a failing Win32 call.
static void LogWin32Error(const wstring& stage) {
    DWORD error = GetLastError();
    AppendLog(L"[" + stage + L"] failed (Win32 error " + to_wstring(error) +
              L"): " + Win32ErrorText(error));
    SetStatus(stage + L" failed.");
}

static wstring GetWindowTextString(HWND control) {
    int length = GetWindowTextLengthW(control);
    if (length <= 0) return wstring();
    wstring text(static_cast<size_t>(length) + 1, L'\0');
    int copied = GetWindowTextW(control, &text[0], length + 1);
    text.resize(copied > 0 ? static_cast<size_t>(copied) : 0);
    return text;
}

static wstring GetFullPathString(const wstring& path) {
    DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed == 0) return path;
    wstring buffer(needed, L'\0');
    DWORD written = GetFullPathNameW(path.c_str(), needed, &buffer[0], nullptr);
    if (written == 0 || written >= needed) return path;
    buffer.resize(written);
    return buffer;
}

static wstring FileNameOf(const wstring& path) {
    size_t slash = path.find_last_of(L"\\/");
    return slash == wstring::npos ? path : path.substr(slash + 1);
}

static bool HasDllExtension(const wstring& path) {
    size_t dot = path.find_last_of(L'.');
    if (dot == wstring::npos) return false;
    size_t slash = path.find_last_of(L"\\/");
    if (slash != wstring::npos && dot < slash) return false;
    return lstrcmpiW(path.c_str() + dot, L".dll") == 0;
}

static wstring HexPtr(const void* pointer) {
    wostringstream stream;
    stream << L"0x" << hex << uppercase
           << reinterpret_cast<uintptr_t>(pointer);
    return stream.str();
}

// FARPROC to thread start routine: intentional, the remote thread ABI matches.
static LPTHREAD_START_ROUTINE AsThreadProc(FARPROC proc) {
    return reinterpret_cast<LPTHREAD_START_ROUTINE>(proc);
}

// -----------------------------------------------------------------------------
// Process / module helpers
// -----------------------------------------------------------------------------
static DWORD GetSelectedPid() {
    int selection = static_cast<int>(SendMessageW(g_processList, LB_GETCURSEL, 0, 0));
    if (selection < 0) return 0;
    LRESULT data = SendMessageW(g_processList, LB_GETITEMDATA, selection, 0);
    if (data == LB_ERR) return 0;
    return static_cast<DWORD>(data);
}

static bool IsCurrentProcessWow64() {
    BOOL wow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow64);
    return wow64 != FALSE;
}

// Refuses cross-bitness targets: the remote thread would run with the wrong ABI.
static bool CheckBitness(HANDLE process) {
    BOOL targetWow64 = FALSE;
    if (!IsWow64Process(process, &targetWow64)) {
        LogWin32Error(L"IsWow64Process");
        return false;
    }
    if ((targetWow64 != FALSE) == IsCurrentProcessWow64()) return true;

    wstring self = IsCurrentProcessWow64() ? L"32-bit (x86)" : L"64-bit (x64)";
    wstring target = targetWow64 ? L"32-bit (x86)" : L"64-bit (x64)";
    AppendLog(L"[inject] Bitness mismatch: KInject is " + self + L" but the target is " +
              target + L". Build KInject for the target's architecture.");
    SetStatus(L"Inject: bitness mismatch.");
    return false;
}

// Resolves the real 64-bit module base inside the target. The remote thread's
// exit code is only a DWORD, so on x64 the HMODULE returned by LoadLibraryW is
// truncated; the module snapshot gives us the full handle used for ejection.
static HMODULE FindRemoteModuleBase(DWORD pid, const wstring& dllFullPath) {
    wstring fileName = FileNameOf(dllFullPath);
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return nullptr;

    MODULEENTRY32W entry;
    ZeroMemory(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);

    HMODULE result = nullptr;
    if (Module32FirstW(snapshot, &entry)) {
        do {
            if (lstrcmpiW(entry.szModule, fileName.c_str()) == 0) {
                result = reinterpret_cast<HMODULE>(entry.modBaseAddr);
                break;
            }
        } while (Module32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return result;
}

struct ProcessEntry {
    wstring name;
    DWORD pid;
};

static void UpdateSelectionStatus();

static void RefreshProcessList() {
    DWORD previousPid = GetSelectedPid();

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        LogWin32Error(L"CreateToolhelp32Snapshot");
        return;
    }

    vector<ProcessEntry> processes;
    PROCESSENTRY32W entry;
    ZeroMemory(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == 0) continue; // System Idle Process
            processes.push_back(ProcessEntry{entry.szExeFile, entry.th32ProcessID});
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);

    sort(processes.begin(), processes.end(), [](const ProcessEntry& a, const ProcessEntry& b) {
        int compare = lstrcmpiW(a.name.c_str(), b.name.c_str());
        if (compare != 0) return compare < 0;
        return a.pid < b.pid;
    });

    SendMessageW(g_processList, LB_RESETCONTENT, 0, 0);
    int restoreSelection = -1;
    for (const ProcessEntry& process : processes) {
        wstring text = process.name + L"  [PID " + to_wstring(process.pid) + L"]";
        int index = static_cast<int>(
            SendMessageW(g_processList, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str())));
        if (index == LB_ERR) continue;
        SendMessageW(g_processList, LB_SETITEMDATA, index, static_cast<LPARAM>(process.pid));
        if (process.pid == previousPid) restoreSelection = index;
    }
    if (restoreSelection >= 0) {
        SendMessageW(g_processList, LB_SETCURSEL, restoreSelection, 0);
    }
    UpdateSelectionStatus();
}

static void UpdateSelectionStatus() {
    DWORD pid = GetSelectedPid();
    if (!pid) {
        SetStatus(L"Select a target process.");
        return;
    }
    auto it = g_injected.find(pid);
    if (it != g_injected.end()) {
        SetStatus(L"Tracked DLL in this process: " + FileNameOf(it->second.dllPath) +
                  L" (can be ejected).");
    } else {
        SetStatus(L"Ready.");
    }
}

// -----------------------------------------------------------------------------
// Injection / ejection
// -----------------------------------------------------------------------------
static void InjectDll() {
    DWORD pid = GetSelectedPid();
    if (!pid) {
        AppendLog(L"[inject] No target process selected.");
        SetStatus(L"Inject: no target process selected.");
        return;
    }

    wstring path = GetWindowTextString(g_dllEdit);
    if (path.empty()) {
        AppendLog(L"[inject] No DLL selected.");
        SetStatus(L"Inject: no DLL selected.");
        return;
    }
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        LogWin32Error(L"GetFileAttributesW(\"" + path + L"\")");
        return;
    }
    // LoadLibrary runs inside the target, so it needs an absolute path.
    path = GetFullPathString(path);

    AppendLog(L"[inject] Loading \"" + path + L"\" into PID " + to_wstring(pid) + L"...");

    ScopedHandle process(OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                         PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                     FALSE, pid));
    if (!process) {
        LogWin32Error(L"OpenProcess");
        return;
    }
    if (!CheckBitness(process)) return;

    const SIZE_T pathBytes = (path.size() + 1) * sizeof(wchar_t);
    ScopedRemoteMemory remote(process, VirtualAllocEx(process, nullptr, pathBytes,
                                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!remote.address) {
        LogWin32Error(L"VirtualAllocEx");
        return;
    }
    if (!WriteProcessMemory(process, remote.address, path.c_str(), pathBytes, nullptr)) {
        LogWin32Error(L"WriteProcessMemory");
        return;
    }

    // kernel32 is loaded in every process, and its base address is identical
    // across processes of the same boot session, so this address is valid in
    // the target. LoadLibraryW (not A) keeps Unicode paths intact.
    FARPROC loadLibrary =
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!loadLibrary) {
        LogWin32Error(L"GetProcAddress(LoadLibraryW)");
        return;
    }

    ScopedHandle thread(CreateRemoteThread(process, nullptr, 0, AsThreadProc(loadLibrary),
                                           remote.address, 0, nullptr));
    if (!thread) {
        LogWin32Error(L"CreateRemoteThread");
        return;
    }

    DWORD wait = WaitForSingleObject(thread, 10000);
    if (wait == WAIT_TIMEOUT) {
        // The remote thread may still be reading the path buffer: leaking the
        // remote allocation is safer than freeing memory still in use.
        remote.address = nullptr;
        AppendLog(L"[inject] Timed out after 10 s waiting for LoadLibraryW.");
        SetStatus(L"Inject: timed out.");
        return;
    }
    if (wait == WAIT_FAILED) {
        LogWin32Error(L"WaitForSingleObject");
        return;
    }

    DWORD exitCode = 0;
    BOOL gotExitCode = GetExitCodeThread(thread, &exitCode);
    HMODULE moduleBase = FindRemoteModuleBase(pid, path);

    if (!moduleBase && (!gotExitCode || exitCode == 0)) {
        AppendLog(L"[inject] LoadLibraryW failed inside the target (exit code 0). Common "
                  L"causes: missing dependencies, blocked by the target, or an inaccessible "
                  L"path.");
        SetStatus(L"Inject failed (LoadLibraryW returned 0).");
        return;
    }

    if (!moduleBase) moduleBase = reinterpret_cast<HMODULE>(static_cast<ULONG_PTR>(exitCode));
    g_injected[pid] = InjectedModule{moduleBase, path};

    AppendLog(L"[inject] Success: \"" + FileNameOf(path) + L"\" loaded at " +
              HexPtr(moduleBase) + L" in PID " + to_wstring(pid) + L".");
    SetStatus(L"Inject: success (" + FileNameOf(path) + L").");
}

static void EjectDll() {
    DWORD pid = GetSelectedPid();
    if (!pid) {
        AppendLog(L"[eject] No target process selected.");
        SetStatus(L"Eject: no target process selected.");
        return;
    }

    auto tracked = g_injected.find(pid);
    if (tracked == g_injected.end()) {
        AppendLog(L"[eject] No DLL from this session is tracked for PID " +
                  to_wstring(pid) + L". Inject one first.");
        SetStatus(L"Eject: nothing tracked for this process.");
        return;
    }
    const wstring dllPath = tracked->second.dllPath;
    const HMODULE moduleBase = tracked->second.base;

    AppendLog(L"[eject] Unloading \"" + FileNameOf(dllPath) + L"\" from PID " +
              to_wstring(pid) + L"...");

    ScopedHandle process(OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                         PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                     FALSE, pid));
    if (!process) {
        LogWin32Error(L"OpenProcess");
        return;
    }

    FARPROC freeLibrary = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary");
    if (!freeLibrary) {
        LogWin32Error(L"GetProcAddress(FreeLibrary)");
        return;
    }

    ScopedHandle thread(CreateRemoteThread(process, nullptr, 0, AsThreadProc(freeLibrary),
                                           reinterpret_cast<LPVOID>(moduleBase), 0, nullptr));
    if (!thread) {
        LogWin32Error(L"CreateRemoteThread");
        return;
    }

    DWORD wait = WaitForSingleObject(thread, 10000);
    if (wait == WAIT_TIMEOUT) {
        AppendLog(L"[eject] Timed out after 10 s waiting for FreeLibrary.");
        SetStatus(L"Eject: timed out.");
        return;
    }
    if (wait == WAIT_FAILED) {
        LogWin32Error(L"WaitForSingleObject");
        return;
    }

    DWORD exitCode = 0;
    BOOL gotExitCode = GetExitCodeThread(thread, &exitCode);
    if (!gotExitCode || exitCode == 0) {
        AppendLog(L"[eject] FreeLibrary failed inside the target (exit code 0). The module "
                  L"handle may be stale or already unloaded.");
        SetStatus(L"Eject failed.");
        return;
    }

    // FreeLibrary can succeed while the module stays loaded if something else
    // still holds a reference; report that honestly.
    bool stillLoaded = FindRemoteModuleBase(pid, dllPath) != nullptr;
    g_injected.erase(tracked);
    if (stillLoaded) {
        AppendLog(L"[eject] FreeLibrary returned success, but \"" + FileNameOf(dllPath) +
                  L"\" is still loaded (reference count > 1).");
        SetStatus(L"Eject: module still referenced.");
    } else {
        AppendLog(L"[eject] Success: \"" + FileNameOf(dllPath) + L"\" unloaded from PID " +
                  to_wstring(pid) + L".");
        SetStatus(L"Eject: success.");
    }
}

// -----------------------------------------------------------------------------
// GUI helpers
// -----------------------------------------------------------------------------
static void BrowseDll(HWND owner) {
    wchar_t file[MAX_PATH] = L"";
    OPENFILENAMEW dialog;
    ZeroMemory(&dialog, sizeof(dialog));
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = L"DLL files (*.dll)\0*.dll\0All files (*.*)\0*.*\0";
    dialog.lpstrFile = file;
    dialog.nMaxFile = MAX_PATH;
    dialog.lpstrDefExt = L"dll";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;

    if (GetOpenFileNameW(&dialog)) {
        SetWindowTextW(g_dllEdit, file);
        AppendLog(L"[browse] Selected \"" + wstring(file) + L"\".");
    }
}

static void HandleDroppedFiles(HDROP drop) {
    UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
    if (count == 0) {
        AppendLog(L"[drop] No files dropped.");
        DragFinish(drop);
        return;
    }

    UINT length = DragQueryFileW(drop, 0, nullptr, 0);
    if (length > 0) {
        wstring path(static_cast<size_t>(length) + 1, L'\0');
        DragQueryFileW(drop, 0, &path[0], length + 1);
        path.resize(length);
        if (HasDllExtension(path)) {
            SetWindowTextW(g_dllEdit, path.c_str());
            AppendLog(L"[drop] Selected \"" + path + L"\".");
        } else {
            AppendLog(L"[drop] Ignored \"" + path + L"\": not a .dll file.");
        }
        if (count > 1) AppendLog(L"[drop] Only the first dropped file was used.");
    }
    DragFinish(drop);
}

// Enables SeDebugPrivilege when available; many targets need it even after UAC.
static void EnableDebugPrivilege() {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) {
        AppendLog(L"[init] OpenProcessToken failed: " + Win32ErrorText(GetLastError()));
        return;
    }
    ScopedHandle token(rawToken);

    LUID luid;
    ZeroMemory(&luid, sizeof(luid));
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        AppendLog(L"[init] LookupPrivilegeValue failed: " + Win32ErrorText(GetLastError()));
        return;
    }

    TOKEN_PRIVILEGES privileges;
    ZeroMemory(&privileges, sizeof(privileges));
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = luid;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    SetLastError(ERROR_SUCCESS);
    BOOL adjusted = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges),
                                         nullptr, nullptr);
    if (!adjusted || GetLastError() != ERROR_SUCCESS) {
        AppendLog(L"[init] Could not enable SeDebugPrivilege; some processes may stay "
                  L"inaccessible.");
    }
}

// -----------------------------------------------------------------------------
// Window procedure
// -----------------------------------------------------------------------------
static LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_CREATE: {
        HINSTANCE instance = reinterpret_cast<LPCREATESTRUCT>(lParam)->hInstance;

        g_uiFont = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
        g_logFont = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

        auto createControl = [&](const wchar_t* className, const wchar_t* text, DWORD style,
                                 DWORD exStyle, int x, int y, int width, int height,
                                 int id) -> HWND {
            HWND control = CreateWindowExW(exStyle, className, text,
                                           WS_CHILD | WS_VISIBLE | style, DpiScale(x),
                                           DpiScale(y), DpiScale(width), DpiScale(height),
                                           hwnd, reinterpret_cast<HMENU>(
                                                     static_cast<INT_PTR>(id)),
                                           instance, nullptr);
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);
            return control;
        };

        createControl(L"STATIC", L"Target process:", SS_LEFT, 0, 12, 10, 200, 16, 0);
        g_processList = createControl(L"LISTBOX", L"",
                                      WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT |
                                          WS_TABSTOP,
                                      WS_EX_CLIENTEDGE, 12, 28, 480, 150, IDC_PROCESS_LIST);
        createControl(L"BUTTON", L"Refresh", BS_PUSHBUTTON | WS_TABSTOP, 0, 504, 28, 104, 28,
                      IDC_REFRESH);

        createControl(L"STATIC", L"DLL path:", SS_LEFT, 0, 12, 188, 200, 16, 0);
        g_dllEdit = createControl(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE,
                                  12, 206, 480, 24, IDC_DLL_EDIT);
        createControl(L"BUTTON", L"Browse...", BS_PUSHBUTTON | WS_TABSTOP, 0, 504, 204, 104, 28,
                      IDC_BROWSE);

        createControl(L"BUTTON", L"Inject", BS_PUSHBUTTON | WS_TABSTOP, 0, 12, 244, 120, 32,
                      IDC_INJECT);
        createControl(L"BUTTON", L"Eject", BS_PUSHBUTTON | WS_TABSTOP, 0, 144, 244, 120, 32,
                      IDC_EJECT);

        createControl(L"STATIC", L"Log:", SS_LEFT, 0, 12, 286, 200, 16, 0);
        g_log = createControl(L"EDIT", L"",
                              ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL |
                                  WS_TABSTOP,
                              WS_EX_CLIENTEDGE, 12, 304, 596, 180, IDC_LOG);
        SendMessageW(g_log, WM_SETFONT, reinterpret_cast<WPARAM>(g_logFont), TRUE);
        SendMessageW(g_log, EM_SETLIMITTEXT, 1024 * 1024, 0);
        g_status = createControl(L"STATIC", L"Ready.", SS_LEFT | SS_ENDELLIPSIS, 0, 12, 492,
                                 596, 20, IDC_STATUS);

        DragAcceptFiles(hwnd, TRUE);
        // The manifest requests elevation, so Explorer (non-elevated) would
        // otherwise be blocked by UIPI when dropping files onto our window.
        ChangeWindowMessageFilterEx(hwnd, WM_DROPFILES, MSGFLT_ALLOW, nullptr);
        ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, nullptr);
        ChangeWindowMessageFilterEx(hwnd, 0x0049 /* WM_COPYGLOBALDATA */, MSGFLT_ALLOW, nullptr);

        AppendLog(wstring(L"KInject started (") +
                  (IsCurrentProcessWow64() ? L"x86" : L"x64") +
                  L" build). The target process must have the same bitness.");
        EnableDebugPrivilege();
        RefreshProcessList();
        SetFocus(g_processList);
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int notification = HIWORD(wParam);
        switch (id) {
        case IDC_REFRESH:
            RefreshProcessList();
            return 0;
        case IDC_BROWSE:
            BrowseDll(hwnd);
            return 0;
        case IDC_INJECT:
            InjectDll();
            return 0;
        case IDC_EJECT:
            EjectDll();
            return 0;
        case IDC_PROCESS_LIST:
            if (notification == LBN_SELCHANGE) UpdateSelectionStatus();
            return 0;
        default:
            break;
        }
        break;
    }

    case WM_DROPFILES:
        HandleDroppedFiles(reinterpret_cast<HDROP>(wParam));
        return 0;

    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        if (g_uiFont) DeleteObject(g_uiFont);
        if (g_logFont) DeleteObject(g_logFont);
        PostQuitMessage(0);
        return 0;

    default:
        break;
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

// -----------------------------------------------------------------------------
// Entry point
// -----------------------------------------------------------------------------
// WinMain instead of wWinMain: KInject does not use command-line arguments, and
// this keeps the same code compiling under MSVC and MinGW without -municode.
int APIENTRY WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int showCommand) {
    HDC screen = GetDC(nullptr);
    g_dpi = GetDeviceCaps(screen, LOGPIXELSY);
    ReleaseDC(nullptr, screen);
    if (g_dpi <= 0) g_dpi = 96;

    WNDCLASSEXW windowClass;
    ZeroMemory(&windowClass, sizeof(windowClass));
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = WndProc;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    windowClass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    windowClass.lpszClassName = L"KInjectWindow";
    if (!RegisterClassExW(&windowClass)) return 0;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rect = {0, 0, DpiScale(kClientWidth), DpiScale(kClientHeight)};
    AdjustWindowRectEx(&rect, style, FALSE, 0);

    HWND hwnd = CreateWindowExW(0, windowClass.lpszClassName, L"KInject", style, CW_USEDEFAULT,
                               CW_USEDEFAULT, rect.right - rect.left, rect.bottom - rect.top,
                               nullptr, nullptr, instance, nullptr);
    if (!hwnd) return 0;

    ShowWindow(hwnd, showCommand);
    UpdateWindow(hwnd);

    MSG message;
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    return static_cast<int>(message.wParam);
}
