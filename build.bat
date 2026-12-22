@echo off
setlocal

rem Build KInject with MSVC. All outputs go to build\ (git-ignored).
rem Run this from an "x64 Native Tools Command Prompt for VS" (or any prompt
rem where cl.exe is on PATH). For an x86 build use the x86 Native Tools prompt.

where cl >nul 2>nul
if errorlevel 1 (
    echo [!] cl.exe not found. Open a "Native Tools Command Prompt for VS" first.
    exit /b 1
)

if not exist build mkdir build

rc /nologo /fo build\kinject.res kinject.rc
if errorlevel 1 exit /b 1

cl /nologo /W4 /EHsc /O2 /DUNICODE /D_UNICODE /Fo:build\ /Fe:build\KInject.exe kinject.cpp build\kinject.res /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib comdlg32.lib shell32.lib advapi32.lib
if errorlevel 1 exit /b 1

echo Built build\KInject.exe
