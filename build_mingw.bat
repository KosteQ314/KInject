@echo off
setlocal

rem Build KInject with MinGW-w64 (g++ + windres on PATH).
rem All outputs go to build\ (git-ignored).
rem Use -m64/-m32 to match the target processes' bitness.

where g++ >nul 2>nul
if errorlevel 1 (
    echo [!] g++ not found on PATH.
    exit /b 1
)
where windres >nul 2>nul
if errorlevel 1 (
    echo [!] windres not found on PATH.
    exit /b 1
)

if not exist build mkdir build

windres kinject.rc -O coff -o build\kinject_res.o
if errorlevel 1 exit /b 1

g++ -std=c++17 -O2 -Wall -Wextra -mwindows -DUNICODE -D_UNICODE kinject.cpp build\kinject_res.o -o build\KInject.exe -lcomdlg32 -lshell32 -luser32 -lgdi32 -ladvapi32
if errorlevel 1 exit /b 1

echo Built build\KInject.exe
