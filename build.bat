@echo off
REM Build script for SEAL encryption utility
REM Requires GCC (MinGW or similar)

echo Building SEAL encryption utility...
gcc -Wall -O2 -std=c99 -o seal.exe seal_util.c

if %ERRORLEVEL% EQU 0 (
    echo Build successful!
    echo Executable: seal.exe
) else (
    echo Build failed!
    exit /b 1
)

