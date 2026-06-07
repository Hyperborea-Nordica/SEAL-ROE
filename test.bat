@echo off
REM Test script for SEAL encryption utility
REM This script tests encryption and decryption functionality

echo ========================================
echo SEAL Encryption Utility - Test Script
echo ========================================
echo.

REM Check if seal.exe exists
if not exist seal.exe (
    echo ERROR: seal.exe not found!
    echo Please compile the utility first using build.bat or make
    pause
    exit /b 1
)

echo [1/5] Creating test input file...
echo This is a test file for SEAL encryption utility. > test_input.txt
echo Testing Russian characters: Привет, мир! >> test_input.txt
echo Testing special characters: !@#$%%^&*() >> test_input.txt
echo Testing numbers: 1234567890 >> test_input.txt
echo File created successfully.
echo.

echo [2/5] Testing encryption...
seal.exe -e test_input.txt test_encrypted.bin testpassword123
set ENC_ERROR=%ERRORLEVEL%
if %ENC_ERROR% NEQ 0 (
    echo.
    echo ERROR: Encryption failed with error code %ENC_ERROR%!
    echo Please check the error messages above.
    pause
    exit /b 1
)
echo Encryption completed successfully.
echo.

echo [3/5] Verifying encrypted file exists...
if not exist test_encrypted.bin (
    echo ERROR: Encrypted file was not created!
    pause
    exit /b 1
)
echo Encrypted file found.
echo.

echo [4/5] Testing decryption...
seal.exe -d test_encrypted.bin test_decrypted.txt testpassword123
set DEC_ERROR=%ERRORLEVEL%
if %DEC_ERROR% NEQ 0 (
    echo.
    echo ERROR: Decryption failed with error code %DEC_ERROR%!
    echo Please check the error messages above.
    pause
    exit /b 1
)
echo Decryption completed successfully.
echo.

echo [5/5] Comparing files...
fc /B test_input.txt test_decrypted.txt >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo ========================================
    echo TEST PASSED: Files match perfectly!
    echo ========================================
    echo.
    echo Test summary:
    echo   - Input file: test_input.txt
    echo   - Encrypted file: test_encrypted.bin
    echo   - Decrypted file: test_decrypted.txt
    echo.
    echo All files are preserved for manual inspection.
) else (
    echo ========================================
    echo TEST FAILED: Files do not match!
    echo ========================================
    echo.
    echo Showing file comparison:
    fc /B test_input.txt test_decrypted.txt
    pause
    exit /b 1
)

echo.
echo Test completed successfully!
echo.
echo You can manually inspect the files:
echo   - Original: test_input.txt
echo   - Encrypted: test_encrypted.bin (binary)
echo   - Decrypted: test_decrypted.txt
echo.
echo To clean up test files, run: del test_input.txt test_encrypted.bin test_decrypted.txt
echo.
pause

