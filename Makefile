# Makefile for SEAL encryption utility
# For use with GCC on Windows (MinGW/MSYS)

CC = gcc
CFLAGS = -Wall -O2 -std=c99
TARGET = seal.exe
SRC = seal_util.c

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

clean:
	del /F /Q $(TARGET) 2>nul || rm -f $(TARGET)

test: $(TARGET)
	@echo Creating test file...
	@echo This is a test file for SEAL encryption. > test_input.txt
	@echo Testing encryption...
	$(TARGET) -e test_input.txt test_encrypted.bin testpassword
	@echo Testing decryption...
	$(TARGET) -d test_encrypted.bin test_decrypted.txt testpassword
	@echo Comparing files...
	@fc test_input.txt test_decrypted.txt >nul 2>&1 && echo TEST PASSED || echo TEST FAILED
	@del /F /Q test_input.txt test_encrypted.bin test_decrypted.txt 2>nul || rm -f test_input.txt test_encrypted.bin test_decrypted.txt

install: $(TARGET)
	copy $(TARGET) C:\Windows\System32\ 2>nul || echo "Could not install to System32. Please copy $(TARGET) manually to a directory in your PATH."

