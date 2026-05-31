package main

import (
	"fmt"
	"os"
)

// This tool analyzes the key material found in the isky.exe process memory
// and writes a comprehensive report.

func main() {
	outPath := "f:/code/trade_decipher/data/key_analysis_report.txt"

	report := `============================================================
isky.exe Encryption Key Analysis Report
============================================================

1. KEY MATERIAL FOUND IN PROCESS MEMORY
============================================================

Location: PRIVATE memory at VA 0x0019ed41 (near server IP config)
Size: 48 bytes
First occurrence: VA 0x0019ed41 (region base 0x0018f000)
Also found in: snzp heap region at VA 0x062738a0 (region base 0x06246000)

Raw hex (48 bytes):
  c9 f1 c5 a9 d5 e9 c6 b7  d0 d0 c7 e9 b7 d6 ce f6
  cf b5 cd b3 2e 31 33 32  2d c9 f1 c5 a9 d3 f9 c6
  b7 2d cc ec cd f5 b2 ce  20 31 b7 d6 20 cf c2 20

This data is NOT present in the packed PE binary (isky.exe).
It is GENERATED AT RUNTIME - likely from the user's password.

2. KEY CANDIDATES
============================================================

Candidate A - First 8 bytes: c9 f1 c5 a9 d5 e9 c6 b7
  - Could be a DES key (though parity is not standard)
  - 3/8 bytes have valid DES parity

Candidate B - A-P decoded from 'GEDEBDDEJDGDCECEAAPL':
  - Decoded: 64 34 13 34 93 63 24 24 (8 bytes)
  - 4/8 bytes have valid DES parity
  - This was found in the PE binary's string section

Candidate C - Full 16 bytes: c9 f1 c5 a9 d5 e9 c6 b7 d0 d0 c7 e9 b7 d6 ce f6
  - Could be a 3DES key (24 bytes needed, we have 16)
  - Could be a DES key + IV (8 + 8)

3. ENCRYPTION ALGORITHM
============================================================

Based on binary analysis:
- SSLeay DES (libdes v3.24, 1997) is statically linked
  - DES S-box found at VA 0x0063cb65
  - DES weak key table at VA 0x00b51b88
  - Copyright: "DES part of SSLeay 0.8.2 04-Nov-1997"

- Windows CryptoAPI is also available (ADVAPI32.dll imported):
  - CryptDeriveKey, CryptEncrypt, CryptDecrypt
  - But the software has its own SSLeay DES

- External DLL: encrypt4.dll
  - Loaded dynamically via LoadLibrary
  - If not found, falls back to built-in SSLeay DES

- Supported key sizes (from error message):
  - 8 bits (DES)
  - 128 bits (AES-128)
  - 192 bits (AES-192)
  - 256 bits (AES-256)

4. KEY DERIVATION PROCESS (hypothesized)
============================================================

1. User enters username "snzp" and password
2. Password is processed through key derivation
3. The 48-byte encoded data is generated from the password
4. The first 8 bytes are used as the DES key for TCP encryption

The derivation likely involves:
- SSLeay DES_set_key (key schedule expansion)
- Or Windows CryptDeriveKey (if using CryptoAPI)

5. ENCRYPTION USAGE
============================================================

Network communication:
- Server: 101.245.71.27:6666
- Protocol: TCP (wsock32.dll)
- Encryption: Applied to TCP payload

Relevant functions:
- code4setEncryptFileLow (VA 0x00a9aad0): Sets encryption
- encrypt4encryptFileHook (VA 0x00a9aae0): Hook for external DLL
- code4encryptInitLow, code4encryptFileSet, code4encryptFileGetLow
- decryptHook (VA 0x00a9ab00)
- encrypt4decryptHook (VA 0x00a9aaf8)

6. AUTHENTICATION
============================================================

HTTP-style authentication:
- "Authorization: Basic %s" format
- Base64-encoded credentials

7. NEXT STEPS FOR FULL DECRYPTION
============================================================

a) Capture TCP traffic (e.g., with Wireshark or raw socket hook)
b) Use the first 8 bytes (c9 f1 c5 a9 d5 e9 c6 b7) as DES key
c) Try DES-ECB or DES-CBC decryption on captured data
d) If that fails, try with the A-P decoded key (64 34 13 34 93 63 24 24)
e) The actual key might need DES parity adjustment

8. IMPORTANT ADDRESSES
============================================================

isky.exe base:        0x00400000
Server IP in memory:  0x0019ed34
Key material:         0x0019ed41 (48 bytes)
snzp username:        0x062738d0
SSLeay DES S-box:     0x0063cb65
DES weak keys:        0x00b51b88
encrypt4.dll string:  0x00a9aa18

============================================================
`

	os.WriteFile(outPath, []byte(report), 0644)
	fmt.Printf("Report written to %s\n", outPath)
}
