import struct
import math

data = open('f:/code/trade_decipher/data/isky_full_dump.bin', 'rb').read()
base = 0x00400000

print("=== Analysis Strategy ===")
print("The software uses SSLeay DES (libdes v3.24).")
print("The memory dump is the packed IMAGE, not heap/PRIVATE regions.")
print("Key material would be in PRIVATE memory at runtime, not in the IMAGE.")
print()

# Step 1: Verify what we know about the encryption
print("=== Known Encryption Details ===")

# DES S-box locations
sbox1_idx = data.find(bytes([0x01, 0x01, 0x04, 0x00]))
if sbox1_idx >= 0:
    print(f"DES S-box 1 at VA 0x{base+sbox1_idx:08x}")
    # The full DES S-box table in SSLeay is 8 S-boxes, each 64 * 4 bytes = 256 bytes
    # Total: 8 * 256 = 2048 bytes
    # But SSLeay uses permuted S-boxes: 8 tables of 64 32-bit entries
    # They are stored sequentially
    sbox_table = data[sbox1_idx:sbox1_idx+2048]
    # Check if all S-boxes are present
    for i in range(8):
        sbox_off = i * 256
        sbox = sbox_table[sbox_off:sbox_off+16]
        print(f"  S-box {i+1}: {sbox.hex()}")

print()

# Step 2: The DES initial permutation (IP) table
# Found near the SSLeay copyright string
ip_table_idx = data.find(b"DES part of SSLeay")
if ip_table_idx >= 0:
    # The IP table follows the copyright string
    after = data[ip_table_idx+30:ip_table_idx+30+64]
    print("DES IP table (likely):")
    for i in range(0, 64, 8):
        print(f"  {after[i:i+8].hex(' ')}")

print()

# Step 3: Find the actual crypto functions
# The SSLeay DES functions should be compiled into the binary or loaded from a DLL
# Let's look for function prologues that lead to crypto operations

print("=== Searching for DES function code ===")

# DES_set_key_unweak in SSLeay has a specific signature
# It takes a 8-byte key and a key_schedule (128 bytes)
# Let's look for the weak key check pattern
# SSLeay DES has known weak keys stored as constant tables

# Search for DES weak key table
weak_keys = [
    bytes([0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01]),
    bytes([0xFE,0xFE,0xFE,0xFE,0xFE,0xFE,0xFE,0xFE]),
    bytes([0x1F,0x1F,0x1F,0x1F,0x0E,0x0E,0x0E,0x0E]),
    bytes([0xE0,0xE0,0xE0,0xE0,0xF1,0xF1,0xF1,0xF1]),
]

for wk in weak_keys:
    idx = data.find(wk)
    if idx >= 0:
        print(f"  DES weak key found at VA 0x{base+idx:08x}")
        # Show surrounding context
        ctx = data[max(0,idx-16):idx+32]
        for i in range(0, len(ctx), 8):
            chunk = ctx[i:i+8]
            print(f"    +{i:3d}: {chunk.hex(' ')}")

# Step 4: Look for the encrypt/decrypt entry points
# These are the functions that the application calls
# They would call DES_cbc_encrypt or similar

print("\n=== String-based function discovery ===")

# These strings are function names used for dynamic loading or error reporting
crypto_strings = [
    b'DES_set_key', b'DES_cbc_encrypt', b'DES_ecb_encrypt',
    b'DES_set_odd_parity', b'DES_key_sched',
    b'EVP_', b'CRYPTO_', b'OpenSSL',
    b'encrypt4', b'encrypt', b'decrypt',
    b'code4setEncrypt', b'code4encrypt',
    b'send', b'recv',
    b'Socket', b'Connect', b'Authorization',
]

for s in sorted(set(crypto_strings)):
    pos = 0
    count = 0
    while count < 3:
        idx = data.find(s, pos)
        if idx < 0:
            break
        if idx < 0x900000:
            # Check if this is the string (not just a substring in code)
            # Strings are typically null-terminated and at printable addresses
            va = base + idx
            if va >= 0x00a00000:  # Likely in the string/data section
                print(f"  \"{s.decode()}\" at VA 0x{va:08x}")
                # Show surrounding strings
                ctx_start = max(0, idx-20)
                ctx_end = min(len(data), idx+len(s)+40)
                ctx = data[ctx_start:ctx_end]
                # Extract the full string
                full_str_start = idx
                while full_str_start > 0 and data[full_str_start-1] == 0:
                    full_str_start -= 1
                full_str_end = idx + len(s)
                while full_str_end < len(data) and data[full_str_end] != 0:
                    full_str_end += 1
                full_str = data[full_str_start:full_str_end]
                if len(full_str) > len(s):
                    print(f"    Full: {full_str.decode(errors='replace')}")
        pos = idx + 1
        count += 1

# Step 5: Look at the region around the DES S-box for related functions
print("\n=== Code near DES S-box (VA 0x{:08x}) ===".format(base+sbox1_idx))
sbox_off = sbox1_idx
# Scan backward for function boundary
code_start = sbox_off
for back in range(1000):
    if sbox_off - back > 0:
        if data[sbox_off - back] == 0x55:  # push ebp
            if sbox_off - back - 1 < 0 or data[sbox_off - back - 1] in (0xC3, 0xC2, 0x90):
                code_start = sbox_off - back
                break

code = data[code_start:code_start+200]
print(f"  Code starts at VA 0x{base+code_start:08x}")
print(f"  First 64 bytes: {code[:64].hex()}")
# Check if it's actually code or data
if code[:2] == b'MZ' or code[0] > 0x60:
    print("  -> This appears to be DATA, not code (S-box table)")
    # The S-box table is data. The actual DES functions are elsewhere.
    # In a packed binary, the SSLeay code would be in the .MPRESS1 section

# Step 6: Check if there are any DES-related imports
print("\n=== Checking for crypto API imports ===")
# Windows CryptoAPI
for s in [b'CryptDeriveKey', b'CryptEncrypt', b'CryptDecrypt',
           b'CryptCreateHash', b'CryptHashData', b'CryptDestroyKey',
           b'ADVAPI32', b'crypt32', b'libeay32', b'ssleay32']:
    idx = data.find(s)
    if idx >= 0:
        print(f"  Found \"{s.decode()}\" at VA 0x{base+idx:08x}")

# Step 7: Most importantly - what is the actual encryption algorithm?
# The binary has SSLeay DES built in AND references to Windows CryptoAPI
# Let's figure out which one is actually used for TCP encryption

print("\n=== Encryption architecture analysis ===")
# The function names suggest:
# - code4setEncryptFileLow: sets up encryption
# - encrypt4encryptFileHook: hooks into encrypt4.dll
# - The encrypt4.dll is loaded dynamically

# The "encrypt4.dll" might be a custom wrapper around DES/AES
# If it fails to load, there's a fallback (the built-in SSLeay DES)

# Let's check what functions are exported/imported
# by looking at the import table

# Find the PE import directory
e_lfanew = struct.unpack('<I', data[0x3c:0x40])[0]
# Data directories are at optional_header + 96 for PE32
opt_hdr = e_lfanew + 24
data_dir = opt_hdr + 96
import_dir_rva = struct.unpack('<I', data[data_dir+8:data_dir+12])[0]
import_dir_size = struct.unpack('<I', data[data_dir+12:data_dir+16])[0]
print(f"  Import directory: RVA 0x{import_dir_rva:08x}, size 0x{import_dir_size:x}")

if import_dir_rva > 0 and import_dir_rva < len(data):
    # Parse import descriptors
    off = import_dir_rva
    dll_count = 0
    while off < len(data) - 20:
        thunk_rva = struct.unpack('<I', data[off+16:off+20])[0]
        if thunk_rva == 0:
            break
        name_rva = struct.unpack('<I', data[off+12:off+16])[0]
        if name_rva > 0 and name_rva < len(data):
            dll_name = b''
            i = name_rva
            while i < len(data) and data[i] != 0:
                dll_name += bytes([data[i]])
                i += 1
            dll_count += 1
            if any(x in dll_name.lower() for x in [b'crypto', b'ssl', b'advapi', b'wsock', b'ws2', b'encrypt']):
                print(f"  DLL: {dll_name.decode()} (thunk at 0x{thunk_rva:08x})")
        off += 20
        if dll_count > 50:
            break

    if dll_count == 0:
        print("  No imports found (import directory might be empty or relocated)")
