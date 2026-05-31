import struct
import math

data = open('f:/code/trade_decipher/data/isky_full_dump.bin', 'rb').read()
base = 0x00400000

# Step 1: Find SAVEKEY and examine surrounding memory
savekey_idx = data.find(b'SAVEKEY')
if savekey_idx >= 0:
    print(f'=== SAVEKEY region (dump offset 0x{savekey_idx:06x}, VA 0x{base+savekey_idx:08x}) ===')
    # Dump a large region around it
    region_start = savekey_idx - 0x200
    if region_start < 0:
        region_start = 0
    region_end = savekey_idx + 0x400
    region = data[region_start:region_end]

    # Extract all strings
    print('\nStrings in SAVEKEY region:')
    current = b''
    start_off = 0
    for i, c in enumerate(region):
        if 0x20 <= c < 0x7F:
            if len(current) == 0:
                start_off = i
            current += bytes([c])
        else:
            if len(current) >= 3:
                print(f'  +0x{region_start+start_off:06x}: {current.decode()}')
            current = b''
    if len(current) >= 3:
        print(f'  +0x{region_start+len(region)-len(current):06x}: {current.decode()}')

# Step 2: Find GEDEBDDEJDGDCECEAAPL
ged_idx = data.find(b'GEDEBDDEJDGDCECEAAPL')
if ged_idx >= 0:
    print(f'\n=== GEDEBDDEJDGDCECEAAPL at dump offset 0x{ged_idx:06x} (VA 0x{base+ged_idx:08x}) ===')
    context = data[max(0, ged_idx-64):ged_idx+64]
    print(f'  Context: {context}')
else:
    print('\nGEDEBDDEJDGDCECEAAPL not found in dump')

# Step 3: Search for DES key patterns
# DES keys: 8 bytes, each byte has odd parity
print('\n=== Searching for valid DES key bytes in PRIVATE memory ===')

# First, find PRIVATE memory regions by scanning the memory
# The packed IMAGE is 0x400000 to 0x00d91000
# PRIVATE regions would be at higher addresses or in different ranges

# Let's scan the entire dump for 8-byte blocks that look like DES keys
def is_valid_des_key_byte(b):
    """DES key bytes have odd parity"""
    ones = bin(b).count('1')
    return ones % 2 == 1

# Scan regions for potential DES keys
# Focus on regions that are not just strings or zeros
candidate_regions = [
    (0x600000, 0x700000, 'Config region'),
    (0x700000, 0x800000, 'Code/data region'),
    (0x800000, 0x900000, 'Code region'),
]

for start, end, name in candidate_regions:
    region_data = data[start:end]
    # Look for 8-byte sequences where all bytes have odd parity
    key_count = 0
    i = 0
    while i + 8 <= len(region_data):
        block = region_data[i:i+8]
        if all(is_valid_des_key_byte(b) for b in block) and not all(b == 0 for b in block) and not all(b == 0xFF for b in block):
            # This could be a DES key - but there are many false positives
            # Only report if nearby there are crypto-related strings
            nearby = region_data[max(0,i-64):i+64]
            has_crypto = any(s in nearby for s in [b'key', b'Key', b'KEY', b'crypt', b'encrypt', b'decrypt', b'DES', b'SAVE'])
            if has_crypto and key_count < 5:
                offset = start + i
                print(f'  VA 0x{base+offset:08x}: {block.hex()} (near crypto context)')
                key_count += 1
                # Show surrounding bytes
                ctx_start = max(0, i-16)
                ctx_end = min(len(region_data), i+24)
                ctx = region_data[ctx_start:ctx_end]
                print(f'    Context: {ctx.hex()}')
        i += 1

# Step 4: Search for specific known patterns
print('\n=== Searching for specific key-related patterns ===')

# Search for the A-P encoded string value
ap_string = b'GEDEBDDEJDGDCECEAAPL'
print(f'  Looking for: {ap_string}')
idx = data.find(ap_string)
if idx >= 0:
    print(f'    Found at dump offset 0x{idx:06x} (VA 0x{base+idx:08x})')
    # Check what type of encoding this is
    # A-P encoding: each letter A-P maps to a 4-bit nibble
    # 20 chars -> 20 nibbles -> 10 bytes
    decoded = []
    for c in ap_string:
        if ord('A') <= c <= ord('P'):
            decoded.append(c - ord('A'))
    print(f'    A-P decoded nibbles: {decoded}')
    # Combine into bytes
    key_bytes = []
    for i in range(0, len(decoded), 2):
        if i+1 < len(decoded):
            key_bytes.append((decoded[i] << 4) | decoded[i+1])
    print(f'    Potential key bytes: {bytes(key_bytes).hex()}')
    print(f'    Key length: {len(key_bytes)} bytes')
    # Check DES parity
    for i, b in enumerate(key_bytes):
        ones = bin(b).count('1')
        parity = 'odd' if ones % 2 == 1 else 'EVEN(BAD)'
        print(f'      Byte[{i}] = 0x{b:02x} ({b:3d}) parity={parity}')

# Step 5: Search for DES expanded key tables
# DES key schedule creates 16 subkeys, each 8 bytes
# Look for patterns that might be expanded DES keys
print('\n=== Searching for DES key schedule patterns ===')

# The SSLeay/OpenSSL DES implementation stores expanded keys as
# two 32-bit values per round (16 rounds = 32 words = 128 bytes)
# Look for a 128-byte region with high entropy

def shannon_entropy(block):
    freq = {}
    for b in block:
        freq[b] = freq.get(b, 0) + 1
    entropy = 0
    for count in freq.values():
        p = count / len(block)
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy

# Scan for 128-byte blocks with entropy > 5.5 (high entropy = likely key material)
print('Scanning for high-entropy 128-byte blocks (potential DES expanded keys)...')
high_entropy_regions = []
for i in range(0, len(data) - 128, 16):
    block = data[i:i+128]
    ent = shannon_entropy(block)
    if ent > 6.0:
        # Check if this is in the IMAGE region (not just compressed code)
        if i < 0x900000:
            # Could be crypto key material
            high_entropy_regions.append((i, ent))

print(f'  Found {len(high_entropy_regions)} high-entropy blocks')
for off, ent in sorted(high_entropy_regions, key=lambda x: -x[1])[:15]:
    block = data[off:off+16]
    print(f'    VA 0x{base+off:08x}: entropy={ent:.2f} first16={block.hex()}')

# Step 6: Look for network buffers (encrypted traffic)
print('\n=== Searching for potential encrypted network buffers ===')
# Encrypted data often has high entropy and is stored in heap
# Look for PRIVATE-like memory regions

# Check if there are regions beyond the IMAGE
if len(data) > 0x900000:
    extra = data[0x900000:]
    print(f'  Data beyond IMAGE: {len(extra)} bytes')
    ent = shannon_entropy(extra[:1024])
    print(f'  Entropy of first 1K beyond IMAGE: {ent:.2f}')
else:
    print(f'  Dump is exactly IMAGE size (0x{len(data):x})')

# Step 7: Look for the actual DES_set_key or DES_encrypt function code
print('\n=== Searching for DES implementation code ===')

# SSLeay DES has distinctive instruction patterns
# DES_set_key_unweak checks for weak keys and builds the schedule
# Look for the DES S-boxes (8 tables of 64 32-bit entries each)

# SSLeay DES_Sbox is typically stored as:
# S-box 1: 64 entries, each 32 bits
# These have specific known values
# S-box 1 first entries: 0x01010400, 0x00000000, 0x00010000, 0x01010404, ...

# Search for the S-box pattern
des_sbox1_start = bytes([0x01, 0x01, 0x04, 0x00])
idx = data.find(des_sbox1_start)
if idx >= 0:
    print(f'  DES S-box 1 found at dump offset 0x{idx:06x} (VA 0x{base+idx:08x})')
    # Verify by checking next few entries
    sbox_data = data[idx:idx+32]
    print(f'    First 32 bytes: {sbox_data.hex()}')
else:
    print('  DES S-box 1 NOT found')

# Also try the big-endian version
des_sbox1_be = bytes([0x00, 0x04, 0x01, 0x01])
idx = data.find(des_sbox1_be)
if idx >= 0:
    print(f'  DES S-box 1 (BE) found at dump offset 0x{idx:06x} (VA 0x{base+idx:08x})')

# Try searching for the SSLeay copyright string pattern
for s in [b'SSLeay', b'Eric Young', b'Tim Hudson', b'CRYPTO', b'des_enc']:
    idx = data.find(s)
    if idx >= 0:
        print(f'  Found "{s.decode()}" at dump offset 0x{idx:06x}')
