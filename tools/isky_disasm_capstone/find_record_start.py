#!/usr/bin/env python3
"""
Find the start of the 80-byte record data in MIN.DY2.
The autocorrelation shows 80-byte stride. Let's find where the repeating pattern begins.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

RECORD_SIZE = 80

# ============================================================
# 1. Find where the 80-byte repeating pattern starts
# ============================================================
print("=== Finding the start of 80-byte repeating pattern ===\n")

# Scan from 0x20C, check if each position starts an 80-byte record
# by looking for the signature pattern (0x44CA or 0x44C9 sequences)

# From the hex dump, records contain sequences like:
# 00 CA 44, 40 CA 44, 80 CA 44, C0 CA 44 (3-byte groups)
# and AD 7B E6 40 (a float32)

# Let's find where the data becomes non-zero and has record-like structure
search_start = 0x20C

# Find first cluster of non-zero bytes (not just sparse non-zero bytes)
def is_record_like(offset, data):
    """Check if data at offset looks like an 80-byte record."""
    if offset + RECORD_SIZE > len(data):
        return False

    rec = data[offset:offset+RECORD_SIZE]

    # Count non-zero bytes
    non_zero = sum(1 for b in rec if b != 0)
    if non_zero < 20:  # Records should have significant non-zero content
        return False

    # Check for the float32 pattern AD 7B E6 40 or similar
    has_float = b'\xad\x7b\xe6\x40' in rec or b'\xad\x7b\xe6\x40' in rec

    # Check for 3-byte sequences ending in 0x44 (price encoding)
    ca_count = 0
    for i in range(len(rec) - 2):
        if rec[i+1:i+3] in (b'\xca\x44', b'\xc9\x44', b'\xcb\x44', b'\xc8\x44'):
            ca_count += 1

    return non_zero > 20 and (has_float or ca_count >= 3)

# Scan for the start of record-like data
print("Scanning for first record-like data...")
first_record = -1
for offset in range(0x20C, 0x600000, 4):  # Step by 4 for speed
    if is_record_like(offset, data):
        # Verify by checking the next few positions at 80-byte stride
        count = 0
        for j in range(5):
            if is_record_like(offset + j * RECORD_SIZE, data):
                count += 1
        if count >= 3:
            first_record = offset
            break

if first_record >= 0:
    print(f"First record-like data at: 0x{first_record:06X}")
    print()

    # Show the first few records
    print("=== First 5 records (80 bytes each) ===\n")
    for rec_idx in range(5):
        offset = first_record + rec_idx * RECORD_SIZE
        rec = data[offset:offset + RECORD_SIZE]
        print(f"--- Record {rec_idx} at 0x{offset:06X} ---")
        for i in range(0, 80, 16):
            chunk = rec[i:i+16]
            hex_str = chunk.hex(' ')
            ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print(f"  +{i:3d}: {hex_str:<48s} {ascii_str}")

        # Parse fields
        print("  Fields:")
        # Try uint16 at various offsets
        for off in [0, 2, 4, 6, 8, 10, 12, 14]:
            u16 = struct.unpack_from('<H', rec, off)[0]
            print(f"    u16[{off:2d}] = 0x{u16:04X} ({u16})", end="")
            # Check if it's a known float pattern
            if off + 2 <= 78:
                if rec[off:off+2] in (b'\xca\x44', b'\xc9\x44', b'\xcb\x44'):
                    f32 = struct.unpack('<f', bytes([0x00, 0x00]) + rec[off:off+2])[0]
                    print(f"  [float32 partial: {f32:.4f}]", end="")
            print()

        # Float32 values
        for off in [0, 4, 8, 12, 16, 20, 24, 28]:
            f32 = struct.unpack_from('<f', rec, off)[0]
            if 0.001 < abs(f32) < 1000000:
                print(f"    f32[{off:2d}] = {f32:.6f}")

        # Double values
        for off in [0, 8, 16, 24, 32, 40, 48, 56, 64, 72]:
            d64 = struct.unpack_from('<d', rec, off)[0]
            if 0.001 < abs(d64) < 10000000:
                print(f"    f64[{off:2d}] = {d64:.6f}")

        print()
else:
    print("No record-like data found in first 6MB")

    # Show what IS in the data
    print("\nNon-zero data between 0x20C and 0x5657A3:")
    for i in range(0x20C, 0x5657A3, 16):
        chunk = data[i:i+16]
        if all(b == 0 for b in chunk):
            continue
        hex_str = chunk.hex(' ')
        print(f"  0x{i:06X}: {hex_str}")
