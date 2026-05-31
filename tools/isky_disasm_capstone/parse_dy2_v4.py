#!/usr/bin/env python3
"""
Parse MIN.DY2 with corrected understanding:
- 41-byte records (double anchor every 41 bytes)
- ad 7b e6 40 at offset +16 within each record = float32 7.202597
- Structure is 41 bytes with the float as an internal anchor
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# The first record starts at 0x5657A3
# 41-byte records with float32(7.202597) at offset +16
RECORD_START = 0x5657A3
RECORD_SIZE = 41

print("=== Parsing MIN.DY2 with 41-byte records ===\n")
print(f"Record start: 0x{RECORD_START:X}, Record size: {RECORD_SIZE}\n")

# Record structure hypothesis:
# Offset 0:   0xFF (marker, may not be present in all records)
# Offset 1:   1 byte (type/sequence)
# Offset 2-3: uint16 LE (count or ID)
# Offset 4-5: uint16 LE
# Offset 6-11: 6 bytes
# Offset 12-15: 4 bytes (repeating pattern: 33 33 33 33, 44 44 44 44, etc.)
# Offset 16-19: float32 = 7.202597 (ad 7b e6 40) - bar timestamp/index?
# Offset 20-40: 21 bytes (OHLCV data?)

for rec_idx in range(64):
    base = RECORD_START + rec_idx * RECORD_SIZE
    if base + RECORD_SIZE > len(data):
        break

    rec = data[base:base + RECORD_SIZE]

    # Parse header bytes
    marker = rec[0]
    type_byte = rec[1]
    count1 = struct.unpack_from('<H', rec, 2)[0]
    count2 = struct.unpack_from('<H', rec, 4)[0]

    # Bytes 6-11
    b6_11 = rec[6:12].hex(' ')

    # Bytes 12-15 (the repeating 4-byte pattern)
    b12_15 = rec[12:16].hex(' ')
    b12_15_u32 = struct.unpack_from('<I', rec, 12)[0]

    # Float32 at offset 16
    f16 = struct.unpack_from('<f', rec, 16)[0]

    # Bytes 20-40 as 4-byte groups
    vals_20_40 = []
    for off in range(20, 40, 4):
        if off + 4 <= RECORD_SIZE:
            u32 = struct.unpack_from('<I', rec, off)[0]
            f32 = struct.unpack_from('<f', rec, off)[0]
            vals_20_40.append((u32, f32))

    # Bytes 20-40 as 2-byte groups
    vals_16 = []
    for off in range(20, 40, 2):
        if off + 2 <= RECORD_SIZE:
            u16 = struct.unpack_from('<H', rec, off)[0]
            vals_16.append(u16)

    print(f"[{rec_idx:3d}] @0x{base:06X} | hdr={rec[0]:02X} {rec[1]:02X} "
          f"cnt1={count1:5d} cnt2={count2:5d} | "
          f"b12-15={b12_15} (u32={b12_15_u32}) | "
          f"f16={f16:.6f} | "
          f"20-39 u16: {vals_16[:5]}")

print(f"\n{'='*80}")
print("=== Detailed first 5 records ===")
print(f"{'='*80}\n")

for rec_idx in range(5):
    base = RECORD_START + rec_idx * RECORD_SIZE
    rec = data[base:base + RECORD_SIZE]

    print(f"--- Record {rec_idx} at 0x{base:06X} ---")
    for i in range(0, len(rec), 8):
        chunk = rec[i:i+8]
        h = chunk.hex(' ')
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)

        # Parse as different types
        types = ""
        if i + 4 <= len(rec):
            u32 = struct.unpack_from('<I', rec, i)[0]
            f32 = struct.unpack_from('<f', rec, i)[0]
            types += f" u32={u32} f32={f32:.6f}"
        if i + 8 <= len(rec):
            d64 = struct.unpack_from('<d', rec, i)[0]
            types += f" f64={d64:.6f}"

        print(f"  +{i:2d}: {h:<23s} {a}{types}")
    print()

# Now let's look at the 4-byte groups in bytes 24-39 more carefully
# These seem to contain price-related data
print(f"{'='*80}")
print("=== Focus on bytes 24-39 (likely OHLCV encoding) ===")
print(f"{'='*80}\n")

print(f"{'Rec':>4s} {'+24-27 (u32/f32)':>20s} {'+28-31 (u32/f32)':>20s} "
      f"+32-35 (u32/f32) {'+36-39 (u32/f32)':>20s}")
print("-" * 100)

for rec_idx in range(32):
    base = RECORD_START + rec_idx * RECORD_SIZE
    rec = data[base:base + RECORD_SIZE]

    parts = []
    for off in [24, 28, 32, 36]:
        if off + 4 <= len(rec):
            u32 = struct.unpack_from('<I', rec, off)[0]
            f32 = struct.unpack_from('<f', rec, off)[0]
            parts.append(f"{u32:10d}/{f32:10.4f}")
        else:
            parts.append("N/A")

    print(f"{rec_idx:4d}  {parts[0]:>20s} {parts[1]:>20s} {parts[2]:>20s} {parts[3]:>20s}")
