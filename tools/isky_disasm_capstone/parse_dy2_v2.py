#!/usr/bin/env python3
"""
Parse MIN.DY2 records aligned to the 41-byte repeating double marker.
The double 0xAD7BE640 (~47.96) appears every 41 bytes starting at 0x5657B3.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# Double anchor position (first occurrence)
double_anchor = 0x5657B3
RECORD_SIZE = 41

# Record layout hypothesis (41 bytes total, anchored on double):
# Bytes relative to double:
#   [-16..-1]: 16 bytes before double (header + marker + metadata)
#   [0..7]:    double value (the anchor: 0x40E67BAD ≈ 47.96)
#   [8..31]:   24 bytes = 6 x 3-byte values (OHLC + 2 extra?)
#   [32..40]:  9 bytes (volume + time + other?)

print("=== Parsing 41-byte records aligned to double anchor ===\n")

for rec_idx in range(32):
    base = double_anchor + rec_idx * RECORD_SIZE
    if base + RECORD_SIZE > len(data):
        break

    rec = data[base - 16 : base + RECORD_SIZE]  # full record = 57 bytes? No...

    # Let's just dump each 41-byte block with the double at a known offset
    rec = data[base : base + RECORD_SIZE]

    # Double is at offset 0 within this block
    d_val = struct.unpack_from('<d', rec, 0)[0]

    # After the double: 41 - 8 = 33 bytes
    after = rec[8:]

    # Parse 3-byte groups from after-double
    groups_3 = []
    for i in range(0, min(24, len(after)), 3):
        raw = after[i:i+3]
        # Interpret as little-endian uint24 padded to 32
        val32 = raw[0] | (raw[1] << 8) | (raw[2] << 16)
        # As float32
        fval = struct.unpack('<f', struct.pack('<I', val32))[0]
        groups_3.append(fval)

    # Remaining bytes after 6 groups (24 bytes)
    remaining = after[24:]
    rem_hex = remaining.hex(' ')

    print(f"[{rec_idx:3d}] 0x{base:06X} | double={d_val:.6f} | "
          f"3B vals: {', '.join(f'{v:.6f}' for v in groups_3)} | "
          f"rem({len(remaining)}): {rem_hex}")

print(f"\n{'='*80}")
print("=== Detailed breakdown of first 3 records ===")
print(f"{'='*80}\n")

for rec_idx in range(3):
    base = double_anchor + rec_idx * RECORD_SIZE
    rec = data[base : base + RECORD_SIZE]

    print(f"--- Record {rec_idx} at 0x{base:06X} (41 bytes) ---")

    # Full hex dump
    for i in range(0, len(rec), 16):
        chunk = rec[i:i+16]
        h = chunk.hex(' ')
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  +{i:3d}: {h:<48s} {a}")

    # Parse each field systematically
    d_val = struct.unpack_from('<d', rec, 0)[0]
    print(f"  [0-7]   double: {d_val:.6f}")

    # Bytes 8-31: 8 groups of 3 bytes
    for g in range(8):
        offset = 8 + g * 3
        if offset + 3 > len(rec):
            break
        raw = rec[offset:offset+3]
        val32 = raw[0] | (raw[1] << 8) | (raw[2] << 16)
        fval = struct.unpack('<f', struct.pack('<I', val32))[0]
        print(f"  [{offset}-{offset+2}] bytes={raw.hex(' ')} → int={val32} → float={fval:.6f}")

    # Bytes 32-40: remaining
    rem = rec[32:]
    print(f"  [32-40] remaining: {rem.hex(' ')}")
    if len(rem) >= 2:
        u16 = struct.unpack_from('<H', rem, 0)[0]
        print(f"           uint16[32]: {u16}")
    if len(rem) >= 4:
        u32 = struct.unpack_from('<I', rem, 0)[0]
        print(f"           uint32[32]: 0x{u32:08X} ({u32})")
    if len(rem) >= 4:
        f32 = struct.unpack_from('<f', rem, 4)[0]
        print(f"           float32[36]: {f32:.6f}")
    print()
