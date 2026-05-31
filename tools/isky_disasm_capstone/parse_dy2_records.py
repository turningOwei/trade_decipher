#!/usr/bin/env python3
"""
Parse MIN.DY2 actual data records starting at 0x5657A3.
Key observation from gap analysis:
  - 660 byte gap between first two 0xFF markers = 16 * 41.25
  - Most common gaps: 4 (747), 29 (482), 8 (363), 41 (320)
  - 41-byte gap = 320 occurrences (likely record size)

Looking at hex dump, each record appears to be:
  [3-byte marker (ff XX YY)] [2-byte count LE] [3-byte Z] [5 zeros]
  [8-byte double (always ad 7b e6 40 = ~47.96?)]
  [6x 3-byte values (OHLCV as encoded floats)]
  [2-byte volume LE] [3-byte end marker]

Total = 3 + 2 + 3 + 5 + 8 + 18 + 2 + 3 = 44? No...

Let me just dump individual records and check.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# Start at first 0xFF
start = 0x5657A3

print("=== Record-by-record analysis ===\n")

# Based on visual inspection of hex dump:
# Each record seems to follow this pattern:
# Byte 0:    ff (optional, not all records have it)
# Byte 0-2:  marker (ff XX YY or just XX YY ZZ)
# Byte 3-4:  count (LE uint16)
# Byte 5-7:  unknown (3 bytes)
# Byte 8-12: 5 zero bytes
# Byte 13-20: 8-byte double
# Byte 21-38: 6x 3-byte values
# Byte 39-40: 2-byte volume
# Byte 41-43: 3-byte end marker?

# Actually, let me first check: what's the consistent spacing?
# Looking at the hex dump from Pair 0 (0x5657A3, gap=660):

# Record 0: 0x5657A3 ff 0c 4b 80 ...
# Record 1: 0x5657C8 80 05 48 ...

# The distance 0x5657C8 - 0x5657A3 = 0x25 = 37

# Let me check if records are 37 bytes apart
# 660 / 37 = 17.8... no

# Let me look more carefully at the pattern.
# The key repeating unit is:
# [ad 7b e6 40] = double at a consistent offset
# This appears every 41 bytes: 660 / 16 = 41.25 (not exact)
# Or: count how many times [ad 7b e6 40] appears

positions_double = []
pos = start
while True:
    idx = data.find(b'\xad\x7b\xe6\x40', pos, pos + 2000)
    if idx == -1 or idx - start > 700:
        break
    positions_double.append(idx)
    pos = idx + 1

print(f"Occurrences of 0xAD7BE640 in first 700 bytes: {len(positions_double)}")
for i, p in enumerate(positions_double):
    if i > 0:
        gap = p - positions_double[i-1]
        print(f"  [{i}] offset 0x{p:06X} (+{gap} from previous)")
    else:
        print(f"  [{i}] offset 0x{p:06X}")

# The spacing between these doubles should be the record size.
if len(positions_double) >= 2:
    record_size = positions_double[1] - positions_double[0]
    print(f"\nRecord size from double spacing: {record_size} bytes")
    print(f"Records in 660-byte gap: {660 / record_size:.2f}")

# Now parse using the identified record size
print(f"\n{'='*60}")
print(f"=== Parsing records (starting at 0x{start:X}) ===")
print(f"{'='*60}\n")

# Let me try different record sizes and see which gives consistent data
for rec_size in [41, 42, 44, 45, 48, 50, 55, 60]:
    print(f"\n--- Trying record_size = {rec_size} ---")
    for rec_idx in range(16):
        offset = start + rec_idx * rec_size
        if offset + 40 > len(data):
            break

        # Look for the double marker
        chunk = data[offset:offset+rec_size]
        double_idx = chunk.find(b'\xad\x7b\xe6\x40')
        if double_idx == -1:
            # Try without the leading byte
            double_idx = chunk[1:].find(b'\xad\x7b\xe6\x40')
            if double_idx >= 0:
                double_idx += 1

        if double_idx >= 0:
            double_val = struct.unpack_from('<d', chunk, double_idx)[0]
            ohlc_bytes = chunk[double_idx+8:double_idx+8+24]

            # Parse 3-byte values as little-endian with implied leading zero
            ohlc_vals = []
            for j in range(0, 24, 3):
                if j + 3 <= len(ohlc_bytes):
                    val = struct.unpack_from('<I', b'\x00' + ohlc_bytes[j:j+3], 0)[0]
                    # Interpret as float32
                    fval = struct.unpack('<f', struct.pack('<I', val))[0]
                    ohlc_vals.append(fval)

            # Volume (2 bytes after OHLC)
            vol_offset = double_idx + 8 + 24
            if vol_offset + 2 <= len(chunk):
                vol = struct.unpack_from('<H', chunk, vol_offset)[0]
                print(f"  [{rec_idx:2d}] @0x{offset:06X} double={double_val:.4f} "
                      f"OHLC={ohlc_vals[0]:.4f} {ohlc_vals[1]:.4f} {ohlc_vals[2]:.4f} {ohlc_vals[3]:.4f} "
                      f"vol={vol}")
            else:
                print(f"  [{rec_idx:2d}] @0x{offset:06X} double={double_val:.4f} "
                      f"OHLC={ohlc_vals[0]:.4f} {ohlc_vals[1]:.4f} {ohlc_vals[2]:.4f} {ohlc_vals[3]:.4f}")
        else:
            print(f"  [{rec_idx:2d}] @0x{offset:06X} no double marker found: {chunk[:20].hex(' ')}")
