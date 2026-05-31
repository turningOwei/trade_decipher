#!/usr/bin/env python3
"""
Analyze MIN.DY2 data records to understand the timestamp format.
From assembly: the MIN handler (0x408E3C) extracts 3-bit fields from a bitstream.
But the actual data at 0x565400 looks like float32 values.

Strategy: Look at the raw bytes around 0x565400 and try to find:
1. The record structure (stride, field types)
2. The timestamp field format
3. How it maps to actual dates/times
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print(f"File size: {len(data)} bytes (0x{len(data):X})")

# From previous analysis:
# - Data at 0x565400 has float32 values
# - 7.20 (tick size) appears every 48 bytes
# - stride = 48 was identified
# - Records start with OHLC-like float values

# Let's dump the first few records in detail
base = 0x565400
stride = 48

print("\n=== First 20 records at stride=48 ===")
for rec in range(20):
    off = base + rec * stride
    raw = data[off:off+stride]
    # All as uint32
    u32s = struct.unpack_from('<12I', raw, 0)
    # As float32
    floats = struct.unpack_from('<12f', raw, 0)
    # As uint16
    u16s = struct.unpack_from('<24H', raw, 0)
    # As bytes
    bytes_list = list(raw)

    print(f"\n  [{rec:2d}] @0x{off:06X}:")
    print(f"    uint32: {' '.join(f'{v:08X}' for v in u32s[:8])}")
    print(f"    float:  {' '.join(f'{v:>10.1f}' for v in floats[:8])}")
    print(f"    uint16: {' '.join(f'{v:5d}' for v in u16s[:12])}")

# Also try: what if the record starts differently?
# Look for patterns: does a record start with a known marker?
# The assembly mentions [esi+0x14] as a write offset into the data buffer
# And the MIN handler calls 0x4090CA with (esi, 2, 3) twice

# Let's look at the data from a different angle:
# Check if there's a header before the float data
print("\n\n=== Bytes before 0x565400 ===")
for off in range(0x5653E0, 0x565410, 16):
    bytes_data = data[off:off+16]
    floats = []
    for i in range(0, 16, 4):
        v = struct.unpack_from('<f', data, off + i)[0]
        floats.append(v)
    hex_str = ' '.join(f'{b:02x}' for b in bytes_data)
    print(f"  @0x{off:06X}: {hex_str:<47s} | {' '.join(f'{v:>10.1f}' for v in floats)}")

# Look at the data differently: maybe the records aren't 48-byte aligned
# Let's find ALL occurrences of 7.20 and see the gap between them
print("\n\n=== All occurrences of 7.20 float in 0x565000-0x566000 ===")
target = struct.pack('<f', 7.20)
positions = []
pos = 0x565000
while True:
    idx = data.find(target, pos, 0x566000)
    if idx < 0:
        break
    positions.append(idx)
    pos = idx + 1

if positions:
    gaps = [positions[i+1] - positions[i] for i in range(len(positions)-1)]
    print(f"  Found {len(positions)} occurrences")
    print(f"  Gaps between occurrences: {set(gaps)}")
    from collections import Counter
    gap_counts = Counter(gaps)
    print(f"  Most common gap: {gap_counts.most_common(5)}")
    print(f"  First 10 positions: {[hex(p) for p in positions[:10]]}")

# Now: if the stride is 48 and 7.20 is at a fixed offset within each record,
# let's figure out where 7.20 sits within the record
print("\n\n=== Position of 7.20 within each 48-byte record ===")
base = 0x565400
for rec in range(10):
    off = base + rec * 48
    # Find 7.20 within this record
    for byte_off in range(48):
        if off + byte_off + 4 <= len(data):
            v = struct.unpack_from('<f', data, off + byte_off)[0]
            if abs(v - 7.20) < 0.001:
                print(f"  Record {rec}: 7.20 at byte offset +{byte_off}")
                break

# Now let's look at the structure from the bit-stream perspective
# The MIN handler extracts 3-bit fields. Let's see what happens if we
# treat the data as a bitstream
print("\n\n=== Bit-stream interpretation of first record ===")
rec_data = data[base:base+48]
# Read as bytes
print(f"  Raw bytes: {' '.join(f'{b:02x}' for b in rec_data)}")
# Try reading as bitstream: extract 3-bit values
bit_pos = 0
bit_values = []
for _ in range(20):
    byte_idx = bit_pos // 8
    bit_off = bit_pos % 8
    if byte_idx + 1 < len(rec_data):
        # Read 3 bits starting at bit_pos
        byte_val = rec_data[byte_idx]
        if bit_off + 3 <= 8:
            val = (byte_val >> bit_off) & 0x07
        else:
            # Spans two bytes
            byte_val2 = rec_data[byte_idx + 1]
            val = ((byte_val >> bit_off) | (byte_val2 << (8 - bit_off))) & 0x07
        bit_values.append(val)
        bit_pos += 3
print(f"  3-bit values: {bit_values}")

# Let's also look at the header section more carefully
# The header at offset 0 says:
# - magic(4) + sep(4) + bufSize(4) + stockCount(4) + field10(4) + recSize(4) + dataSize(4) + dataType(4)
print("\n\n=== Full header analysis ===")
header = struct.unpack_from('<8I', data, 0)
print(f"  magic:      0x{header[0]:08X}")
print(f"  sep:        0x{header[1]:08X}")
print(f"  bufSize:    {header[2]}")
print(f"  stockCount: {header[3]}")
print(f"  field10:    {header[4]}")
print(f"  recSize:    {header[5]}")
print(f"  dataSize:   {header[6]}")
print(f"  dataType:   {header[7]}")

# The field index starts at offset 0x20
# Each entry is 12 bytes: field_type(4) + name(4) + field3(4)
print("\n=== All field index entries ===")
for i in range(header[3]):
    off = 0x20 + i * 12
    field_type = struct.unpack_from('<I', data, off)[0]
    name_bytes = data[off+4:off+8]
    field3 = struct.unpack_from('<I', data, off+8)[0]
    try:
        name = name_bytes.decode('gbk').strip('\x00')
    except:
        name = name_bytes.hex()
    print(f"  [{i:2d}] @0x{off:03X}: type=0x{field_type:08X} ({field_type:>6d}) name={name:8s} field3=0x{field3:08X}")
