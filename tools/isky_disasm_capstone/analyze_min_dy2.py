#!/usr/bin/env python3
"""
Analyze MIN.DY2 file structure:
1. Scan for 0xFF markers (record boundaries)
2. Dump record types and sizes
3. Extract first few records to see field patterns
This helps correlate field indices with OHLCV values.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print(f"File size: {len(data)} bytes (0x{len(data):X})")
print(f"First 16 bytes: {data[:16].hex(' ')}")
print()

# ============================================================
# 1. Scan for 0xFF markers
# ============================================================
markers = []
pos = 0
while pos < len(data):
    idx = data.find(b'\xff', pos)
    if idx == -1:
        break
    if idx + 3 < len(data):
        marker_type = struct.unpack_from('<H', data, idx+2)[0]
        markers.append((idx, marker_type))
    pos = idx + 1

print(f"Total 0xFF markers found: {len(markers)}")
print()

# Show first 30 markers
print("=== First 30 markers ===")
for i, (offset, mtype) in enumerate(markers[:30]):
    # Look at surrounding bytes
    chunk = data[offset:offset+0x20]
    hex_str = chunk.hex(' ')
    print(f"  [{i:2d}] offset=0x{offset:06X} type=0x{mtype:04X}  {hex_str}")

# ============================================================
# 2. Group by marker type
# ============================================================
print("\n=== Marker type distribution ===")
from collections import Counter
type_counts = Counter(mtype for _, mtype in markers)
for mtype, count in sorted(type_counts.items(), key=lambda x: -x[1]):
    print(f"  0x{mtype:04X}: {count} occurrences")

# ============================================================
# 3. Look at 0xDAFF markers specifically (these contain sub-records)
# ============================================================
print("\n=== 0xDAFF markers (sub-record containers) ===")
daff_markers = [(off, mt) for off, mt in markers if mt == 0xDAFF]
for i, (offset, mtype) in enumerate(daff_markers[:10]):
    chunk = data[offset:offset+0x50]
    hex_str = chunk.hex(' ')
    print(f"  [{i}] offset=0x{offset:06X}")
    print(f"      {hex_str}")
    # Parse sub-record count at offset+4
    if offset + 5 < len(data):
        sub_count = data[offset+4]
        print(f"      sub_record_count = {sub_count}")
    print()

# ============================================================
# 4. Look at 0xC0FF-0xC3FF markers (field metadata)
# ============================================================
print("\n=== C0FF-C3FF markers (field metadata) ===")
c_markers = [(off, mt) for off, mt in markers if 0xC0FF <= mt <= 0xC3FF]
for i, (offset, mtype) in enumerate(c_markers[:15]):
    chunk = data[offset:offset+0x20]
    hex_str = chunk.hex(' ')
    # Parse fields per COMPLETE_SOURCE_ANALYSIS.md:
    # [esi+2] = type word (already have)
    # [esi+4] = offset (big-endian)
    # [esi+8] = size (big-endian)
    # [esi+0xC] = step param
    if offset + 0x14 <= len(data):
        field_offset = struct.unpack_from('>I', data, offset+4)[0]
        field_size = struct.unpack_from('>I', data, offset+8)[0]
        step_param = struct.unpack_from('<I', data, offset+0xC)[0]
        print(f"  [{i}] offset=0x{offset:06X} type=0x{mtype:04X}")
        print(f"      field_offset=0x{field_offset:X} field_size=0x{field_size:X} step=0x{step_param:X}")
        print(f"      {hex_str}")
    print()

# ============================================================
# 5. Look at data right after 0xDAFF marker (sub-record area)
# ============================================================
print("\n=== Sub-record data after first 0xDAFF ===")
if daff_markers:
    first_daff = daff_markers[0][0]
    # Sub-records start at offset+5
    sub_start = first_daff + 5
    sub_count = data[first_daff+4]
    print(f"  Sub-record count: {sub_count}")
    print(f"  Data at sub_start (0x{sub_start:X}):")

    # Each sub-record seems to be ~32 bytes based on analysis
    for j in range(min(sub_count, 10)):
        rec_off = sub_start + j * 32
        if rec_off + 32 <= len(data):
            rec = data[rec_off:rec_off+32]
            print(f"    sub[{j}] @ 0x{rec_off:X}: {rec.hex(' ')}")
            # Try to parse as float32
            for k in range(0, 32, 4):
                val32 = struct.unpack_from('<f', rec, k)[0]
                val32u = struct.unpack_from('<I', rec, k)[0]
                print(f"      +0x{k:02X}: float32={val32:12.6f}  uint32=0x{val32u:08X}")
