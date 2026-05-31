#!/usr/bin/env python3
"""
Follow the EXACT code flow from entry point (0x406339):
1. Open file
2. Read data into 0x10000 buffer
3. Main loop: scan 0xFF, dispatch by type
4. Trace ALL 0xC0FF-0xC3FF and 0xDAFF markers (the ones the code actually processes)
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print(f"File size: {len(data)} bytes (0x{len(data):X})")

# ============================================================
# Step 1: Parse file header (from 0x406339 code)
# ============================================================
print("\n=== File Header ===")
magic = struct.unpack_from('<I', data, 0)[0]
sep = data[4:8]
buf_size = struct.unpack_from('<I', data, 8)[0]
stock_count = struct.unpack_from('<I', data, 12)[0]
field_10 = struct.unpack_from('<I', data, 16)[0]
rec_size = struct.unpack_from('<I', data, 20)[0]
data_size = struct.unpack_from('<I', data, 24)[0]
data_type = struct.unpack_from('<I', data, 28)[0]
file_size = struct.unpack_from('<I', data, 32)[0]

print(f"  Magic: {magic}")
print(f"  Separator: {sep}")
print(f"  BufferSize: 0x{buf_size:X} ({buf_size})")
print(f"  StockCount: {stock_count}")
print(f"  Field10: 0x{field_10:X}")
print(f"  RecSize: 0x{rec_size:X} ({rec_size})")
print(f"  DataSize: 0x{data_size:X} ({data_size})")
print(f"  DataType: {data_type}")
print(f"  FileSize: 0x{file_size:X} ({file_size})")

# ============================================================
# Step 2: Parse field index (starts at offset 0x20, 12 bytes each)
# ============================================================
print(f"\n=== Field Index ({stock_count} entries, 12 bytes each) ===")
fields = []
for i in range(stock_count):
    off = 0x20 + i * 12
    if off + 12 > len(data):
        break
    f_rec_count = struct.unpack_from('<I', data, off)[0]
    f_name = data[off+4:off+8]
    f_field3 = struct.unpack_from('<I', data, off+8)[0]
    fields.append((f_rec_count, f_name, f_field3))
    print(f"  [{i:2d}] @0x{off:03X}: recCount={f_rec_count:<12d} name={f_name.hex(' ')} field3=0x{f_field3:X}")

# ============================================================
# Step 3: Find stock index entries (after fields, variable)
# The code at 0x405DA9 compares [esi+4] with JPEG magic (0xAB25A0)
# Let me scan the file structure to find where stock data starts
# ============================================================
print(f"\n=== Data after fields ===")
data_start = 0x20 + stock_count * 12
print(f"  Data starts at offset 0x{data_start:X}")
print(f"  First 64 bytes: {data[data_start:data_start+64].hex(' ')}")

# ============================================================
# Step 4: Follow EXACT main loop logic
# The main loop at 0x4058C7 scans for 0xFF bytes
# For each 0xFF found:
#   - Read [esi+2] as word, byte-swap → type
#   - Check type ranges
#
# Let me find ALL markers with types 0xC000-0xC3FF and 0xDAFF
# (after byte-swap, these would be 0x00C0-0xFFC3 and 0xFFDA)
# ============================================================
print(f"\n=== Scanning for markers the code actually processes ===")

# The code reads word at [esi+2], byte-swaps it
# So raw bytes at offset+2:offset+4 are LE type word
# After BSWAP: type = ((raw >> 8) | (raw << 8)) & 0xFFFF
# The code then checks high byte of the swapped type

# Per the analysis, the types checked are:
# 0xC0FF ~ 0xC3FF → these are the swapped values
# 0xDAFF → swapped value
# So raw LE values would be 0xFFC0 ~ 0xFFC3 and 0xFFDA

# But wait - looking at the raw data, most markers have types like 0x804B, 0x0048
# After byte-swap: 0x4B80, 0x4800
# The code checks (type >> 8):
#   0x4B80 >> 8 = 0x4B → not in known ranges → skipped
#   0x4800 >> 8 = 0x48 → not in known ranges → skipped

# Let me find markers that WOULD match
pos = 0
processed_markers = []  # Markers that match code dispatch
all_markers = []

while pos < len(data):
    idx = data.find(b'\xff', pos)
    if idx == -1:
        break
    if idx + 3 < len(data):
        raw_type = struct.unpack_from('<H', data, idx+2)[0]
        swapped_type = ((raw_type >> 8) | (raw_type << 8)) & 0xFFFF
        high_byte = (swapped_type >> 8) & 0xFF
        all_markers.append((idx, raw_type, swapped_type, high_byte))

        # Check if this matches a code dispatch case
        is_processed = False
        if 0xC0 <= high_byte <= 0xC3:
            is_processed = True  # Record metadata
        elif high_byte == 0xDA:
            is_processed = True  # Complex handler
        elif high_byte in (0x00, 0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xCA, 0xCB, 0xFF):
            is_processed = True  # Skip cases

        if is_processed:
            processed_markers.append((idx, raw_type, swapped_type, high_byte))

    pos = idx + 1

print(f"Total 0xFF markers: {len(all_markers)}")
print(f"Markers matching code dispatch: {len(processed_markers)}")

# Show processed markers
print(f"\n=== Processed markers (matching code dispatch) ===")
for i, (off, raw, swp, hb) in enumerate(processed_markers[:20]):
    print(f"  [{i:2d}] offset=0x{off:06X} raw=0x{raw:04X} swapped=0x{swp:04X} high=0x{hb:02X}")
    # Show data around marker
    chunk = data[off:off+0x30]
    print(f"       {chunk.hex(' ')}")

# ============================================================
# Step 5: If very few markers match, the file structure
# might be different from what the code expects.
# Let me check if the data is actually organized differently.
# ============================================================
print(f"\n=== High byte distribution of ALL markers ===")
from collections import Counter
hb_counts = Counter(hb for _, _, _, hb in all_markers)
for hb, count in sorted(hb_counts.items(), key=lambda x: -x[1]):
    label = "PROCESSED" if (0xC0 <= hb <= 0xC3 or hb == 0xDA) else "skipped"
    print(f"  0x{hb:02X}: {count:5d} markers ({label})")
