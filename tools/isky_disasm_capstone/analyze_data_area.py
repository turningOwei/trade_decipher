#!/usr/bin/env python3
"""
Examine the DECLARED data area of MIN.DY2 (starting at offset 0x20C, size 5,636,608).
The float data at 0x565400 might be PROCESSED data, not raw file data.
The raw file data is at 0x20C and is bit-stream encoded.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

data_start = 0x20C
data_size = 5636608
data_end = data_start + data_size  # 0x560814

print(f"Declared data area: 0x{data_start:06X} to 0x{data_end:06X} ({data_size} bytes)")
print(f"File size: {len(data)} (0x{len(data):X})")
print(f"Extra data after declared area: {len(data) - data_end} bytes (0x{len(data) - data_end:X})")

# 1. Dump the first 256 bytes of the declared data area
print("\n=== First 256 bytes of declared data area (0x20C) ===")
for offset in range(data_start, data_start + 256, 16):
    bytes_data = data[offset:offset+16]
    hex_str = ' '.join(f'{b:02x}' for b in bytes_data)
    # Also try as uint16
    u16s = struct.unpack_from('<16H', bytes_data, 0) if len(bytes_data) >= 32 else []
    print(f"  @0x{offset:06X}: {hex_str}")

# 2. Dump the last 256 bytes of the declared data area
print(f"\n=== Last 256 bytes of declared data area (0x{data_end-0x100:06X}) ===")
for offset in range(data_end - 256, data_end, 16):
    bytes_data = data[offset:offset+16]
    hex_str = ' '.join(f'{b:02x}' for b in bytes_data)
    print(f"  @0x{offset:06X}: {hex_str}")

# 3. How non-zero is the data area?
print(f"\n=== Data area density ===")
for chunk_start in range(data_start, data_end, 0x100000):
    chunk_end = min(chunk_start + 0x100000, data_end)
    non_zero = sum(1 for b in data[chunk_start:chunk_end] if b != 0)
    total = chunk_end - chunk_start
    pct = non_zero / total * 100
    print(f"  0x{chunk_start:06X}-0x{chunk_end:06X}: {non_zero}/{total} non-zero ({pct:.1f}%)")

# 4. The extra region (after declared data) - what is it?
print(f"\n=== Extra region analysis (0x{data_end:06X} to end) ===")
extra_start = data_end
extra = data[extra_start:]
print(f"Extra region size: {len(extra)} bytes (0x{len(extra):X})")

# Check if it's executable code
for offset in range(0, min(256, len(extra)), 16):
    bytes_data = extra[offset:offset+16]
    hex_str = ' '.join(f'{b:02x}' for b in bytes_data)
    print(f"  @+0x{offset:06X} (file 0x{extra_start+offset:06X}): {hex_str}")

# 5. Maybe the data area is organized as COLUMNAR data
# Each field (time, open, high, low, close, volume, amount) has its own buffer
# The field index says:
#   时间: size=8, count=4 -> 32 bytes for time data
#   开盘: size=8, count=4 -> 32 bytes for open data
#   etc.

# If count=4 means 4 data chunks, and each chunk is size=8 bytes...
# Total per field: 32 bytes
# For all fields: ~10 fields * 32 = 320 bytes? That's way less than 5.6MB.

# Maybe count=4 means something else.
# Or maybe the data is: [field0_data][field1_data][field2_data]...
# where each field has N records * record_size bytes

# From the field index:
# 时间 type=0xA, size=8, count=4
# The type 0xA might indicate a specific encoding
# size=8 means 8 bytes per record
# count=4 means... 4 records? That doesn't make sense for OHLCV.

# Let me check: what if count=4 means 4 sub-fields?
# Time field with 4 sub-fields: year(2), month(1), day(1), hour/min(2)? = 6 bytes... not 8
# Or: YYYYMMDD (4 bytes) + HHMM (4 bytes) = 8 bytes

# Actually, count=4 might be part of the "type" encoding, not the record count
# The MIN handler extracts 3-bit fields, so count might be the number of bits

# 6. Let's look at the raw data as a bit-stream
print("\n\n=== Raw data as bit-stream ===")
raw = data[data_start:data_start + 100]
print(f"First 100 bytes: {' '.join(f'{b:02x}' for b in raw)}")

# Try to interpret as bit-stream: extract 3-bit values
print("\nExtracting 3-bit values from raw data:")
bit_pos = 0
values = []
for _ in range(100):
    byte_idx = bit_pos // 8
    bit_off = bit_pos % 8
    if byte_idx < len(raw):
        byte_val = raw[byte_idx]
        if bit_off + 3 <= 8:
            val = (byte_val >> bit_off) & 0x07
        else:
            byte_val2 = raw[byte_idx + 1] if byte_idx + 1 < len(raw) else 0
            val = ((byte_val >> bit_off) | (byte_val2 << (8 - bit_off))) & 0x07
        values.append(val)
        bit_pos += 3

# Show first 50 values
print(f"  First 50 3-bit values: {values[:50]}")

# 7. Also: try extracting 2-bit values
bit_pos = 0
values2 = []
for _ in range(100):
    byte_idx = bit_pos // 8
    bit_off = bit_pos % 8
    if byte_idx < len(raw):
        byte_val = raw[byte_idx]
        if bit_off + 2 <= 8:
            val = (byte_val >> bit_off) & 0x03
        else:
            byte_val2 = raw[byte_idx + 1] if byte_idx + 1 < len(raw) else 0
            val = ((byte_val >> bit_off) | (byte_val2 << (8 - bit_off))) & 0x03
        values2.append(val)
        bit_pos += 2

print(f"\n  First 50 2-bit values: {values2[:50]}")

# 8. The data area might contain encoded OHLCV data
# Let's try to decode it using the bit-stream approach
# The MIN handler: bit_stream_read(esi, 2, 3) extracts 3 bits starting from bit position 2

# Actually, let me try a different approach:
# What if the data is delta-encoded? Each record stores the difference from the previous?
# The prices are around 1600-1624, so maybe the raw data stores small deltas

print("\n\n=== Delta encoding analysis ===")
# From the float data at 0x565400, the prices are:
# O=1622, H=1624, L=1618, C=1620, V=11613
# These are close to multiples of 0.5 or 2
# Maybe the raw data stores: base_price + delta * tick_size

# The tick size is 7.2 - but that doesn't seem right for IF futures
# Let me check: is 7.2 actually a tick size, or something else?
# In Chinese IF futures, the tick size is 0.2 points
# 7.2 doesn't match that pattern

# Maybe the float interpretation is wrong and the data should be read as uint32/int32
print("Checking uint32 values at 0x565400:")
base = 0x565400
for rec in range(5):
    off = base + rec * 0xA4  # 164-byte stride
    vals = struct.unpack_from('<12I', data, off)
    print(f"  Record {rec} @0x{off:06X}: {' '.join(f'{v:08X}' for v in vals[:8])}")

# Check if the uint32 values make more sense as timestamps
print("\nChecking if first uint32 of each record could be timestamps:")
for rec in range(20):
    off = base + rec * 0xA4
    ts = struct.unpack_from('<I', data, off)[0]
    print(f"  Record {rec}: ts=0x{ts:08X} ({ts})")
