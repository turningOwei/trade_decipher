#!/usr/bin/env python3
"""
Parse MIN.DY2 based on reverse-engineered isky.exe code logic.

Key findings from disassembly:
1. Header at offset 0: magic(4) + sep(4) + bufSize(4) + stockCount(4) + field10(4) + recSize(4) + dataSize(4) + dataType(4)
2. Field index at 0x20: 41 entries, each with [field_type:4][name:4][??:4]
   - field_type maps to data size via table at 0xAB25D4: {0:0, 1:1, 2:1, 3:2, 4:4, 5:8}
3. Data area starts after field index

But the actual data at 0x565400 has float values (prices).
The file has a header + index area, then a huge gap, then data at 0x565400+.

The bit-stream functions (0x4090CA, 0x409A8E) are for the compressed data format.
For MIN data (type=2), the field index word[esi+2]=3 means 2-byte fields.

Let's look at the actual data at 0x565400+ more carefully.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# Header
magic = struct.unpack_from('<I', data, 0)[0]
sep = data[4:8]
bufSize = struct.unpack_from('<I', data, 8)[0]
stockCount = struct.unpack_from('<I', data, 12)[0]
field10 = struct.unpack_from('<I', data, 16)[0]
recSize = struct.unpack_from('<I', data, 20)[0]
dataSize = struct.unpack_from('<I', data, 24)[0]
dataType = struct.unpack_from('<I', data, 28)[0]

print(f"Header: magic={magic}, stocks={stockCount}, recSize={recSize}, dataSize={dataSize}, type={dataType}")
print(f"File size: {len(data)}, extra after dataArea: {len(data) - (32 + stockCount*12 + dataSize)}")

# The field index entries
print("\n=== Field Index ===")
for i in range(stockCount):
    off = 0x20 + i * 12
    field_type = struct.unpack_from('<I', data, off)[0]
    name_bytes = data[off+4:off+8]
    field3 = struct.unpack_from('<I', data, off+8)[0]

    # Decode GBK
    try:
        name = name_bytes.decode('gbk')
    except:
        name = name_bytes.hex()

    # Check if valid GBK
    has_gbk = any(b >= 0x80 for b in name_bytes)
    if has_gbk or field_type > 0:
        print(f"  [{i:2d}] @0x{off:03X}: type={field_type} name={name:8s} field3={field3}")

# The data area starts after the field index
index_end = 0x20 + stockCount * 12
print(f"\nData area starts at: 0x{index_end:06X}")
print(f"Data area should be {dataSize} bytes, ending at 0x{index_end + dataSize:06X}")

# File is 8,806,400 bytes. Data area ends at 0x20C + 5,636,608 = 0x560,814
# But file has 8,806,400 bytes = 0x866,000
# So there's extra data from 0x560814 to 0x866000 = 3,169,276 bytes

extra_start = index_end + dataSize
extra_end = len(data)
print(f"Extra data: 0x{extra_start:06X} to 0x{extra_end:06X} = {extra_end - extra_start} bytes")

# Let's dump the data right after the field index
print("\n=== Data immediately after index (0x20C to 0x22C) ===")
for offset in range(0x20C, 0x22C, 16):
    bytes_data = data[offset:offset+16]
    print(f"  @0x{offset:06X}: {' '.join(f'{b:02x}' for b in bytes_data)}")

# The data at 0x565400 looks like actual OHLCV floats
# Let's figure out the relationship between the file offset 0x565400 and the expected data area

print(f"\n=== Data at 0x565400 (actual OHLCV values) ===")
# This is at file offset 0x565400 = 5,657,600
# The declared data area is at 0x20C with size 5,636,608
# 0x565400 - 0x20C = 5,657,600 - 524 = 5,657,076
# dataSize = 5,636,608
# So 0x565400 is BEYOND the declared data area by 20,468 bytes!

# Wait, let me reconsider. Maybe the data area layout is:
# [header:32][index:492][zeros...][actual_data_at_0x565400]

# The extra region from 0x56040C to end of file:
print(f"\nExtra region starting at 0x56040C:")
for offset in range(0x560400, 0x560450, 16):
    bytes_data = data[offset:offset+16]
    print(f"  @0x{offset:06X}: {' '.join(f'{b:02x}' for b in bytes_data)}")

# Now the key insight: the data at 0x565400+ has floats.
# Let's map out what's between 0x20C and 0x565400
print(f"\n=== Bytes between index and data (sample) ===")
# Check a few offsets
for off in [0x20C, 0x1000, 0x10000, 0x100000, 0x200000, 0x500000, 0x560000, 0x560200, 0x565000]:
    non_zero = sum(1 for b in data[off:off+256] if b != 0)
    print(f"  @0x{off:06X}: {non_zero}/256 non-zero bytes")

# Now let's look at the data at 0x565400 as OHLCV records
print(f"\n=== OHLCV floats at 0x565400 ===")
# Based on the float scan, the pattern is:
# [float][float][float][float] = OHLC, then volume, then amount, then more data

# Let's try stride=48 (based on the repeating 7.20 tick size pattern every 48 bytes)
stride = 48
base = 0x565400
print(f"Trying stride={stride}, base=0x{base:06X}")

for rec in range(10):
    off = base + rec * stride
    vals = struct.unpack_from('<12f', data, off)
    print(f"  [{rec:2d}] @0x{off:06X}: {' '.join(f'{v:>10.1f}' for v in vals)}")

# Also try stride=44
for stride in [44, 40, 36, 32, 28, 24, 20]:
    print(f"\nStride={stride}:")
    base = 0x565400
    valid = 0
    for rec in range(100):
        off = base + rec * stride
        if off + 16 > len(data):
            break
        v0, v1, v2, v3 = struct.unpack_from('<4f', data, off)
        if 100 < v0 < 100000 and 100 < v1 < 100000 and 100 < v2 < 100000:
            valid += 1
    print(f"  Valid OHLC-like records in first 100: {valid}")
