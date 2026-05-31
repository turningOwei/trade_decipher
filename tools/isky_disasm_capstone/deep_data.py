#!/usr/bin/env python3
"""
Deep analysis of data region at 0x565400.
Find the actual record structure by analyzing byte patterns.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# Dump 0x565400 to 0x565600 in detail
base = 0x565400
end = 0x565600

print("=== Raw hex dump 0x565400-0x565600 ===")
for offset in range(base, end, 16):
    bytes_data = data[offset:offset+16]
    # Also show float interpretation
    floats = []
    for i in range(0, 16, 4):
        if offset + i + 4 <= len(data):
            v = struct.unpack_from('<f', data, offset + i)[0]
            if 0.001 < abs(v) < 99999999:
                floats.append(f"{v:.1f}")
            else:
                floats.append(".")
    hex_str = ' '.join(f'{b:02x}' for b in bytes_data)
    print(f"  @0x{offset:06X}: {hex_str:<47s} | {' '.join(floats)}")

# Now: look for the 7.20 value positions
print("\n=== Position of 7.20 float (0x40E67BAC) ===")
target = struct.pack('<I', 0x40E67BAC)  # 7.20 as float32 LE
pos = base
while True:
    idx = data.find(target, pos, base + 0x1000)
    if idx < 0:
        break
    print(f"  Found at offset 0x{idx:06X} (relative +0x{idx-base:X})")
    pos = idx + 1
    if pos > base + 0x1000:
        break

# Also look for the specific pattern: after 7.20, we see prices
# Let's find the pattern: [???][7.20][price1][price2]
print("\n=== Search for 7.20 + price pattern ===")
price_struct = struct.pack('<f', 7.20)  # 4 bytes: ac 7b e6 40
pos = base
count = 0
while count < 30:
    idx = data.find(price_struct, pos, base + 0x1000)
    if idx < 0:
        break
    # Read 48 bytes starting from 4 bytes BEFORE the 7.20
    start = idx - 4
    if start < base:
        start = idx
    block = data[start:start+48]
    floats = []
    for i in range(0, min(48, len(block)), 4):
        v = struct.unpack_from('<f', block, i)[0]
        floats.append(v)

    # Check if any floats look like OHLC prices
    prices = [v for v in floats if 100 < v < 100000]
    if len(prices) >= 3:
        print(f"\n  @0x{idx:06X}: 7.20 at relative +0x{idx-start:X}")
        print(f"    All floats: {' '.join(f'{v:>10.1f}' for v in floats)}")
        print(f"    Prices found: {prices}")
    count += 1
    pos = idx + 1

# Alternative approach: maybe the data isn't at 0x565400 at all.
# Maybe the actual OHLCV data is stored differently in the file.
# Let's search for sequences of consecutive valid prices

print("\n\n=== Search for consecutive price float sequences ===")
for search_start in [0x565400, 0x566000, 0x570000, 0x580000, 0x590000, 0x5A0000,
                      0x600000, 0x700000, 0x800000]:
    # Look for 4+ consecutive floats all in price range
    consecutive = 0
    best_run = 0
    best_off = 0
    for offset in range(search_start, min(search_start + 0x10000, len(data)), 4):
        v = struct.unpack_from('<f', data, offset)[0]
        if 100 < v < 100000:
            consecutive += 1
            if consecutive > best_run:
                best_run = consecutive
                best_off = offset - (consecutive - 1) * 4
        else:
            consecutive = 0

    if best_run >= 4:
        print(f"\n  @0x{search_start:06X}: best run of {best_run} prices starting at 0x{best_off:06X}")
        # Show the prices
        for i in range(min(best_run, 20)):
            v = struct.unpack_from('<f', data, best_off + i * 4)[0]
            print(f"    +{i*4:3d} (0x{best_off + i*4:06X}): {v:.1f}")
        if best_run > 20:
            print(f"    ... and {best_run - 20} more")
