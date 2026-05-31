#!/usr/bin/env python3
"""
Analyze MIN.DY2 actual data format.
Start from the first 0xFF at 0x5657A3 and examine:
1. Record structure around 0xFF markers
2. Data between markers
3. OHLCV patterns (doubles, floats, integers)

NO assumptions about isky_unpacked.exe. Pure file analysis.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print(f"File size: {len(data)} bytes (0x{len(data):X})")
print()

# ============================================================
# 1. Look at the first 0xFF marker in detail
# ============================================================
first_ff = data.find(b'\xff')
print(f"=== First 0xFF at offset 0x{first_ff:X} ===\n")

# Show 128 bytes before and 256 bytes after
start = max(0, first_ff - 128)
end = min(len(data), first_ff + 256)
for i in range(start, end, 16):
    chunk = data[i:i+16]
    hex_str = chunk.hex(' ')
    ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
    marker = " <-- FIRST 0xFF" if i <= first_ff < i+16 else ""
    print(f"  0x{i:06X}: {hex_str:<48s} {ascii_str}{marker}")

# ============================================================
# 2. Parse the first 0xFF marker and surrounding records
# ============================================================
print(f"\n=== Data structure around first 0xFF (0x{first_ff:X}) ===\n")

# Read the word at 0xFF position
word_at_ff = struct.unpack_from('<H', data, first_ff)[0]
print(f"word[0xFF] = 0x{word_at_ff:04X}")

# Read byte at 0xFF+2
byte_2 = data[first_ff + 2]
byte_3 = data[first_ff + 3]
print(f"byte[+2] = 0x{byte_2:02X}, byte[+3] = 0x{byte_3:02X}")

# Check if there's a pattern: look at bytes before 0xFF
# to understand the record structure
print(f"\nBytes before 0xFF (looking for record boundaries):")
for i in range(first_ff - 1, max(0, first_ff - 200), -1):
    b = data[i]
    print(f"  0x{i:06X}: 0x{b:02X} {'0xFF <--' if b == 0xFF else ''}")
    if b != 0 and b != 0xFF:
        # Show what this looks like as different types
        if i + 4 <= first_ff:
            val32 = struct.unpack_from('<I', data, i)[0]
            valf32 = struct.unpack_from('<f', data, i)[0]
            if i + 8 <= first_ff:
                val64 = struct.unpack_from('<d', data, i)[0]
                print(f"         as int32: {val32}, float32: {valf32:.6f}, float64: {val64:.6f}")
            else:
                print(f"         as int32: {val32}, float32: {valf32:.6f}")

# ============================================================
# 3. Scan ALL 0xFF markers to find the repeating pattern
# ============================================================
print(f"\n=== Scanning all 0xFF markers for pattern ===\n")

positions = []
pos = 0
while True:
    idx = data.find(b'\xff', pos)
    if idx == -1:
        break
    positions.append(idx)
    pos = idx + 1

print(f"Total 0xFF markers: {len(positions)}")

# Analyze gaps between consecutive 0xFF markers
gaps = []
for i in range(1, len(positions)):
    gap = positions[i] - positions[i-1]
    gaps.append(gap)

from collections import Counter
gap_counts = Counter(gaps)
print(f"\nGap distribution (distance between consecutive 0xFF):")
for gap, count in sorted(gap_counts.items(), key=lambda x: -x[1])[:20]:
    print(f"  gap={gap:5d} (0x{gap:04X}): {count:4d} occurrences")

# ============================================================
# 4. Look at the data BETWEEN the first few 0xFF markers
# ============================================================
print(f"\n=== Data between consecutive 0xFF markers (first 10 pairs) ===\n")

for i in range(min(10, len(positions) - 1)):
    p1 = positions[i]
    p2 = positions[i+1]
    gap = p2 - p1

    print(f"Pair {i}: 0xFF at 0x{p1:X} → 0xFF at 0x{p2:X} (gap={gap})")

    # Show data between them
    chunk = data[p1:p2]
    hex_str = chunk.hex(' ')
    # Wrap long lines
    for j in range(0, len(chunk), 16):
        line = chunk[j:j+16]
        h = line.hex(' ')
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in line)
        print(f"  0x{p1+j:06X}: {h:<48s} {a}")

    # Parse as potential data types
    if gap >= 8:
        d1 = struct.unpack_from('<d', data, p1+4)[0]
        print(f"  double@+4: {d1:.6f}")
    if gap >= 4:
        f1 = struct.unpack_from('<f', data, p1+4)[0]
        print(f"  float@+4:  {f1:.6f}")
    if gap >= 4:
        u4 = struct.unpack_from('<I', data, p1+4)[0]
        print(f"  uint32@+4: 0x{u4:08X} ({u4})")
    if gap >= 6:
        u2_4 = struct.unpack_from('<H', data, p1+4)[0]
        u2_6 = struct.unpack_from('<H', data, p1+6)[0]
        print(f"  uint16@+4: 0x{u2_4:04X}, uint16@+6: 0x{u2_6:04X}")
    print()

# ============================================================
# 5. Look at what's BEFORE the first 0xFF marker
# Is there a consistent structure?
# ============================================================
print(f"=== Data before first 0xFF (0x20C to 0x{first_ff:X}) ===\n")

# Look at the non-zero data regions
non_zero_regions = []
in_region = False
region_start = 0

for i in range(0x20C, first_ff):
    if data[i] != 0 and not in_region:
        in_region = True
        region_start = i
    elif data[i] == 0 and in_region:
        in_region = False
        if i - region_start >= 4:
            non_zero_regions.append((region_start, i))

print(f"Non-zero data regions before first 0xFF:")
for start, end in non_zero_regions[:30]:
    chunk = data[start:end]
    if len(chunk) >= 16:
        hex_str = chunk[:32].hex(' ')
        print(f"  0x{start:06X}-0x{end:06X} ({end-start:4d} bytes): {hex_str}")
    else:
        hex_str = chunk.hex(' ')
        print(f"  0x{start:06X}-0x{end:06X} ({end-start:4d} bytes): {hex_str}")
