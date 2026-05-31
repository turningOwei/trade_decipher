#!/usr/bin/env python3
"""Find actual OHLCV record boundaries by scanning for valid float patterns."""
import struct
from collections import Counter

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

base = 0x565400

# The first record at 0x565400 has this pattern:
# float[0] = ~0 (timestamp placeholder)
# float[1] = 7.2 (tick size)
# float[2-5] = OHLC prices (1618-1624 range)
# float[6] = volume (11613)
# float[7] = amount (18839224)
# Then more data...

# Strategy: scan for the pattern [~0 or small][7.2][price][price][price][price]
# But 7.2 might not be in every record - it's the tick size which is per-instrument

# Better approach: scan for 4 consecutive floats all in price range (100-100000)
# and record the stride between consecutive matches

print("=== Scanning for consecutive price floats ===")
price_runs = []
consecutive = 0
run_start = 0
best_runs = []

for offset in range(base, base + 0x10000, 4):
    v = struct.unpack_from('<f', data, offset)[0]
    if 1000 < v < 100000:  # Price range
        if consecutive == 0:
            run_start = offset
        consecutive += 1
    else:
        if consecutive >= 4:
            price_runs.append((run_start, consecutive))
        consecutive = 0

if consecutive >= 4:
    price_runs.append((run_start, consecutive))

print(f"Found {len(price_runs)} runs of 4+ consecutive prices:")
for start, length in price_runs[:20]:
    print(f"  @0x{start:06X}: {length} consecutive prices")
    for i in range(min(length, 10)):
        v = struct.unpack_from('<f', data, start + i*4)[0]
        print(f"    +{i*4:3d}: {v:.1f}")
    if length > 10:
        print(f"    ... and {length-10} more")
    print()

# Now: compute gaps between consecutive runs
print("\n=== Gaps between price runs ===")
for i in range(len(price_runs) - 1):
    gap = price_runs[i+1][0] - price_runs[i][0]
    print(f"  Gap: {gap} (0x{gap:X})")
    if i > 20:
        print("  ...")
        break

# Count gap frequencies
gap_freq = Counter()
for i in range(min(len(price_runs) - 1, 5000)):
    gap = price_runs[i+1][0] - price_runs[i][0]
    gap_freq[gap] += 1

print(f"\n=== Most common gaps ===")
for gap, count in gap_freq.most_common(20):
    print(f"  gap={gap} (0x{gap:X}): {count} times")

# Also: look at the raw bytes around the known good record
print(f"\n=== Known good record at 0x565400 ===")
off = 0x565400
raw = data[off:off+48]
print(f"  Raw: {' '.join(f'{b:02x}' for b in raw)}")
# As float32
for i in range(12):
    v = struct.unpack_from('<f', raw, i*4)[0]
    print(f"    float[{i}] at +{i*4:3d}: {v:.4f}")

# Now let's look at the region around 0x565400+0x30 = 0x565430
# The uint16 pattern from record 0 shows: 1456 45147 31660 16614 49152 17610 ...
# 1456 = 0x05B0, 45147 = 0xB05B -> this is b0 05 5b b0 = little-endian uint32 0xB05B05B0
# Wait, 0x5B0 repeated... this could be a marker

# Let's look at the uint16 values more carefully
# Record 0 uint16: [1456, 45147, 31660, 16614, 49152, 17610, 16384, 17610, 32768, 17610]
# 1456 = 0x05B0
# 45147 = 0xB05B
# These together make: 05 B0 5B B0 = b0 05 5b b0 (byte-swapped from the uint32 B05B05B0)

# Let's look at records 7 which also showed valid floats
print(f"\n=== Record at 0x565550 (record 7 showed valid floats) ===")
off = 0x565550
raw = data[off:off+48]
print(f"  Raw: {' '.join(f'{b:02x}' for b in raw)}")
for i in range(12):
    v = struct.unpack_from('<f', raw, i*4)[0]
    print(f"    float[{i}] at +{i*4:3d}: {v:.4f}")

# Also look at 0x565700 area
print(f"\n=== Bytes at 0x565700 ===")
off = 0x565700
raw = data[off:off+48]
for i in range(12):
    v = struct.unpack_from('<f', raw, i*4)[0]
    if 1000 < v < 100000 or abs(v) < 0.1:
        print(f"    float[{i}] at +{i*4:3d}: {v:.4f}")

# The key question: what is the record stride?
# From the price runs, let's see the most common gap
print(f"\n=== Detailed price runs (first 5) ===")
for idx, (start, length) in enumerate(price_runs[:5]):
    print(f"\n  Run {idx} @0x{start:06X} ({length} prices):")
    for i in range(min(length, 20)):
        v = struct.unpack_from('<f', data, start + i*4)[0]
        # Show both float and hex
        raw4 = data[start + i*4:start + i*4 + 4]
        hex_str = ' '.join(f'{b:02x}' for b in raw4)
        print(f"    +{i*4:3d} (0x{start+i*4:06X}): {hex_str} -> {v:.1f}")
