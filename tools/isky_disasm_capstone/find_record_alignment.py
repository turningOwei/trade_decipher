#!/usr/bin/env python3
"""
Find the EXACT record start and alignment by looking at repeating patterns.
The key pattern is: XX XX XX XX ac 7b e6 40 (float ~7.202597)
This should appear at a fixed offset within each record.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# Find all occurrences of ac 7b e6 40 (float32 7.202597)
print("=== Finding all occurrences of ac 7b e6 40 ===\n")
positions = []
pos = 0
while True:
    idx = data.find(b'\xac\x7b\xe6\x40', pos)
    if idx == -1:
        break
    positions.append(idx)
    pos = idx + 1

print(f"Total occurrences: {len(positions)}")

# Analyze gaps between consecutive occurrences
gaps = []
for i in range(1, len(positions)):
    gaps.append(positions[i] - positions[i-1])

from collections import Counter
gap_counts = Counter(gaps)
print(f"\nGap distribution:")
for gap, count in sorted(gap_counts.items(), key=lambda x: -x[1])[:10]:
    print(f"  gap={gap:5d} (0x{gap:04X}): {count:5d}")

# The most common gap should be the record size
if gap_counts:
    most_common_gap = gap_counts.most_common(1)[0][0]
    print(f"\nMost common gap: {most_common_gap}")

    # The first occurrence of this gap pattern
    for i in range(1, len(positions)):
        if positions[i] - positions[i-1] == most_common_gap:
            first_in_chain = positions[i-1]
            # Verify: are positions spaced by most_common_gap from here?
            chain = [positions[i-1]]
            for j in range(i, len(positions)):
                if positions[j] - chain[-1] == most_common_gap:
                    chain.append(positions[j])
                elif positions[j] - chain[-1] != most_common_gap:
                    break
            print(f"Chain starts at 0x{first_in_chain:06X}, {len(chain)} consecutive records")

            # Show the data at first_in_chain
            print(f"\n=== Record structure (anchor at +{most_common_gap} stride) ===\n")

            # Each record has the float at a specific offset.
            # The float is at position `first_in_chain` within the record.
            # So the record start = first_in_chain - offset_of_float_in_record
            #
            # Let's dump data around the first float occurrence to find record start
            anchor = first_in_chain
            print(f"Data around first anchor (0x{anchor:06X}):")
            for i in range(anchor - 48, anchor + 48, 16):
                if i < 0 or i + 16 > len(data):
                    continue
                chunk = data[i:i+16]
                hex_str = chunk.hex(' ')
                ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                marker = " <-- ANCHOR" if i <= anchor < i+16 else ""
                print(f"  0x{i:06X}: {hex_str:<48s} {ascii_str}{marker}")

            # Now show 5 records at the determined stride
            print(f"\n=== 5 consecutive records at stride {most_common_gap} ===\n")
            for rec_idx in range(5):
                rec_start = anchor - 48 + rec_idx * most_common_gap
                rec = data[rec_start:rec_start + most_common_gap]
                print(f"--- Record {rec_idx} at 0x{rec_start:06X} ---")
                for i in range(0, min(len(rec), 80), 16):
                    chunk = rec[i:i+16]
                    hex_str = chunk.hex(' ')
                    ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                    print(f"  +{i:3d}: {hex_str:<48s} {ascii_str}")

                # Parse as uint16 values
                print("  uint16 fields:")
                for off in range(0, min(len(rec), 80), 2):
                    u16 = struct.unpack_from('<H', rec, off)[0]
                    print(f"    [{off:3d}] = 0x{u16:04X} ({u16})", end="")

                    # Check for float32 interpretation
                    if off + 4 <= len(rec):
                        f32 = struct.unpack_from('<f', rec, off)[0]
                        if 0.001 < abs(f32) < 10000000:
                            print(f"  [f32={f32:.6f}]", end="")
                    print()

                print()
            break

# Now let's look at what the record header looks like
# Compare the first record (mostly zeros) with subsequent records
print("\n=== Comparing first two non-zero records ===\n")

# Find the first record that has significant non-zero data
for anchor in positions:
    rec_data = data[anchor-48:anchor+32]  # 80 bytes centered on anchor
    non_zero = sum(1 for b in rec_data if b != 0)
    if non_zero > 20:
        print(f"First non-trivial record (anchor at 0x{anchor:06X}, {non_zero} non-zero bytes):")
        for i in range(0, len(rec_data), 16):
            chunk = rec_data[i:i+16]
            hex_str = chunk.hex(' ')
            ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print(f"  +{i-48:4d} (0x{anchor-48+i:06X}): {hex_str:<48s} {ascii_str}")
        break
