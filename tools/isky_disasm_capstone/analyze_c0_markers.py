#!/usr/bin/env python3
"""
Deep analysis of C0xx markers (the only processed ones in MIN.DY2).
These match the 0xC0FF-0xC3FF dispatch path.
Parse their full structure to understand what data they contain.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# Find ALL C0xx markers (after byte-swap, these are 0xC0FF-0xC3FF)
# Raw bytes at offset+2:offset+3 should be like: 0xC0 xx, 0xC1 xx, 0xC2 xx, 0xC3 xx
# After byte-swap: 0xxC0, 0xxC1, 0xxC2, 0xxC3
# But the dispatch compares against 0xC0FF, 0xC1FF, etc.
# So the pattern is: byte[offset+2]=0xC0/0xC1/0xC2/0xC3, byte[offset+3]=0xFF

# Wait, let me re-check. The dispatch compares raw type (eax) against 0xC0FF, etc.
# Raw type = word[esi+2] as little-endian
# So for raw == 0xC0FF: bytes are FF C0 at offset+2, offset+3
# For raw == 0xC1FF: bytes are FF C1
# etc.

# Let me scan for the pattern: FF [pos] [FF] [C0-C3]
# That is: byte[offset]=0xFF, byte[offset+2]=0xFF, byte[offset+3]=0xC0-C3

# Actually no. Let me re-read the dispatch:
# 0x405964: cmp eax, 0xc0ff  ← this is comparing the raw type (eax)
# So raw type must be 0xC0FF for the match
# 0xC0FF as LE16: bytes are FF C0
# So: data[offset+2] = 0xFF, data[offset+3] = 0xC0

# Looking at my marker data:
# ff 4a c0 99 → type = word[2:4] = 0x99C0 → raw = 0x99C0 ≠ 0xC0FF → SKIPPED
# None of the markers have type = 0xC0FF!

# But wait, there ARE 20 markers with high_byte=0xC0 after swap
# These have raw types like 0xC099, 0xC024
# After swap: 0x99C0, 0x24C0
# The dispatch checks for raw == 0xC0FF, 0xC1FF, 0xC2FF, 0xC3FF
# None of these match either!

# Let me look at the SECONDARY check at 0x405B25:
# It checks if [0xC9EFFC] == 6
# Then checks if word[esi] is between 0x2FF and 0xBFFF
# word[esi] = word[offset] where offset is the 0xFF position
# So word[offset] = data[offset] | (data[offset+1] << 8)
# = 0xFF | (data[offset+1] << 8)

# For the C0 markers:
# ff 4a c0 99 → word[offset] = 0x4AFF = 19199
# 0x2FF = 767, 0xBFFF = 49151
# 19199 is in range [767, 49151] → YES!

# So the SECONDARY path at 0x405B25 DOES process these markers!
# Let me trace what that path does.

print("=== Secondary path markers (0x405B25) ===")
print("These have word[offset] in range [0x2FF, 0xBFFF]\n")

pos = 0
c0_markers = []
all_with_secondary = []

while pos < len(data):
    idx = data.find(b'\xff', pos)
    if idx == -1:
        break
    if idx + 3 < len(data):
        raw_type = struct.unpack_from('<H', data, idx+2)[0]
        swapped = ((raw_type >> 8) | (raw_type << 8)) & 0xFFFF
        word_at_pos = struct.unpack_from('<H', data, idx)[0]

        in_range = 0x2FF <= word_at_pos <= 0xBFFF
        if in_range:
            all_with_secondary.append((idx, raw_type, swapped, word_at_pos))

    pos = idx + 1

print(f"Markers with word[offset] in [0x2FF, 0xBFFF]: {len(all_with_secondary)}")

# Show first 20
for i, (off, raw, swp, word_val) in enumerate(all_with_secondary[:20]):
    print(f"\n  [{i}] offset=0x{off:06X}")
    print(f"      word[offset]=0x{word_val:04X} ({word_val})")
    print(f"      raw_type=0x{raw:04X} swapped=0x{swp:04X}")

    # Parse the full record
    # Based on 0x405BB2-0x405BD0 path (for 0xC4FF/0xDBFF/0xDDFF secondary)
    # Or the general path

    # Show 64 bytes of data
    chunk = data[off:off+0x40]
    print(f"      {chunk[:32].hex(' ')}")
    print(f"      {chunk[32:64].hex(' ')}")

    # Interpret as doubles (offset 0x10-0x17 and 0x18-0x1F look like doubles)
    if off + 0x20 <= len(data):
        d1 = struct.unpack_from('<d', data, off+0x10)[0]
        d2 = struct.unpack_from('<d', data, off+0x18)[0]
        print(f"      double@+0x10: {d1:.6f}")
        print(f"      double@+0x18: {d2:.6f}")

    # Also check bytes at offset+0xC to +0xF (4 bytes before the doubles)
    val_0c = struct.unpack_from('<I', data, off+0xC)[0]
    val_08 = struct.unpack_from('<I', data, off+0x8)[0]
    print(f"      dword@+0x08: 0x{val_08:08X}")
    print(f"      dword@+0x0C: 0x{val_0c:08X}")

# Count unique word[offset] values
from collections import Counter
word_counts = Counter(w for _, _, _, w in all_with_secondary)
print(f"\n\n=== Unique word[offset] values ===")
for w, count in sorted(word_counts.items()):
    print(f"  0x{w:04X} ({w}): {count} occurrences")
