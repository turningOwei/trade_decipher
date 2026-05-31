#!/usr/bin/env python3
"""
Fresh approach: look at the raw data from 0x5657A3 as a structured record.
Don't assume any particular anchor. Just dump and pattern-match.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

base = 0x5657A3

# Dump the first 500 bytes as raw hex with offsets relative to base
print("=== Raw hex dump from 0x5657A3 (relative offsets) ===\n")
for i in range(0, 500, 16):
    chunk = data[base+i:base+i+16]
    h = chunk.hex(' ')
    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
    marker = ""
    if i == 0:
        marker = "  <-- FIRST 0xFF"
    elif data[base+i] == 0xFF:
        marker = "  <-- 0xFF"
    print(f"  +{i:4d} (0x{base+i:06X}): {h:<48s} {a}{marker}")

# Now, let's look at this from a completely different angle.
# The bytes "ad 7b e6 40" appear regularly. What if they're part of
# an 8-byte double that starts at a different offset?
#
# Looking at the hex dump:
# +0:   ff 0c 4b 80 7a 00 48 00 00 00 00 00 33 33 33 33
# +16:  ad 7b e6 40 00 80 ca 44 00 c0 ca 44 00 00 ca 44
# +32:  00 40 ca 44 00 b0 a0 45 60 0c fe 4a 00 80 05 48
# +48:  00 00 00 00 00 39 8e e3 38 ad 7b e6 40 00 40 ca
#
# The repeating unit is "ad 7b e6 40" every 41 bytes.
# But the bytes BETWEEN these are NOT zeros - they're structured data.
#
# What if the REAL record starts with the 0xFF and the double is somewhere
# inside the record?
#
# Record at +0: ff 0c 4b 80 7a 00 48 00 00 00 00 00 33 33 33 33
#               ad 7b e6 40 00 80 ca 44 00 c0 ca 44 00 00 ca 44
#               00 40 ca 44 00 b0 a0 45 60 0c fe 4a 00 80 05 48
#
# Next record starts at +41: but there's no 0xFF at +41.
# At +41: 00 80 ca 44 00 60 40 45 40 16 98 4a 80 81 08 48
#
# The 0xFF only appears at certain records.
# Let me check: where are the 0xFF bytes within this 660-byte span?

print("\n=== 0xFF positions within first 700 bytes ===\n")
ff_positions = []
for i in range(700):
    if data[base + i] == 0xFF:
        ff_positions.append(i)
        # Show context
        print(f"  +{i:4d} (0x{base+i:06X})")
        # Show word at this position
        word = struct.unpack_from('<H', data, base+i)[0]
        print(f"    word = 0x{word:04X}")
        if i + 4 < 700:
            next4 = data[base+i:base+i+4].hex(' ')
            print(f"    bytes = {next4}")

print(f"\nTotal 0xFF in first 700 bytes: {len(ff_positions)}")
if len(ff_positions) >= 2:
    gaps = [ff_positions[i+1] - ff_positions[i] for i in range(len(ff_positions)-1)]
    print(f"Gaps between consecutive 0xFF: {gaps}")

# Key insight: the "ad 7b e6 40" is NOT the start of a record.
# It's a 4-byte float (~11.94) or part of a double.
# Let me try interpreting it as a float32.
print("\n=== ad 7b e6 40 as float32 ===")
val = struct.unpack('<f', b'\xad\x7b\xe6\x40')[0]
print(f"  float32(0x40E67BAD) = {val:.6f}")

# And the full 8-byte sequences that contain it
# From the hex dump:
# ad 7b e6 40 00 80 ca 44
print("\n=== As 8-byte doubles containing ad 7b e6 40 ===")
d1 = struct.unpack('<d', b'\xad\x7b\xe6\x40\x00\x80\xca\x44')[0]
print(f"  (ad 7b e6 40 00 80 ca 44) = {d1:.6f}")
# Hmm, that's huge. Not useful.

# What if the double starts differently?
# The pattern "XX XX XX XX ad 7b e6 40" appears:
# At +8:  00 00 00 00 33 33 33 33 ad 7b e6 40
d2 = struct.unpack('<d', b'\x33\x33\x33\x33\xad\x7b\xe6\x40')[0]
print(f"  (33 33 33 33 ad 7b e6 40) = {d2:.6f}")
# And the 8 bytes before:
d3 = struct.unpack('<d', b'\x00\x00\x00\x00\x33\x33\x33\x33')[0]
print(f"  (00 00 00 00 33 33 33 33) = {d3:.6f}")

# Let me try yet another alignment. What if the "33 33 33 33" is part of
# a double and the double starts 4 bytes before "ad"?
# At +4:  7a 00 48 00 00 00 00 00 33 33 33 33 ad 7b e6 40
d4 = struct.unpack('<d', b'\x00\x00\x00\x00\x33\x33\x33\x33')[0]
d5 = struct.unpack('<d', b'\x33\x33\x33\x33\xad\x7b\xe6\x40')[0]
print(f"\n  double @ +12 (33 33 33 33 ad 7b e6 40) = incomplete (7 bytes)")
print(f"  double @ +8 (00 00 00 00 33 33 33 33) = {d4:.6f}")

# What if the 8-byte double is: 00 00 00 00 ad 7b e6 40?
# That would be at offset +8 from record start (skipping 33 33 33 33)
d6_data = b'\x00\x00\x00\x00\xad\x7b\xe6\x40'
d6 = struct.unpack('<d', d6_data)[0]
print(f"  double (00 00 00 00 ad 7b e6 40) = {d6:.6f}")

# Or: ad 7b e6 40 + 4 more bytes forming the high part
d7_data = b'\xad\x7b\xe6\x40\x00\x80\xca\x44'
d7 = struct.unpack('<d', d7_data)[0]
print(f"  double (ad 7b e6 40 00 80 ca 44) = {d7:.6e}")

# What if ad 7b e6 40 is the HIGH bytes of a double?
# i.e., the double is: XX XX XX XX ad 7b e6 40
# Looking at what comes before: 33 33 33 33
d8 = struct.unpack('<d', b'\x33\x33\x33\x33\xad\x7b\xe6\x40')[0]
print(f"  double (33 33 33 33 ad 7b e6 40) = 7 bytes, need 8")

# OK, let me try: what's at offset +10 through +17?
# +10: 00 00 33 33 33 33 ad 7b
d9 = struct.unpack('<d', b'\x00\x00\x33\x33\x33\x33\xad\x7b')[0]
print(f"  double @+10 = {d9:.6e}")

# Let me try: what if the 8-byte double is the repeating ~47.96 value?
# 0x40E67BAD as float32 = 11.94
# What if it's a 32-bit float at offset 16 within the record?
print(f"\n=== 0xAD7BE640 as float32 at various offsets ===")
for offset in range(12, 20):
    chunk = data[base+offset:base+offset+4]
    if chunk == b'\xad\x7b\xe6\x40':
        fval = struct.unpack('<f', chunk)[0]
        print(f"  offset +{offset}: float32 = {fval:.6f}")
