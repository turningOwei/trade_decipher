#!/usr/bin/env python3
"""Dump full 164-byte record structure. Stride=0xA4, OHLC at +8."""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

stride = 0xA4  # 164
base = 0x565408  # where OHLC starts

print("=== Full 164-byte record dump (first 10 records) ===")
for rec in range(10):
    off = base + rec * stride - 8  # Start of record
    raw = data[off:off+stride]
    print(f"\n--- Record {rec} @0x{off:06X} ---")

    # As uint32 (41 values per 164-byte record)
    u32s = struct.unpack_from(f'<{stride//4}I', raw, 0)
    # As float32
    floats = struct.unpack_from(f'<{stride//4}f', raw, 0)

    for i in range(len(u32s)):
        v_float = floats[i]
        v_u32 = u32s[i]
        # Show if it looks like a valid float
        if 0.001 < abs(v_float) < 99999999:
            marker = f"  -> {v_float:.1f}"
        elif abs(v_float) < 0.001:
            marker = f"  -> ~0"
        else:
            marker = ""
        print(f"  +{i*4:3d} (0x{off+i*4:06X}): 0x{v_u32:08X}{marker}")

# Now show a summary of what's in each field across records
print("\n\n=== Field summary across 50 records ===")
for rec in range(50):
    off = base + rec * stride
    ohlc = struct.unpack_from('<4f', data, off)
    # The 4 bytes before OHLC (offset -8)
    marker = struct.unpack_from('<I', data, off - 8)[0]
    # After OHLC, look at more fields
    after = struct.unpack_from('<8f', data, off + 16)

    print(f"  [{rec:2d}] @0x{off:06X}: marker=0x{marker:08X} "
          f"O={ohlc[0]:.0f} H={ohlc[1]:.0f} L={ohlc[2]:.0f} C={ohlc[3]:.0f} "
          f"vol={ohlc[4]:.0f} amt={after[0]:.0f} f7={after[1]:.0f} f8={after[2]:.0f}")
