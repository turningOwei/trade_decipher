#!/usr/bin/env python3
"""
解码 MIN.DY2 文件中每条记录前 4 字节的时间信息。

文件结构：4字节头 + 41字节记录 = 45字节/条
内存结构：41字节记录（头被分离）

提取前 14 条 ac 记录 + 5 条 ad 记录的 4 字节头，尝试不同时间编码。
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

ANCHOR = b'\xac\x7b\xe6\x40'
AD_ANCHOR = b'\xad\x7b\xe6\x40'
DATA_START = 0x565400

print("=" * 80)
print("MIN.DY2 记录头 4 字节时间解码")
print("=" * 80)

# Find all anchors
positions = []
pos = DATA_START
while True:
    idx = data.find(ANCHOR, pos)
    if idx == -1:
        idx = data.find(AD_ANCHOR, pos)
        if idx == -1:
            break
    positions.append(idx)
    pos = idx + 1

print(f"总记录数: {len(positions)}")
print(f"步长: {positions[1] - positions[0]} 字节\n")

# Extract 4-byte headers
print(f"{'#':>3} {'Offset':>8} {'Type':>4} {'Header (hex)':>16} {'LE u32':>12} {'BE u32':>12} {'Bytes':>20} {'Time interpretation'}")
print("-" * 120)

for i in range(19):  # 14 ac + 5 ad
    anchor_pos = positions[i]
    header_pos = anchor_pos - 4
    header = data[header_pos:header_pos+4]

    h_le = struct.unpack('<I', header)[0]
    h_be = struct.unpack('>I', header)[0]
    h_bytes = list(header)

    anchor_type = 'ac' if data[anchor_pos] == 0xAC else 'ad'

    # Parse OHLC
    rec = data[anchor_pos:anchor_pos+41]
    o = struct.unpack_from('<f', rec, 4)[0]
    h_val = struct.unpack_from('<f', rec, 8)[0]
    l = struct.unpack_from('<f', rec, 12)[0]
    c = struct.unpack_from('<f', rec, 16)[0]
    f7 = struct.unpack_from('<f', rec, 28)[0]

    # Try various time interpretations
    interpretations = []

    # Interpretation 1: bytes[0:2] as LE uint16 = minutes from some base
    min_val = struct.unpack_from('<H', header, 0)[0]
    hours = min_val // 60
    mins = min_val % 60
    if 0 <= hours <= 24:
        interpretations.append(f"min={min_val} → {hours:02d}:{mins:02d}")

    # Interpretation 2: bytes[0:2] as BE uint16
    min_val_be = struct.unpack_from('>H', header, 0)[0]
    hours = min_val_be // 60
    mins = min_val_be % 60
    if 0 <= hours <= 48:
        interpretations.append(f"BE_min={min_val_be} → {hours:02d}:{mins:02d}")

    # Interpretation 3: MMDD HHMM as packed BCD in BE
    # bytes[0:1] = MMDD, bytes[2:3] = HHMM
    b0, b1, b2, b3 = h_bytes
    # Try: byte0 = month, byte1 = day
    if 1 <= b0 <= 12 and 1 <= b1 <= 31:
        interpretations.append(f"MM={b0} DD={b1}")

    # Interpretation 4: LE uint32 as minutes since epoch
    # Too large, skip

    # Interpretation 5: Try as float32
    f_time = struct.unpack_from('<f', header)[0]
    interpretations.append(f"f32={f_time:.1f}")

    # Interpretation 6: byte0 as hour*10+minute
    interpretations.append(f"byte0={b0} byte1={b1} byte2={b2} byte3={b3}")

    print(f"{i:3d} 0x{header_pos:06X} {anchor_type:>4} {header.hex(' '):>14} {h_le:12d} {h_be:12d} [{b0:3d},{b1:3d},{b2:3d},{b3:3d}] {', '.join(interpretations[:3])}  O={o:.0f} C={c:.0f}")

# Focus on the byte pattern
print(f"\n{'='*80}")
print("Byte pattern analysis of 4-byte headers")
print(f"{'='*80}")

headers_le = []
for i in range(19):
    anchor_pos = positions[i]
    header = data[anchor_pos-4:anchor_pos]
    headers_le.append(struct.unpack('<I', header)[0])

print(f"\nLE u32 values and differences:")
for i in range(19):
    if i > 0:
        diff = headers_le[i] - headers_le[i-1]
        print(f"  [{i:2d}] 0x{headers_le[i]:08X} ({headers_le[i]:12d})  diff={diff:+d}")
    else:
        print(f"  [{i:2d}] 0x{headers_le[i]:08X} ({headers_le[i]:12d})")

# Check if byte[0] pattern continues
print(f"\nByte 0 values:", [data[positions[i]-4] for i in range(19)])
print("Byte 3 values:", [data[positions[i]-1] for i in range(19)])
print("Byte 1 values:", [data[positions[i]-3] for i in range(19)])
print("Byte 2 values:", [data[positions[i]-2] for i in range(19)])

# Byte 0 differences
b0_vals = [data[positions[i]-4] for i in range(19)]
b0_diffs = [b0_vals[i+1] - b0_vals[i] for i in range(18)]
print(f"\nByte 0 diffs: {b0_diffs}")
