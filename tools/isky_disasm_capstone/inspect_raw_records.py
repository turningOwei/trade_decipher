#!/usr/bin/env python3
"""
仔细查看 MIN.DY2 的 41 字节记录原始数据，不做任何假设。
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

anchor = b'\xac\x7b\xe6\x40'

# 找到所有锚点
positions = []
pos = 0x565400
while True:
    idx = data.find(anchor, pos)
    if idx == -1:
        break
    positions.append(idx)
    pos = idx + 1

print(f"锚点数: {len(positions)}")
print(f"步长: {positions[1] - positions[0]} 字节")
print()

# 显示前 10 条记录的完整 hex dump
# 记录起始 = 锚点 - anchor_offset_in_record
# 先看锚点前后的完整数据

for rec_idx in range(min(10, len(positions))):
    anchor_pos = positions[rec_idx]
    # 显示锚点前 20 字节到锚点后 30 字节
    start = anchor_pos - 20
    end = anchor_pos + 30

    print(f"=== 记录 {rec_idx} (锚点 0x{anchor_pos:06X}) ===")
    for i in range(start, end, 16):
        chunk = data[i:i+16]
        h = chunk.hex(' ')
        ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        marker = " <-- anchor" if i <= anchor_pos < i+16 else ""
        print(f"  0x{i:06X}: {h:<48s} {ascii_str}{marker}")

    # 也显示 float32 解析（从锚点前 20 字节开始，逐字节偏移）
    print("  Float32 滑动窗口 (4-byte):")
    for byte_offset in range(-20, 21, 4):
        abs_pos = anchor_pos + byte_offset
        if abs_pos < 0 or abs_pos + 4 > len(data):
            continue
        f32 = struct.unpack_from('<f', data, abs_pos)[0]
        u32 = struct.unpack_from('<I', data, abs_pos)[0]
        h = data[abs_pos:abs_pos+4].hex(' ')
        flag = ""
        if 0.1 < abs(f32) < 50000:
            flag = f"  [reasonable: {f32:.4f}]"
        elif f32 == 0.0:
            flag = "  [zero]"
        elif abs(f32) > 1e30:
            flag = "  [huge]"
        print(f"    +{byte_offset:+3d}: {h}  f32={f32:.6e}{flag}")
    print()

# ============================================================
# 尝试不同的记录起始和对齐方式
# ============================================================
print("=" * 70)
print("尝试不同记录起始偏移")
print("=" * 70)

# 记录步长 41，但不一定是 4 字节对齐
# 尝试从锚点往前找合理的记录起始

# 方法：查看锚点前几个字节的模式
print("\n锚点前的字节模式:")
for rec_idx in range(min(5, len(positions))):
    ap = positions[rec_idx]
    pre = data[ap-8:ap]
    print(f"  记录 {rec_idx}: {pre.hex(' ')}")

# 看看锚点后的字节模式
print("\n锚点后的字节模式:")
for rec_idx in range(min(5, len(positions))):
    ap = positions[rec_idx]
    post = data[ap+4:ap+12]
    print(f"  记录 {rec_idx}: {post.hex(' ')}")

# 尝试：记录起始就在锚点处（锚点是第一个字段）
print("\n\n=== 假设锚点是记录的第 0 个字段 ===")
print("每条记录 41 字节 = 4 字节 * 10 + 1 字节尾")

for rec_idx in range(min(10, len(positions))):
    rec_start = positions[rec_idx]
    print(f"\n记录 {rec_idx} (0x{rec_start:06X}):")
    for field in range(10):
        offset = field * 4
        pos = rec_start + offset
        if pos + 4 > len(data):
            break
        f32 = struct.unpack_from('<f', data, pos)[0]
        u32 = struct.unpack_from('<I', data, pos)[0]
        u16_lo = struct.unpack_from('<H', data, pos)[0]
        u16_hi = struct.unpack_from('<H', data, pos+2)[0]
        h = data[pos:pos+4].hex(' ')
        print(f"  +{offset:2d}: {h}  f32={f32:.6e}  u32={u32}  u16=[{u16_lo},{u16_hi}]")
