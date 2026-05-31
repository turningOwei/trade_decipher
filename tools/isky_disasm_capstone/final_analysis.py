#!/usr/bin/env python3
"""
从源码逻辑的最终分析。

从 isky_unpacked.exe 反汇编确定的全部事实：

1. 主循环 (0x4058C4) 扫描 0xFF 字节
2. word[esi] 分发：
   - 0xC0FF-0xC3FF, 0xCAFF, 0xCBFF → 0x4059B9 (元数据解析)
   - 0xDAFF → 0x405F34 (数据记录写入) [唯一写入 [0xC9EBF8] 的路径]
   - 0xD0FF-0xD9FF → 跳过
   - 0xE0FF → 0x405DA9 (字符串比较)
   - 0xE1FF → 0x405C55 (数据处理)
   - 0xEEFF → 0x405BE1 (数据处理)
   - 其他 0x2FF-0xBFFF → 二级检查 → 通常跳过

3. MIN.DY2 中 0xFF 后的字节分布：
   - 0x44: 1971 次 → word=0x44FF → 二级检查范围 → 跳过
   - 0x45: 214 次 → word=0x45FF → 二级检查范围 → 跳过
   - 0x4A: 123 次 → word=0x4AFF → 二级检查范围 → 跳过
   - 0x49: 81 次 → word=0x49FF → 二级检查范围 → 跳过
   - 没有 0xDAFF (0xFF 后跟 0xDA)

4. 结论：isky_unpacked.exe 不解析 MIN.DY2 的任何数据。
   [0xC9EBF8] 缓冲区保持全零。
   显示函数会显示空数据。

5. 显示函数期望的记录结构 (80 字节):
   +0x00: dword
   +0x04: dword
   +0x08: dword (字段索引)
   +0x0C: word
   +0x14: word
   +0x20: dword
   +0x28: double
   +0x30: double
   +0x38: double
   +0x48: double (转换结果)

6. MIN.DY2 的实际结构 (41 字节记录):
   包含 float32(0xAC7BE640)=7.202597 在固定偏移
   包含 0xCA44/0xC944 编码的价格值 (~2.03)
"""
import struct
from collections import Counter

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print("=" * 80)
print("MIN.DY2 实际格式分析 — 基于 41 字节记录")
print("=" * 80)

# The 41-byte repeating unit, anchored on ac 7b e6 40
ACCORD_OFFSET = 0  # relative position of anchor within record
RECORD_SIZE = 41

# Find all anchor positions
anchor = b'\xac\x7b\xe6\x40'
positions = []
pos = 0x560000
while True:
    idx = data.find(anchor, pos)
    if idx == -1:
        break
    positions.append(idx)
    pos = idx + 1

print(f"\n锚点 ac 7b e6 40 出现次数: {len(positions)}")
print(f"锚点间隔: {positions[1]-positions[0]} 字节 (恒定)")

# The record starts some offset before the anchor.
# Find the record start by looking for the pattern before the anchor.
# From the hex dump at 0x5657A3:
#   0x5657A3: ff 0c 4b 80 7a 00 48 00 00 00 00 00 33 33 33 33
#   0x5657B3: ad 7b e6 40  ← anchor (but this is ad not ac!)
#
# Wait, the anchor in the first 0xFF area is AD 7B E6 40,
# but elsewhere it's AC 7B E6 40.
# Let me check both patterns.

# Count occurrences of both patterns
ac_count = data.count(b'\xac\x7b\xe6\x40')
ad_count = data.count(b'\xad\x7b\xe6\x40')
print(f"\nac 7b e6 40 count: {ac_count}")
print(f"ad 7b e6 40 count: {ad_count}")

# The first 0xFF area has AD 7B E6 40, which is a different value
# Let me find where AC 7B E6 40 starts
first_ac = data.find(b'\xac\x7b\xe6\x40')
print(f"\nFirst AC 7B E6 40 at: 0x{first_ac:06X}")

# Show data around first AC anchor
print(f"\n=== Data around first AC anchor (0x{first_ac:06X}) ===\n")
for i in range(first_ac - 32, first_ac + 50, 16):
    if i < 0:
        continue
    chunk = data[i:i+16]
    hex_str = chunk.hex(' ')
    ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
    marker = " <-- AC anchor" if i <= first_ac < i+16 else ""
    print(f"  0x{i:06X}: {hex_str:<48s} {ascii_str}{marker}")

# The AC anchor appears to be at a consistent offset within 41-byte records.
# Let's determine the record start.
# Looking at the hex dump, the pattern before AC is typically:
# XX XX XX XX XX XX XX XX ac 7b e6 40
# where the 8 bytes before AC contain structured data.

# Try: record starts at AC - 16
print(f"\n=== Trying record start = AC anchor - 16 ===\n")

for rec_idx in range(5):
    rec_start = first_ac - 16 + rec_idx * RECORD_SIZE
    rec = data[rec_start:rec_start + RECORD_SIZE]

    print(f"--- Record {rec_idx} at 0x{rec_start:06X} ---")
    for i in range(0, len(rec), 4):
        u32 = struct.unpack_from('<I', rec, i)[0]
        f32 = struct.unpack_from('<f', rec, i)[0]
        h = rec[i:i+4].hex(' ')
        label = ""
        if 0.001 < abs(f32) < 10000000:
            label = f"  [f32={f32:.6f}]"
        elif u32 < 1000 and u32 > 0:
            label = f"  [u32={u32}]"
        print(f"  +{i:2d}: {h}  u32={u32:10d}{label}")
    print()

# Now show the actual 41-byte record in a structured way
# Parse the record assuming specific field positions
print(f"=== Parsing 41-byte records as OHLCV ===\n")

# Based on visual inspection of the hex dump:
# The record has 4-byte groups with values around 2.03 (float32 from XX CA/C9 44 patterns)
# Let me identify which groups are OHLCV

# Find all AC anchors in the main data area (after 0x565400)
main_positions = [p for p in positions if p > 0x565400]
print(f"Main data anchors (after 0x565400): {len(main_positions)}")

# Parse 10 records
for rec_idx in range(min(10, len(main_positions))):
    anchor_pos = main_positions[rec_idx]
    rec_start = anchor_pos - 16
    rec = data[rec_start:rec_start + RECORD_SIZE]

    # Parse 4-byte float32 values
    values = []
    for i in range(0, RECORD_SIZE, 4):
        f32 = struct.unpack_from('<f', rec, i)[0]
        values.append(f32)

    # The anchor float should always be ~7.202597
    # Find which index the anchor is at
    anchor_idx = -1
    for i, v in enumerate(values):
        if abs(v - 7.202597) < 0.001:
            anchor_idx = i
            break

    print(f"[{rec_idx:3d}] anchor_idx={anchor_idx} values=", end="")
    for i, v in enumerate(values):
        if i == anchor_idx:
            print(f"[{v:.4f}]*", end=" ")
        elif 0.0001 < abs(v) < 100000:
            print(f"{v:.4f}", end=" ")
        else:
            print(f"{v:.2e}", end=" ")
    print()
