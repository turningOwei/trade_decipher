#!/usr/bin/env python3
"""
从源码逻辑分析 MIN.DY2。

关键事实（全部来自反汇编，不是猜测）：

1. 主循环期望标记流格式（0xFF + type word），但 MIN.DY2 是 80 字节记录格式
2. 80 字节记录结构（从 0x5FD010/0x5FD700 确定）：
   +0x00: dword
   +0x04: dword
   +0x0C: word
   +0x14: word
   +0x20: dword
   +0x28: double
   +0x30: double
   +0x38: double
   +0x48: double (转换结果)

3. 显示函数读取的字段：
   - [record+0]: dword
   - [record+4]: dword
   - [record+0x30]: double (值)
   - [record+0x38]: double (价格)
   - [record+0x28]: double (某些显示路径)
   - [record+0x20]: dword (某些显示路径)

4. 转换函数 0x5FD700 的操作：
   - [record+8]-1 = 跳转表索引 (0-3)
   - index 0: result = [record+0x38]
   - index 1: result = [record+0x30] + 1.0
   - index 2: result = (1.0 - [record+0x30]) * [record+0x38]
   - index 3: 直接返回累加值

问题：MIN.DY2 中的 80 字节块是否匹配这个记录结构？
即：+0x30, +0x38, +0x48 是否有合理的 double 值？
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

# ============================================================
# 从源码确定的 80 字节记录结构，验证 MIN.DY2 中的数据
# ============================================================

# Find the anchor pattern: ac 7b e6 40 (float32)
# This appears in every record at a consistent offset
anchor_pattern = b'\xac\x7b\xe6\x40'

# Find first occurrence after 0x500000
print("=== Locating records in MIN.DY2 ===\n")

first_anchor = data.find(anchor_pattern, 0x560000)
print(f"First anchor after 0x560000: 0x{first_anchor:06X}")

# Find stride
second_anchor = data.find(anchor_pattern, first_anchor + 1)
stride = second_anchor - first_anchor
print(f"Second anchor: 0x{second_anchor:06X}")
print(f"Stride between anchors: {stride}")

# The anchor is at a fixed offset within the 80-byte record.
# Determine the record start by finding where the 80-byte block begins.
# Try all possible offsets from 0 to stride-1
print(f"\n=== Determining record start offset ===")
print(f"Anchor is at position +X within each {stride}-byte record\n")

# For each possible record start (anchor - X), check if the resulting
# 80-byte blocks have valid doubles at +0x30 and +0x38
for offset_from_anchor in range(-10, 10):
    rec_start = first_anchor + offset_from_anchor

    # Check 3 consecutive records
    valid = 0
    for j in range(3):
        base = rec_start + j * stride
        if base < 0 or base + 80 > len(data):
            continue
        rec = data[base:base+80]

        # Check +0x30 and +0x38 for reasonable doubles
        d30 = struct.unpack_from('<d', rec, 0x30)[0]
        d38 = struct.unpack_from('<d', rec, 0x38)[0]

        # Reasonable range for price data: 0.01 to 99999
        if (0.01 < abs(d30) < 99999) or (0.01 < abs(d38) < 99999):
            valid += 1

    if valid >= 2:
        print(f"  Record start = anchor {offset_from_anchor:+d} = 0x{rec_start:06X}")
        print(f"    {valid}/3 records have valid doubles at +0x30/+0x38")

        # Show first record
        rec = data[rec_start:rec_start+80]
        for i in range(0, 80, 8):
            d = struct.unpack_from('<d', rec, i)[0]
            h = rec[i:i+8].hex(' ')
            print(f"    +{i:2d}: {h} = {d:.6f}")
        print()

# ============================================================
# Try interpreting as 16-byte or 4-byte fields (not 8-byte doubles)
# ============================================================
print("=== Trying 4-byte (uint32/float32) fields at 80-byte stride ===\n")

# Record is 80 bytes = 20 * 4 bytes
# Try to find which 4-byte offsets have consistent meaningful values

# Use the first anchor to find record start
# Assume record starts where there's a transition from zeros to data
# Look for the first non-zero byte before the anchor

for candidate_start in range(first_anchor - 80, first_anchor):
    # Check if candidate_start is the start of an 80-byte aligned block
    # by seeing if candidate_start + 80 also has the anchor at the same relative position
    offset_in_rec = first_anchor - candidate_start

    if offset_in_rec < 0 or offset_in_rec >= 80:
        continue

    # Check next record
    next_rec_start = candidate_start + stride
    if next_rec_start + offset_in_rec + 4 > len(data):
        continue

    # Verify anchor position
    if data[next_rec_start + offset_in_rec:next_rec_start + offset_in_rec + 4] == anchor_pattern:
        print(f"  Candidate record start: 0x{candidate_start:06X}")
        print(f"  Anchor at +{offset_in_rec}")

        rec1 = data[candidate_start:candidate_start + stride]
        rec2 = data[candidate_start + stride:candidate_start + 2 * stride]

        print(f"\n  Record 1 uint32/float32 fields:")
        for i in range(0, min(80, len(rec1)), 4):
            u32 = struct.unpack_from('<I', rec1, i)[0]
            f32 = struct.unpack_from('<f', rec1, i)[0]
            h = rec1[i:i+4].hex(' ')
            print(f"    +{i:2d}: {h} → u32={u32:10d}, f32={f32:.6f}")

        print(f"\n  Record 2 uint32/float32 fields:")
        for i in range(0, min(80, len(rec2)), 4):
            u32 = struct.unpack_from('<I', rec2, i)[0]
            f32 = struct.unpack_from('<f', rec2, i)[0]
            h = rec2[i:i+4].hex(' ')
            print(f"    +{i:2d}: {h} → u32={u32:10d}, f32={f32:.6f}")

        break
