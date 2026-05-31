#!/usr/bin/env python3
"""
从源码确定的记录结构解析 MIN.DY2。

关键发现（全部来自反汇编）：
1. isky_unpacked.exe 不能处理 MIN.DY2（fread bug + 没有 0xDAFF 标记）
2. 但显示函数期望的记录结构是确定的（80 字节）：
   +0x00: dword
   +0x04: dword
   +0x08: dword (字段索引, 1-based)
   +0x0C: word
   +0x14: word
   +0x20: dword
   +0x28: double
   +0x30: double (值)
   +0x38: double (价格)
   +0x48: double (转换结果)

3. MIN.DY2 中有 3 个 0xDAFF 标记，但位于 0x60C055, 0x6E38A4, 0x747BFB
   （isky_unpacked.exe 因 fread bug 永远读不到）

4. MIN.DY2 的实际数据：80 字节 stride，从 ~0x565400 开始

现在直接从 MIN.DY2 数据区解析，使用显示函数期望的字段偏移。
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print("=" * 70)
print("从源码记录结构解析 MIN.DY2")
print("=" * 70)
print()

# ============================================================
# 步骤1：找到数据区的起始位置
# 从反汇编已知：显示函数从 [context+0xCC] 获取记录基址
# 记录缓冲区 [0xC9EBF8] 初始化为全零
# 实际数据应该从文件中某个偏移开始
# ============================================================

# 查找数据区：从 0x565400 附近开始有连续的非零数据
# 但我们需要用显示函数期望的字段来验证

# 显示函数读取的关键字段：
# [record+0x30]: double
# [record+0x38]: double
# [record+0x48]: double (转换结果)

# 尝试以 80 字节为步长扫描，寻找合理的 double 值
SCAN_START = 0x565000
SCAN_END = 0x580000
RECORD_SIZE = 80

print(f"扫描范围: 0x{SCAN_START:X} - 0x{SCAN_END:X}")
print(f"记录大小: {RECORD_SIZE} 字节\n")

# 尝试不同的偏移对齐
for alignment in range(0, 80, 4):
    valid_records = 0
    first_valid = -1

    for offset in range(SCAN_START + alignment, SCAN_END, RECORD_SIZE):
        if offset + RECORD_SIZE > len(data):
            break

        rec = data[offset:offset + RECORD_SIZE]

        # 检查 +0x30 和 +0x38 是否为合理的 double 值
        d30 = struct.unpack_from('<d', rec, 0x30)[0]
        d38 = struct.unpack_from('<d', rec, 0x38)[0]

        # 合理的金融数据范围
        if (0.001 < abs(d30) < 100000) or (0.001 < abs(d38) < 100000):
            valid_records += 1
            if first_valid < 0:
                first_valid = offset

    if valid_records >= 10:
        print(f"alignment={alignment:2d}: {valid_records} valid records, first at 0x{first_valid:X}")

# ============================================================
# 步骤2：用找到的最佳对齐解析记录
# ============================================================
# 先找到哪个 alignment 有最多的有效记录
best_alignment = 0
best_count = 0
best_first = 0

for alignment in range(0, 80, 4):
    valid_records = 0
    first_valid = -1

    for offset in range(SCAN_START + alignment, SCAN_END, RECORD_SIZE):
        if offset + RECORD_SIZE > len(data):
            break

        rec = data[offset:offset + RECORD_SIZE]
        d30 = struct.unpack_from('<d', rec, 0x30)[0]
        d38 = struct.unpack_from('<d', rec, 0x38)[0]

        if (0.001 < abs(d30) < 100000) or (0.001 < abs(d38) < 100000):
            valid_records += 1
            if first_valid < 0:
                first_valid = offset

    if valid_records > best_count:
        best_count = valid_records
        best_alignment = alignment
        best_first = first_valid

print(f"\n最佳对齐: +{best_alignment} bytes, {best_count} 条有效记录")
print(f"第一条有效记录: 0x{best_first:X}")

# 显示前 5 条记录
print(f"\n{'='*70}")
print(f"前 5 条记录 (80 字节, alignment={best_alignment})")
print(f"{'='*70}\n")

for rec_idx in range(5):
    offset = best_first + rec_idx * RECORD_SIZE
    if offset + RECORD_SIZE > len(data):
        break

    rec = data[offset:offset + RECORD_SIZE]

    print(f"--- 记录 {rec_idx} at 0x{offset:06X} ---")

    # Hex dump
    for i in range(0, 80, 16):
        chunk = rec[i:i+16]
        hex_str = chunk.hex(' ')
        ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  +{i:2d}: {hex_str:<48s} {ascii_str}")

    # Parse as display function expects
    print("  显示函数字段:")
    d00 = struct.unpack_from('<d', rec, 0x00)[0]
    d08 = struct.unpack_from('<d', rec, 0x08)[0]
    d30 = struct.unpack_from('<d', rec, 0x30)[0]
    d38 = struct.unpack_from('<d', rec, 0x38)[0]
    d48 = struct.unpack_from('<d', rec, 0x48)[0]

    print(f"    +0x00 double: {d00:.6f}")
    print(f"    +0x08 double: {d08:.6f}")
    print(f"    +0x30 double: {d30:.6f}")
    print(f"    +0x38 double: {d38:.6f}")
    print(f"    +0x48 double: {d48:.6f}")
    print()

# ============================================================
# 步骤3：如果 80 字节记录不对，尝试 float32
# ============================================================
print(f"{'='*70}")
print("如果 80 字节记录不对，尝试 32-bit float 字段")
print(f"{'='*70}\n")

# 显示函数使用 [record+0x30] 和 [record+0x38] 作为 double
# 但如果数据实际用 32-bit float 编码呢？

# 从转换函数 0x5FD700:
# index 0: xmm0 = [record+0x38]    → 直接读取 double
# index 1: xmm0 = [record+0x30] + 1.0
# index 2: xmm0 = (1.0 - [record+0x30]) * [record+0x38]

# 这些明确使用 double (movsd), 不是 float32

# 所以如果 MIN.DY2 的记录不是 80 字节，
# 那可能是 MIN.DY2 用了不同的编码格式。

# 让我们用 0xDAFF 处理器写入的数据来反推格式
# 0xDAFF 在 MIN.DY2 中有 3 个位置：0x60C055, 0x6E38A4, 0x747BFB

print("=== 分析 0xDAFF 标记处的数据 ===\n")

for daff_pos in [0x60C055, 0x6E38A4, 0x747BFB]:
    print(f"0xDAFF at 0x{daff_pos:X}:")
    # 0xDAFF 后面是什么？
    # 从 0x405F34: byte[esi+4] 读取子记录数
    chunk = data[daff_pos:daff_pos+64]
    for i in range(0, len(chunk), 16):
        c = chunk[i:i+16]
        h = c.hex(' ')
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in c)
        print(f"  +{i:2d}: {h:<48s} {a}")

    # 0x405F56: cmp byte [eax+ecx+4], 4
    # 即 byte at 0xDAFF+4
    sub_count = data[daff_pos + 4]
    print(f"  byte[+4] (sub_count) = {sub_count}")
    print()
