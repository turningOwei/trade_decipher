#!/usr/bin/env python3
"""
从源码逻辑推导 MIN.DY2 数据格式。

从反汇编确定的事实：

1. **记录结构** (80 字节 = 0x50):
   +0x00: dword (未知)
   +0x04: dword (未知)
   +0x08: dword (字段索引, 1-based)
   +0x0C: word (代码)
   +0x14: word (名称)
   +0x20: dword (某些显示路径使用)
   +0x28: double (field_index=24 的显示路径使用)
   +0x30: double (值/偏移)
   +0x38: double (价格值)
   +0x48: double (转换后的累加值)

2. **转换逻辑** (0x5FD700):
   - 常数 0xA0B788 = double 1.0
   - index 0: result = [record+0x38]           (直接读取价格)
   - index 1: result = [record+0x30] + 1.0     (值+1)
   - index 2: result = (1.0 - [record+0x30]) * [record+0x38]  (涨跌 * 价格)
   - index 3: 默认/错误

3. **显示逻辑** (0x5FD010):
   - field_index 1: 直接读取 [record+0x38], 格式 "%.2f"
   - field_index 2: [0xC954C0] = 1, 然后跳到 field_index 1 的路径
   - field_index 4: 字符串处理 + [record+0x38], 格式 "%.2f"
   - field_index 5/16: 读取 [record+0x20] (dword), 格式 "%d"
   - field_index 24: 读取 [record+0x28] (double) + [record+0x20] (dword)
   - field_index 25-28: 时间格式, 调用 0x587730 格式化

4. **0xDAFF 处理器** (0x405F34):
   - 读取 byte[esi+4] = 子记录数量
   - 调用 0x40624E 计算偏移
   - 调用 0x406294 写入记录
   - 写入 [esi+0x30], [esi+0x0C], [esi+0x14]

5. **0xDAFF 子函数 0x406294**:
   - 当参数2 != 0: 写入连续的 dword 到 [ecx+0x38], 每个 +8 递增
   - 当参数2 == 0: 用除法计算步长, 写入 dword 到 [ecx+0x38 + i*4]

关键洞察：0xDAFF 处理器期望文件中 0xDAFF 标记后面跟着子记录数据。
MIN.DY2 中第一个 0xFF 后面是 0x0C (word=0x0CFF), 不匹配 0xDAFF。

所以我们需要：
1. 确认 MIN.DY2 中是否存在 0xDAFF 标记
2. 如果不存在，需要找出 MIN.DY2 的实际记录格式
"""
import struct
from collections import Counter

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print(f"MIN.DY2 文件大小: {len(data)} bytes (0x{len(data):X})")
print()

# ============================================================
# 1. 查找所有 0xDAFF 标记
# ============================================================
print("=== 搜索 0xDAFF 标记 ===")
daff_positions = []
pos = 0
while True:
    idx = data.find(b'\xff\xda', pos)
    if idx == -1:
        break
    daff_positions.append(idx)
    pos = idx + 1

print(f"0xDAFF 标记数量: {len(daff_positions)}")
if daff_positions:
    print(f"位置: {[hex(p) for p in daff_positions[:10]]}")
    # Check if preceded by 0xFF
    for p in daff_positions[:5]:
        print(f"  0x{p:06X}: previous byte = 0x{data[p-1]:02X}")
else:
    # Check for 0xDA anywhere near 0xFF
    print("没有 0xDAFF 标记，检查 0xFF 后的字节分布...")

    ff_followers = Counter()
    pos = 0
    while True:
        idx = data.find(b'\xff', pos)
        if idx == -1:
            break
        if idx + 1 < len(data):
            follower = data[idx + 1]
            ff_followers[follower] += 1
        pos = idx + 1

    print("\n0xFF 后面的字节分布:")
    for byte_val, count in ff_followers.most_common(20):
        word_val = byte_val | (0xFF << 8)
        print(f"  0xFF 后 = 0x{byte_val:02X} (word=0x{word_val:04X}): {count} 次")

print()

# ============================================================
# 2. 查看 0x20C 附近的数据区开头
# ============================================================
print("=== 数据区开头 (0x20C - 0x300) ===")
for i in range(0x20C, 0x300, 16):
    chunk = data[i:i+16]
    if all(b == 0 for b in chunk):
        continue
    hex_str = chunk.hex(' ')
    ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
    print(f"  0x{i:06X}: {hex_str:<48s} {ascii_str}")

print()

# ============================================================
# 3. 查看 0xFF 附近的数据（第一个 0xFF 前后 64 字节）
# ============================================================
first_ff = data.find(b'\xff')
print(f"=== 第一个 0xFF 附近 (0x{first_ff:X} - 64 到 0x{first_ff:X} + 128) ===\n")
for i in range(first_ff - 64, first_ff + 128, 16):
    if i < 0 or i >= len(data):
        continue
    chunk = data[i:i+16]
    hex_str = chunk.hex(' ')
    ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
    marker = " <-- 0xFF" if i <= first_ff < i+16 else ""
    print(f"  0x{i:06X}: {hex_str:<48s} {ascii_str}{marker}")

print()

# ============================================================
# 4. 查看 0xFF 标记的 2 字节值分布
# ============================================================
print("=== 0xFF 标记的 2 字节值分布 (word[FF position]) ===")
ff_words = Counter()
pos = 0
while True:
    idx = data.find(b'\xff', pos)
    if idx == -1:
        break
    if idx + 1 < len(data):
        word = struct.unpack_from('<H', data, idx)[0]
        ff_words[word] += 1
    pos = idx + 1

print(f"不同的 word[FF] 值: {len(ff_words)}")
for word_val, count in ff_words.most_common(20):
    category = ""
    if word_val in (0xDAFF,):
        category = "DAFF_HANDLER"
    elif word_val in (0xC0FF, 0xC1FF, 0xC2FF, 0xC3FF, 0xCAFF, 0xCBFF):
        category = "METADATA"
    elif 0xD0FF <= word_val <= 0xD9FF:
        category = "SKIP_D0-D9"
    elif word_val in (0xFF, 0x1FF, 0xFFFF):
        category = "SKIP_1BYTE"
    elif word_val == 0xE0FF:
        category = "E0FF_STRING"
    elif word_val == 0xE1FF:
        category = "E1FF_DATA"
    elif word_val == 0xEEFF:
        category = "EEFF_DATA"
    elif 0x2FF <= word_val <= 0xBFFF:
        category = "SECONDARY_CHECK"
    else:
        category = "UNKNOWN"
    print(f"  0x{word_val:04X}: {count:5d}  ({category})")

print()

# ============================================================
# 5. 分析 0x20C 附近的数据结构 — 尝试不同记录大小
# ============================================================
print("=== 尝试不同记录大小来解析数据区 ===")
print("从 0x20C 开始，扫描非零数据...")

# Find first non-zero after 0x20C
first_nonzero = 0x20C
for i in range(0x20C, len(data)):
    if data[i] != 0:
        first_nonzero = i
        break

print(f"第一个非零字节: 0x{first_nonzero:X}")

# Show the data from first_nonzero to first_ff
print(f"\n从 0x{first_nonzero:X} 到 0x{first_ff:X} 的数据结构:")
print(f"总长度: {first_ff - first_nonzero} 字节")

# Look for repeating patterns
for rec_size in [16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64, 80, 96, 128, 256]:
    if (first_ff - first_nonzero) % rec_size == 0:
        count = (first_ff - first_nonzero) // rec_size
        print(f"  记录大小 {rec_size}: {count} 条记录 (整除)")

# Check if the data region has a consistent pattern
print(f"\n数据样本 (前 256 字节):")
for i in range(first_nonzero, min(first_nonzero + 256, first_ff), 16):
    chunk = data[i:i+16]
    hex_str = chunk.hex(' ')
    ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
    print(f"  0x{i:06X}: {hex_str:<48s} {ascii_str}")

print()

# ============================================================
# 6. Check for pattern in the data area: try parsing as fixed-size records
# ============================================================
print("=== 以不同记录大小解析数据区 ===\n")

# Try to find a repeating pattern by looking at autocorrelation
data_region = data[first_nonzero:first_ff]
print(f"数据区域大小: {len(data_region)} bytes")

# Look for self-similarity at different offsets
for stride in [80, 96, 128, 160, 200, 256, 320, 400, 480]:
    if stride >= len(data_region):
        continue
    matches = 0
    total = 0
    for i in range(min(1000, len(data_region) - stride)):
        total += 1
        if data_region[i] == data_region[i + stride]:
            matches += 1
    pct = matches / total * 100 if total > 0 else 0
    if pct > 50:
        print(f"  stride={stride}: {pct:.1f}% byte match ({matches}/{total})")
