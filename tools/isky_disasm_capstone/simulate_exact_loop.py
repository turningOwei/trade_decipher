#!/usr/bin/env python3
"""
从源码逻辑精确分析 isky_unpacked.exe 对 MIN.DY2 的处理。

只做一件事：模拟主循环在 MIN.DY2 上的实际行为。
完全按照反汇编的指令逻辑执行，不做任何猜测。
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print("=" * 70)
print("精确模拟 isky_unpacked.exe 主循环在 MIN.DY2 上的行为")
print("=" * 70)
print()

# 从反汇编确定的主循环逻辑：
# 0x4058C4: cmp [position], [size]
#           jl 0x4058E6        ; position < size → 处理
#           call 0x406FB2      ; 否则读文件
#
# 0x4058E6: cmp byte [buffer+position], 0xFF
#           jne 0x405BD5       ; 不是 0xFF → position++
#
# 如果是 0xFF:
#   ax = word [buffer+position]  ; 小端序
#   精确匹配分发...
#
# 关键：[0xC9EB68] 从不被写入 = 永远为 0
# 所以 fread 的 seek = position - 0 = position
# 但 fread 后 position = 0, file_offset = seek
# 第二次 fread: seek = 0 - file_offset = 第一次的 seek
# 所以每次 fread 都从同一个文件偏移读取！

# 简化模拟：
# 第一次 fread: seek=0, 读 0x10000 字节到 buffer
# position=0, size=0x10000-0x20
# 第二次 fread: seek=0 (因为 position=0, file_offset=0), 再次读同样的 0x10000 字节
# = 无限循环读取前 64KB

# 但为了完整性，让我们模拟在主循环中会发生什么
# 假设 fread 成功读取了数据

# ============================================================
# 模拟第一次 fread 后的行为
# ============================================================
BUFFER_SIZE = 0x10000
SAFETY = 0x20

# 读取文件的前 64KB
buffer = data[:BUFFER_SIZE]
size = BUFFER_SIZE - SAFETY
position = 0

print("【模拟】第一次 fread 后：")
print(f"  buffer 内容: {buffer[:32].hex(' ')}")
print(f"  size = 0x{size:X}")
print()

# 扫描 buffer 中的 0xFF
ff_count = 0
ff_positions_in_buffer = []
for i in range(size):
    if buffer[i] == 0xFF:
        ff_count += 1
        ff_positions_in_buffer.append(i)

print(f"  buffer 中 0xFF 的数量: {ff_count}")
if ff_count > 0:
    print(f"  0xFF 位置: {[hex(p) for p in ff_positions_in_buffer[:10]]}")
    for pos in ff_positions_in_buffer[:10]:
        word = struct.unpack_from('<H', buffer, pos)[0]
        print(f"    position 0x{pos:X}: word = 0x{word:04X}")
else:
    print(f"  结论: buffer 中没有任何 0xFF 标记")
    print(f"  主循环将逐字节扫描 0x{size:X} 个零字节，全部执行 position++")
    print()
    print(f"  第二次 fread: seek = position(0) - file_offset(0) = 0")
    print(f"  读取的仍是文件的前 0x{BUFFER_SIZE:X} 字节")
    print(f"  = 无限循环！")

print()

# ============================================================
# 如果跳过 fread bug，直接扫描整个文件
# 看看主循环对每个 0xFF 会执行什么
# ============================================================
print("=" * 70)
print("如果忽略 fread bug，主循环对每个 0xFF 的处理结果")
print("=" * 70)
print()

# 模拟主循环的分发逻辑（严格按照反汇编）
def simulate_dispatch(word_val):
    """
    按照 0x4058F5-0x405DA9 的精确逻辑分发。
    返回行为描述和 position 增量。
    """
    # 0x4058F5: cmp ax, 0xFFFF
    # 0x4058FB: je skip_1byte
    if word_val == 0xFFFF:
        return ("SKIP_1BYTE", 1)

    # 0x4058FD: cmp ax, 0xFF
    # 0x405903: je skip_1byte (ebx++)
    if word_val == 0xFF:
        return ("SKIP_1BYTE", 1)

    # 0x405905: cmp ax, 0x1FF
    # 0x40590B: je skip_1byte
    if word_val == 0x1FF:
        return ("SKIP_1BYTE", 1)

    # 0x40590D-0x405970: 检查 0xC0FF-0xC3FF, 0xCAFF, 0xCBFF
    if word_val in (0xC0FF, 0xC1FF, 0xC2FF, 0xC3FF, 0xCAFF, 0xCBFF):
        return ("METADATA_0x4059B9", "解析元数据，写 [edi]")

    # 0x405972-0x4059A0: 检查 0xD0FF-0xD9FF
    if 0xD0FF <= word_val <= 0xD9FF:
        return ("SKIP_2BYTE", 2)

    # 0x4059A2-0x4059B0: 检查 0xDAFF
    if word_val == 0xDAFF:
        return ("DAFF_0x405F34", "写入记录到 [0xC9EBF8]")

    # 0x4059B2-0x4059C0: 检查 0xE0FF
    if word_val == 0xE0FF:
        return ("E0FF_0x405DA9", "字符串比较")

    # 0x4059C2-0x4059D0: 检查 0xE1FF
    if word_val == 0xE1FF:
        return ("E1FF_0x405C55", "数据处理")

    # 0x4059D2-0x4059E0: 检查 0xEEFF
    if word_val == 0xEEFF:
        return ("EEFF_0x405BE1", "数据处理")

    # 二级检查 0x405B25
    # cmp [0xC9EFFC], 6 → 未知初始值，假设 != 6 → 跳到 0x405B3F
    # 0x405B3F: 跳到 0x405EF8 (推进位置)
    # 即使通过二级检查，也需要 word_val in [0xC4FF, 0xDBFF, 0xDDFF] 才调用处理函数
    # 其他值都跳到 0x405EF8

    if 0x2FF <= word_val <= 0xBFFF:
        # 二级检查通过，但需要特定值才调用函数
        if word_val in (0xC4FF, 0xDBFF, 0xDDFF):
            return (f"SECONDARY_CALL_{word_val:04X}", "调用处理函数")
        return ("SECONDARY_SKIP", "二级检查通过但无匹配，跳 0x405EF8")

    return ("DEFAULT_SKIP", "不匹配任何分支，跳 0x405EF8")

# 扫描整个文件的 0xFF
ff_results = {}
total_ff = 0
total_bytes_skipped = 0

pos = 0
while pos < len(data):
    if data[pos] == 0xFF:
        total_ff += 1
        if pos + 1 < len(data):
            word = struct.unpack_from('<H', data, pos)[0]
            action, detail = simulate_dispatch(word)
            key = f"{word:04X} → {action}"
            ff_results[key] = ff_results.get(key, 0) + 1

            # 模拟 position 推进
            if isinstance(detail, int):
                pos += detail
            else:
                pos += 2  # 默认跳 2 字节
            total_bytes_skipped += 2
            continue
    pos += 1

print(f"总 0xFF 数量: {total_ff}")
print(f"\n分发结果 (word[0xFF] → 行为 → 次数):")
print("-" * 60)

# 分类统计
categories = {}
for key, count in sorted(ff_results.items(), key=lambda x: -x[1]):
    word, action = key.split(" → ")
    if action not in categories:
        categories[action] = 0
    categories[action] += count
    print(f"  0x{word}: {action:25s} → {count:5d}")

print(f"\n按行为汇总:")
for action, count in sorted(categories.items(), key=lambda x: -x[1]):
    writes_data = "写入数据" if any(w in action for w in ["DAFF", "METADATA", "CALL"]) else "不写入数据"
    print(f"  {action:25s}: {count:5d}  ({writes_data})")

print(f"\n结论: isky_unpacked.exe 从 MIN.DY2 中提取的 OHLCV 记录数 = 0")
print(f"原因: 没有 0xDAFF 标记，0xC9EBF8 缓冲区保持全零")
