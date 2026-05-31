#!/usr/bin/env python3
"""
纯粹从源码逻辑出发：isky_unpacked.exe 如何加载和处理数据。

不做任何关于数据格式的假设。
只追踪源码中存在的代码路径。
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from collections import Counter

BASE = 0x00400000
with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(start_rva, end_rva):
    code = image[start_rva:end_rva]
    for insn in md.disasm(code, BASE + start_rva):
        print(f"  0x{insn.address:08X}: {insn.mnemonic:12s} {insn.op_str}")

print("=" * 80)
print("问题: isky_unpacked.exe 是否从 MIN.DY2 中提取了任何数据？")
print("=" * 80)

# ============================================================
# 1. 追踪主循环中所有能写入数据的路径
# ============================================================
print("\n【步骤1】主循环中哪些分支写入数据？")
print()

# 从 COMPLETE_SOURCE_ANALYSIS_V2.md 已知的主循环分发:
# 0xC0FF-0xC3FF/0xCAFF/0xCBFF → 0x4059B9 (写元数据到 [edi])
# 0xDAFF → 0x405F34 (写记录到 [0xC9EBF8])
# 0xE0FF → 0x405DA9 (字符串比较)
# 0xE1FF → 0x405C55 (数据处理)
# 0xEEFF → 0x405BE1 (数据处理)
# 其他 → 跳过

# 关键问题：哪些路径写入到最终会被显示函数读取的缓冲区？
# 显示函数从 [edi+0xCC] 读取记录，[edi+0xCC] 指向 [0xC9EBF8]

# 搜索所有写入 [0xC9EBF8] 附近地址的指令
# [0xC9EBF8] = 记录缓冲区基址
# 显示函数使用 [context+0xCC] 作为记录基址

print("【步骤2】搜索所有写入 [0xC9EBF8] 区域的代码路径\n")

# 查找对 0xC9EBF8 的引用（前4字节 = 0xF8 0xEB 0xC9 0x00）
refs_to_buffer = []
for off in range(0, 0x400000 - 4):
    if image[off:off+4] == b'\xf8\xeb\xc9\x00':
        refs_to_buffer.append(BASE + off)

print(f"找到 {len(refs_to_buffer)} 处引用 [0xC9EBF8]")

# 对每个引用，反汇编周围的指令来理解上下文
for ref_addr in refs_to_buffer[:30]:
    rva = ref_addr - BASE
    print(f"\n  0x{ref_addr:08X} (RVA 0x{rva:06X}):")
    # Show 5 instructions before and after
    start = max(0, rva - 30)
    code = image[start:rva+20]
    for insn in md.disasm(code, BASE + start):
        prefix = "  >>> " if insn.address == ref_addr else "      "
        print(f"{prefix}0x{insn.address:08X}: {insn.mnemonic:12s} {insn.op_str}")

# ============================================================
# 2. 0xE0FF, 0xE1FF, 0xEEFF 处理器是否也写入数据？
# ============================================================
print("\n" + "=" * 80)
print("【步骤3】检查 0xE0FF (0x405DA9), 0xE1FF (0x405C55), 0xEEFF (0x405BE1)")
print("=" * 80)

for handler_rva, name in [(0x5DA9, "E0FF"), (0x5C55, "E1FF"), (0x5BE1, "EEFF")]:
    print(f"\n--- 0x{name} handler at 0x{BASE+handler_rva:08X} ---")
    disasm_range(handler_rva, handler_rva + 120)

# ============================================================
# 3. 主循环中的默认路径 — 非 0xFF 字节
# ============================================================
print("\n" + "=" * 80)
print("【步骤4】非 0xFF 字节路径 (0x405BD5)")
print("=" * 80)
print("源码: 0x405BD5: edx++ (position++)")
print("      不读取任何数据，不写入任何缓冲区")
print("结论: 非 0xFF 字节被简单跳过")

# ============================================================
# 4. 二级检查路径 (0x405B25) 中写入数据的路径
# ============================================================
print("\n" + "=" * 80)
print("【步骤5】二级检查路径 (0x405B25) 的完整追踪")
print("=" * 80)
print()
print("0x405B25: cmp [0xC9EFFC], 6")
print("0x405B2C: jne 0x405B3F          ; != 6 → 跳过")
print("0x405B2E: ax = word [esi]        ; 再读 word[esi]")
print("0x405B31: cmp ax, 0x2FF")
print("0x405B35: jb 0x405B3F")
print("0x405B37: cmp ax, 0xBFFF")
print("0x405B3B: ja 0x405B3F")
print("0x405B3D: ebx = 0")
print()
print("通过二级检查后:")
disasm_range(0x5B4E, 0x5B4E + 120)

# ============================================================
# 5. 0xC4FF (0x405BB2), 0xDBFF (0x405B94), 0xDDFF (0x405B64) 处理器
# ============================================================
print("\n" + "=" * 80)
print("【步骤6】二级检查中调用的处理器")
print("=" * 80)

for handler_rva, name in [(0x5BB2, "C4FF→0x405164"), (0x5B94, "DBFF→0x404DDF")]:
    print(f"\n--- {name} ---")
    disasm_range(handler_rva, handler_rva + 80)

# Also check 0x405164 and 0x404DDF directly
print("\n--- 0x405164 (called by C4FF path) ---")
disasm_range(0x5164, 0x5164 + 150)

print("\n--- 0x404DDF (called by DBFF path) ---")
disasm_range(0x4DDF, 0x4DDF + 150)
