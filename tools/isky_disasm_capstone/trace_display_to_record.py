#!/usr/bin/env python3
"""
从显示函数逆向推导记录结构。
不猜测数据格式，从源码逻辑出发：
1. 显示函数 0x5FD010 读取什么？
2. 数据转换函数 0x5FD700 如何构建记录？
3. 记录缓冲区 [0xC9EBF8] 的结构是什么？

目标：找出 isky_unpacked.exe 期望的记录格式，
然后看 MIN.DY2 中是否有对应的数据。
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = 0x00400000
with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(start_rva, end_rva):
    """Disassemble a range and return instructions."""
    code = image[start_rva:end_rva]
    for insn in md.disasm(code, BASE + start_rva):
        print(f"  0x{insn.address:08X}: {insn.mnemonic:10s} {insn.op_str}")

print("=" * 80)
print("1. 显示函数 0x5FD010 — 读取记录的结构")
print("=" * 80)
print()

# The display function is at RVA 0x1FD010 (VA 0x5FD010)
# Let's trace what it reads from the record buffer
DISPLAY_RVA = 0x1FD010
DISPLAY_END = 0x1FD010 + 500

print(f"Disassembling display function 0x{BASE + DISPLAY_RVA:08X}:")
disasm_range(DISPLAY_RVA, DISPLAY_RVA + 200)

print()
print("=" * 80)
print("2. 数据转换函数 0x5FD700 — 如何构建记录 [record+0x48]")
print("=" * 80)
print()

TRANSFORM_RVA = 0x1FD700
print(f"Disassembling transform function 0x{BASE + TRANSFORM_RVA:08X}:")
disasm_range(TRANSFORM_RVA, TRANSFORM_RVA + 300)

print()
print("=" * 80)
print("3. 0xDAFF 处理器 0x405F34 — 唯一写入 [0xC9EBF8] 的路径")
print("=" * 80)
print()

DAFF_RVA = 0x5F34
print(f"Disassembling 0xDAFF handler 0x{BASE + DAFF_RVA:08X}:")
disasm_range(DAFF_RVA, DAFF_RVA + 300)

print()
print("=" * 80)
print("4. 搜索所有写入 [0xC9EBF8] 的指令")
print("=" * 80)
print()

# Search for all writes to 0xC9EBF8
target = b'\xf8\xeb\xc9\x00'  # [0xC9EBF8] little-endian
print("Searching for all references to [0xC9EBF8] in binary...\n")

for off in range(0, 0x400000 - 6):
    if image[off:off+4] == target:
        # Check what instruction this is
        va = BASE + off
        for insn in md.disasm(image[off:off+15], va):
            print(f"  0x{va:08X}: {insn.mnemonic:10s} {insn.op_str}")
