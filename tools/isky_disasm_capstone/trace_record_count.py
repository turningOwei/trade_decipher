#!/usr/bin/env python3
"""
Trace the function around 0x40A368 where record count (0xC9EF24) is set.
This is the key function that processes extracted data.

Also trace around 0x409DC8 where 0xC9EF24 is read.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# 1. Function around 0x40A368 - record count setter
# ============================================================
print("=== Function around 0x40A368 (record count write) ===\n")

# Find function start
func_start = None
for off in range(0xA200, 0xA368):
    if image[off:off+3] == b'\x55\x8b\xec':
        has_ret = False
        for r in range(off+3, 0xA368):
            if image[r:r+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            func_start = off
            print(f"Function starts at: 0x{BASE+off:08X}")
            break

if func_start:
    code = image[func_start:func_start+800]
    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        rel = addr - BASE
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
                if 0x00A00000 <= disp <= 0x00B60000:
                    highlights.append(f"D=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.mnemonic == 'ret' and rel - func_start > 100:
            print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
            break
        print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Function around 0x409DC8 - reads record count
# ============================================================
print("\n\n=== Function around 0x409DC8 (record count read) ===\n")

# Find function start
func_start = None
for off in range(0x9D30, 0x9DC8):
    if image[off:off+3] == b'\x55\x8b\xec':
        has_ret = False
        for r in range(off+3, 0x9DC8):
            if image[r:r+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            func_start = off
            print(f"Function starts at: 0x{BASE+off:08X}")
            break

if func_start:
    code = image[func_start:func_start+500]
    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        rel = addr - BASE
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.mnemonic == 'ret' and rel - func_start > 80:
            print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
            break
        print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. The function at 0x409D30 - called from 0x409D1B
# ============================================================
print("\n\n=== Function 0x409D30 (file reading) ===\n")
code = image[0x9D30:0x9D30+300]
for insn in md.disasm(code, BASE + 0x9D30):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0x9D30 > 50:
        print(f"    0x{addr:08X}:+0x{rel-0x9D30:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9D30:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
