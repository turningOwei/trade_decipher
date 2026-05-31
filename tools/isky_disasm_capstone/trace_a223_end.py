#!/usr/bin/env python3
"""
Disassemble the critical middle and end sections of function 0x409E66.

Section 1: 0xA223-0xA368 (where record count and MIN flag are set)
Section 2: 0xA368-0xA4A8 (where buffer pointers are set, function returns)

From source code analysis:
- At 0xA368: mov dword ptr [0xC9EF24], eax  (record count)
- At 0xA36D: mov dword ptr [0xC9EF28], 1    (MIN flag)
- At 0xA3AC: mov dword ptr [0xC9EF50], eax  (buffer pointer?)
- At 0xA3D8: mov dword ptr [0xC9EF58], eax  (data pointer?)
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# Section 1: 0xA223-0xA4A8 - the complete latter half of 0x409E66
# ============================================================
print("=== Function 0x409E66: Section 0xA223-0xA4A8 ===\n")
code = image[0xA223:0xA4AD]
for insn in md.disasm(code, BASE + 0xA223):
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
        if op.type == X86_OP_IMM:
            imm = op.imm
            if 0x00C90000 <= imm <= 0x00CB0000:
                highlights.append(f"G=0x{imm:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic.startswith('ret'):
        print(f"    0x{addr:08X}:+0x{rel-0x9E66:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9E66:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
