#!/usr/bin/env python3
"""
Trace main loop from 0x405D91 to RET at 0x406081.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

print("=== Main loop: 0x405D91 to 0x406081 (ret 0xc) ===\n")
off = 0x5D91
func_start = 0x58AD
code = image[off:0x6082]
for insn in md.disasm(code, BASE + off):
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
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< RET")
    else:
        print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
