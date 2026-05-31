#!/usr/bin/env python3
"""
Disassemble 0x4060CF fully.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

print("=== Disassemble from 0x4060CF (to RET at 0x406490) ===\n")
off = 0x60CF
code = image[off:0x6491]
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
        print(f"    0x{addr:08X}:+0x{rel-off:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< RET")
    else:
        print(f"    0x{addr:08X}:+0x{rel-off:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
