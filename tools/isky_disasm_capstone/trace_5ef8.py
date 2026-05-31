#!/usr/bin/env python3
"""
Trace 0x405EF8 — the common landing point for most type handlers.
This is where the loop position is updated and we return to the main loop.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Trace from 0x405EF8 to the end of the function
print("=== Code from 0x405EF8 to end of main function ===\n")

# The main function ends at 0x406081 (ret)
code = image[0x5EF8:0x6082]
for insn in md.disasm(code, BASE + 0x5EF8):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    highlights = []

    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
        if op.type == X86_OP_IMM and insn.mnemonic == 'call':
            target = op.value.imm
            highlights.append(f"CALL_0x{target:08X}")

    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    if insn.mnemonic == 'call':
        marker = "  <<< CALL"
    if insn.mnemonic.startswith('j'):
        marker = "  <<< JUMP"

    print(f"    0x{addr:08X}:+0x{rva-0x5EF8:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# Also trace 0x40607A (reached from 0x405923: jne for 0xD8FF check)
# ============================================================
print("\n\n=== Code at 0x40607A (fallback path from 0xD8FF check) ===\n")

code = image[0x607A:0x6082]
for insn in md.disasm(code, BASE + 0x607A):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    marker = ""
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    print(f"    0x{addr:08X}:+0x{rva-0x607A:04X}: {insn.mnemonic:<12s} {op_str}{marker}")
