#!/usr/bin/env python3
"""
Precisely trace the type-checking code from the main loop.
Disassemble the exact instructions that read and dispatch on marker type.
Focus on: 0x4058F1-0x405D90 area where type dispatch happens.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Disassemble the type dispatch area
# From COMPLETE_SOURCE_ANALYSIS: type dispatch starts at 0x4058F5
# Let's show ALL code from 0x4058F5 to 0x405DA9 (before string comparison)
print("=== Type dispatch code (0x4058F5 to 0x405DA9) ===\n")
code = image[0x58F5:0x5DA9]
for insn in md.disasm(code, BASE + 0x58F5):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str

    # Highlight jumps and comparisons
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_IMM:
            imm = op.value.imm
            imm_rva = imm - BASE
            if 0x600000 <= imm_rva <= 0x660000:
                s = image[imm_rva:imm_rva+30]
                if b'\x00' in s:
                    text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
                    highlights.append(f"'{text}'")
            if imm_rva == 0x1FD010:
                highlights.append("DISPLAY_FN")

    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if insn.mnemonic.startswith('j'):
        marker = "  <<< JUMP"
    if insn.mnemonic == 'cmp':
        marker = "  <<< COMPARE"
    if insn.mnemonic == 'call':
        marker = "  <<< CALL"

    print(f"    0x{addr:08X}:+0x{rva-0x58F5:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
