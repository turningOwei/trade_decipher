#!/usr/bin/env python3
"""
Trace the 0xEEFF handler at 0x405BE1 and surrounding code.
This is reached when raw_type == 0xEEFF.
Also trace the code AFTER 0x405B25 (secondary check path).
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
# 1. 0xEEFF handler at 0x405BE1
# ============================================================
print("=== 0xEEFF handler (0x405BE1 to end) ===\n")

code = image[0x5BE1:0x5C60]
for insn in md.disasm(code, BASE + 0x5BE1):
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
        if op.type == X86_OP_IMM and insn.mnemonic == 'push':
            imm = op.value.imm
            imm_rva = imm - BASE
            if 0x600000 <= imm_rva <= 0x660000:
                s = image[imm_rva:imm_rva+50]
                if b'\x00' in s:
                    text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
                    highlights.append(f"'{text}'")

    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    if insn.mnemonic == 'call':
        marker = "  <<< CALL"
    if insn.mnemonic.startswith('j'):
        marker = "  <<< JUMP"

    print(f"    0x{addr:08X}:+0x{rva-0x5BE1:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# 2. Secondary check path at 0x405B25
# This handles types 0x2FF to 0xBFFF
# ============================================================
print("\n\n=== Secondary path at 0x405B25 (types 0x2FF-0xBFFF) ===\n")

code = image[0x5B25:0x5BE1]
for insn in md.disasm(code, BASE + 0x5B25):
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

    print(f"    0x{addr:08X}:+0x{rva-0x5B25:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
