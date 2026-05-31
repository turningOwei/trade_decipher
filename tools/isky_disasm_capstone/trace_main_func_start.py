#!/usr/bin/env python3
"""
Trace function 0x4058AD (main processing) from START.
This is where the file data should be read.
Show the COMPLETE function from prologue to RET.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Find function: start at 0x4058AD, find RET
print("=== Function 0x4058AD (main processing) - COMPLETE ===\n")

func_end = None
for i in range(0x58AD, 0x5B00):
    if image[i:i+1] == b'\xc3':
        func_end = i
        break

if func_end:
    code = image[0x58AD:func_end+1]
    for insn in md.disasm(code, BASE + 0x58AD):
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

        print(f"    0x{addr:08X}:+0x{rva-0x58AD:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
