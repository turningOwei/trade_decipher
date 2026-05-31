#!/usr/bin/env python3
"""
1. Look at code at 0x200778 (caller of display function)
2. Find the complete function containing 0x200778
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
# 1. Show context around 0x200778
# ============================================================
print("=== Context around caller at 0x200778 ===\n")

# Show bytes
for i in range(0x200778, 0x200790):
    print(f"  0x{BASE+i:08X}: {image[i]:02x}")

print()

# Disassemble a larger range around it
code = image[0x200500:0x200A00]
for insn in md.disasm(code, BASE + 0x200500):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    marker = ""
    if rva == 0x200778:
        marker = "  <<< CALL DISPLAY"
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    # Look for function boundaries
    if insn.mnemonic == 'push' and 'ebp' in op_str:
        marker += "  <<< PROLOGUE"
    if insn.mnemonic == 'mov' and op_str == 'ebp, esp':
        marker += "  <<< MOV EBP,ESP"
    print(f"    0x{addr:08X}:+0x{rva-0x200500:05X}: {insn.mnemonic:<12s} {op_str}{marker}")
