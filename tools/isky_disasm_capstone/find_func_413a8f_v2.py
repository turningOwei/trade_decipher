#!/usr/bin/env python3
"""
Find the function containing 0x413A8F.
The last prologue before it was at 0x4134E0, but that function returns at 0x41379F.
0x413A8F is AFTER 0x41379F, so it must be in a DIFFERENT function.

Scan between 0x41379F and 0x413A8F for a prologue.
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
# 1. Scan between 0x41379F and 0x413A8F for prologues
# ============================================================
print("=== Prologues between 0x41379F and 0x413A8F ===\n")
for off in range(0x1379F, 0x13A8F):
    if image[off:off+3] == b'\x55\x8b\xec':
        print(f"  Prologue at 0x{BASE+off:08X}")

# ============================================================
# 2. Also check: is 0x413A8F just data/code within the same function
#    that starts at 0x4134E0? The RET at 0x41379F might be an early return.
# ============================================================
print("\n=== Disassembling 0x41379F to 0x413B00 ===\n")
code = image[0x1379F:0x13B00]
for insn in md.disasm(code, BASE + 0x1379F):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == 5:
            neg = op.mem.disp
            if neg < 0:
                abs_neg = -neg
                if 0x2C80 <= abs_neg <= 0x2DD0:
                    highlights.append(f"STK[ebp-0x{abs_neg:X}]")
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and addr > BASE + 0x13B00:
        break
    if insn.mnemonic == 'ret' and rel > 0x200:
        print(f"    0x{addr:08X}:+0x{rel-0x1379F:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET (large offset)")
    elif highlights or insn.mnemonic in ('call',):
        print(f"    0x{addr:08X}:+0x{rel-0x1379F:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
    elif insn.mnemonic not in ('nop', 'jmp', 'je', 'jne', 'jbe', 'ja', 'jl', 'jge', 'jle', 'jg', 'jae', 'jb', 'jnz', 'jz'):
        # Only print non-branch instructions for context
        pass

# ============================================================
# 3. The function containing 0x413A8F: check 0x41379F area
# ============================================================
print("\n\n=== Code from 0x41379F onwards (full) ===\n")
code = image[0x1379F:0x13B00]
for insn in md.disasm(code, BASE + 0x1379F):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == 5:
            neg = op.mem.disp
            if neg < 0:
                abs_neg = -neg
                if 0x2C80 <= abs_neg <= 0x2DD0:
                    highlights.append(f"STK[ebp-0x{abs_neg:X}]")
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    print(f"    0x{addr:08X}:+0x{rel-0x1379F:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
    if insn.mnemonic == 'ret' and rel > 0x200:
        print("    <-- RET")
        break
