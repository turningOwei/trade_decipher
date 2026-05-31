#!/usr/bin/env python3
"""Trace the data flow: find how isky.exe accesses the DY2 data buffers."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Strategy:
# 1. The previous analysis showed the data is at 0x565400+ in the DY2 file
# 2. The program accesses it through pointers stored in global vars
# 3. Let's trace the function that does the actual data parsing
#
# Key insight from VA 0x0040A30E:
# - [esi] is a word (data type: 1=DAY, 2=MIN, 3=5MIN, etc.)
# - [esi+2] is a word
# - [esi+4] is a dword (data pointer or count)
# - Calls 0x40a63c to process data
# - The data is organized as a structure with type, count, and data pointer
#
# Let's find the data reading function - 0x40a63c is called multiple times

def disasm_func(image, offset, max_bytes=500):
    code = image[offset:offset+max_bytes]
    results = []
    for insn in md.disasm(code, BASE + offset):
        line = f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}"
        # Highlight interesting addresses
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    line += f"  ; GLOBAL 0x{disp:08X}"
                elif 0x00400000 <= disp <= 0x00D00000 and disp != insn.address:
                    line += f"  ; MEM 0x{disp:08X}"
            if op.type == X86_OP_IMM:
                imm = op.imm
                if 0x00C90000 <= imm <= 0x00CB0000:
                    line += f"  ; GLOBAL 0x{imm:08X}"
        results.append((insn.address, insn.mnemonic, insn.op_str, line))
        if insn.mnemonic == "ret" and insn.address - (BASE + offset) > 50:
            line = f"    --- RET at +0x{insn.address - (BASE + offset):X} ---"
            results.append((insn.address, "ret", "", line))
            break
    return results

# Disassemble the helper function 0x40a63c
print("=== Function 0x40A63C (called by data read dispatcher) ===")
for _, _, _, line in disasm_func(image, 0xA63C, 400):
    print(line)

# And 0x40a56d
print("\n=== Function 0x40A56D (data processing helper) ===")
for _, _, _, line in disasm_func(image, 0xA56D, 400):
    print(line)

# And 0x40a709
print("\n=== Function 0x40A709 (called by MIN handler) ===")
for _, _, _, line in disasm_func(image, 0xA709, 400):
    print(line)

# Function 0x408388 (called by MIN handler for data iteration)
print("\n=== Function 0x408388 (data iteration) ===")
for _, _, _, line in disasm_func(image, 0x8388, 400):
    print(line)

# Function 0x408e3c
print("\n=== Function 0x408E3C (MIN type handler) ===")
for _, _, _, line in disasm_func(image, 0x8E3C, 400):
    print(line)

# Function 0x408e18
print("\n=== Function 0x408E18 (5MIN type handler) ===")
for _, _, _, line in disasm_func(image, 0x8E18, 400):
    print(line)

# Also: look at the type dispatcher at 0x4015E8 more carefully
# It has: shl eax, 2 (multiply by 4) and byte writes to [ebx + eax + N]
# This suggests it's converting the field index to a data buffer offset

# Let's also find the function that processes the actual OHLCV data
# Based on the disassembly at 0x40A30E, for type=2 (MIN):
# - It calls 0x40a63c with the data structure
# - The structure has [type:2][word2:2][count:4]
# Let's trace what 0x40a63c does with this
