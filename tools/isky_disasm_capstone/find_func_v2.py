#!/usr/bin/env python3
"""
Find the function containing 0x413A00 by scanning for the nearest ret/retf backward,
then disassemble it fully to trace where [ebp-0x2C99] bytes come from.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Disassemble a large area starting well before 0x13500
print("=== Full disassembly 0x13200-0x13C00 ===")
code = image[0x13200:0x13C00]
last_ret = None
func_starts = []

for insn in md.disasm(code, BASE + 0x13200):
    addr = insn.address
    off = addr - BASE

    if insn.mnemonic == 'ret':
        last_ret = off
    elif insn.mnemonic == 'push' and insn.operands and insn.operands[0].type == 5:  # X86_OP_REG
        reg = insn.operands[0].reg
        from capstone.x86 import X86_REG_EBP
        if reg == X86_REG_EBP and last_ret:
            # Check if next instruction is mov ebp, esp
            next_bytes = image[off+1:off+3]
            if next_bytes[:2] == b'\x8b\xec':
                func_starts.append(off)
                print(f"\n>>> FUNCTION START at 0x{BASE+off:08X} (after ret at 0x{BASE+last_ret:08X})")

print(f"\nFound {len(func_starts)} function starts")

# The area 0x413A00 is in the same function as... let me check the code around 0x13200-0x13400
# for function starts
print("\n=== Scanning 0x13200-0x13400 more carefully ===")
for search_off in range(0x13200, 0x13400):
    # Look for: push ebp; mov ebp, esp
    if image[search_off:search_off+3] == b'\x55\x8b\xec':
        print(f"  push ebp; mov ebp, esp at 0x{BASE+search_off:08X}")
        # Show first 10 instructions
        for insn in md.disasm(image[search_off:search_off+50], BASE + search_off):
            print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
        print()
    # Look for: push ebp; mov ebp, esp (different encoding)
    elif image[search_off:search_off+2] == b'\x55\x8b' and image[search_off+2:search_off+4] == b'\xe5\x81':
        # mov ebp, ebp; sub esp, imm? unusual
        pass
    # Look for: 83 EC xx (sub esp, imm8) after push ebp
    elif image[search_off:search_off+2] == b'\x55\x83' and image[search_off+2] == 0xec:
        has_ret_between = False
        for check in range(search_off+3, 0x13A00):
            if image[check:check+1] == b'\xc3':
                has_ret_between = True
                break
        if not has_ret_between:
            print(f"  push ebp; sub esp at 0x{BASE+search_off:08X}")
            for insn in md.disasm(image[search_off:search_off+30], BASE + search_off):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# Alternative: search for the "sub esp" pattern which is common after push ebp
print("\n=== Searching for sub esp pattern (function prologue) ===")
for search_off in range(0x13000, 0x13A00):
    if (image[search_off:search_off+2] == b'\x55\x8b' and
        image[search_off+2:search_off+5] in (b'\xec\x81', b'\xe5\x83')):
        # This is push ebp; mov ebp, esp; sub esp, ... or similar
        has_ret = False
        for check in range(search_off + 5, 0x13A00):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            print(f"  Function prologue at 0x{BASE+search_off:08X}")
            for insn in md.disasm(image[search_off:search_off+30], BASE + search_off):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            break

# Let's also try: search for all ret instructions in 0x13000-0x13C00
print("\n=== ALL ret instructions in 0x13000-0x13C00 ===")
for off in range(0x13000, 0x13C00):
    if image[off:off+1] == b'\xc3':
        # Check if it's really a ret (not data) by checking if disassembler agrees
        for insn in md.disasm(image[off:off+1], BASE + off):
            if insn.mnemonic == 'ret':
                print(f"  RET at 0x{BASE+off:08X}")
    elif image[off:off+1] == b'\xc2':
        for insn in md.disasm(image[off:off+3], BASE + off):
            if insn.mnemonic in ('ret', 'retn'):
                print(f"  RET {insn.op_str} at 0x{BASE+off:08X}")
