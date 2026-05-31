#!/usr/bin/env python3
"""
Find the function containing 0x413A00 by scanning backward more broadly.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Scan backward from 0x13A00 looking for function starts
print("=== Scanning backward from 0x13A00 for function prologues ===")
candidates = []
for search_off in range(0x13500, 0x13A00):
    # Common prologue: push ebp; mov ebp, esp; push esi; push edi; push ebx; sub esp, imm
    # Pattern: 55 8B EC ...
    if image[search_off:search_off+3] == b'\x55\x8b\xec':
        has_ret = False
        for check in range(search_off + 3, 0x13A00):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            candidates.append(search_off)
    elif image[search_off:search_off+2] == b'\x55\x8b' and image[search_off+2] != 0xec:
        # push ebp; mov ebp, something_else
        has_ret = False
        for check in range(search_off + 2, 0x13A00):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            candidates.append(search_off)

print(f"Found {len(candidates)} candidate function starts without ret before 0x13A00:")
for c in candidates:
    print(f"  0x{BASE+c:08X} (+0x{c:06X})")
    # Show first 5 instructions
    for insn in md.disasm(image[c:c+30], BASE + c):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    print()

# If we find the function, disassemble it fully
if candidates:
    func_start = candidates[-1]  # Last candidate (closest to 0x13A00)
    print(f"\n\n=== Full function from 0x{BASE+func_start:08X} ===")
    code = image[func_start:func_start+1500]
    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        off = addr - BASE
        op_str = insn.op_str

        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    op_str += f"  ; GLOBAL 0x{disp:08X}"
                elif 0x00A00000 <= disp <= 0x00B60000:
                    op_str += f"  ; DATA 0x{disp:08X}"

        mnemonic = insn.mnemonic.ljust(12)
        print(f"    0x{addr:08X}:+0x{off-func_start:04X}: {mnemonic} {op_str}")

        if insn.mnemonic == "ret" and off - func_start > 200:
            print(f"    --- RET at +0x{off-func_start:X} ---")
            break
