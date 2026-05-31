#!/usr/bin/env python3
"""
Trace the complete source code call chain:

Callers of 0x409CE1 (file loading wrapper):
- 0x405CD7
- 0x405D13

Let's disassemble these functions to understand the full data flow.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Disassemble around 0x405CD7
print("=== Function area around 0x405CD7 ===")
# Find function start
for search_off in range(0x5B00, 0x5CD7):
    if image[search_off:search_off+3] == b'\x55\x8b\xec':
        has_ret = False
        for check in range(search_off+3, 0x5CD7):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            func_start = search_off
            print(f"Function start: 0x{BASE+func_start:08X}")
            code = image[func_start:func_start+500]
            for insn in md.disasm(code, BASE + func_start):
                addr = insn.address
                off = addr - BASE
                op_str = insn.op_str
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            op_str += f"  ; GLOBAL 0x{disp:08X}"
                if insn.mnemonic == 'call':
                    pass
                if insn.mnemonic == 'ret':
                    print(f"    0x{addr:08X}:+0x{off-func_start:04X}: {insn.mnemonic:<12s} {insn.op_str}  <-- RET")
                    break
                print(f"    0x{addr:08X}:+0x{off-func_start:04X}: {insn.mnemonic:<12s} {op_str}")
            break

# 2. Also disassemble around 0x405D13
print("\n\n=== Function area around 0x405D13 ===")
for search_off in range(0x5C80, 0x5D13):
    if image[search_off:search_off+2] == b'\x55\x8b':
        has_ret = False
        for check in range(search_off+2, 0x5D13):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            func_start = search_off
            print(f"Function start: 0x{BASE+func_start:08X}")
            code = image[func_start:func_start+200]
            for insn in md.disasm(code, BASE + func_start):
                addr = insn.address
                off = addr - BASE
                op_str = insn.op_str
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            op_str += f"  ; GLOBAL 0x{disp:08X}"
                if insn.mnemonic == 'ret':
                    print(f"    0x{addr:08X}:+0x{off-func_start:04X}: {insn.mnemonic:<12s} {insn.op_str}  <-- RET")
                    break
                print(f"    0x{addr:08X}:+0x{off-func_start:04X}: {insn.mnemonic:<12s} {op_str}")
            break

# 3. The key: trace 0x405CD7's caller — who calls THIS function?
print("\n\n=== Callers of the function containing 0x405CD7 ===")
# First find the exact function start
for search_off in range(0x5B00, 0x5CD7):
    if image[search_off:search_off+3] == b'\x55\x8b\xec':
        has_ret = False
        for check in range(search_off+3, 0x5CD7):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            func_va = BASE + search_off
            print(f"Looking for callers of 0x{func_va:08X}")
            for off in range(0, 0x400000 - 5):
                if image[off] == 0xE8:
                    rel = struct.unpack_from('<i', image, off+1)[0]
                    target_va = off + 5 + rel + BASE
                    if target_va == func_va:
                        caller_va = BASE + off
                        print(f"  Called from 0x{caller_va:08X} (offset 0x{off:06X})")
                        for insn in md.disasm(image[max(0,off-30):off+5], BASE + max(0,off-30)):
                            print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
                        print()
            break
