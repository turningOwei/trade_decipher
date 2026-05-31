#!/usr/bin/env python3
"""
Trace the function containing 0x405D5A which reads 0xC9EF50 (buffer pointer).
This function is the bridge between the parser's buffer pointer and the data output.

Also trace how the data from 0xC9EF50 is read and processed.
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
# 1. Scan for the function containing 0x405D5A
#    Search for RET before 0x405D5A to find function boundary
# ============================================================
print("=== RETs before 0x405D5A ===\n")
last_ret_before = None
for off in range(0x5C00, 0x5D5A):
    if image[off:off+1] == b'\xc3':
        last_ret_before = off
    if image[off:off+1] == b'\xc2':
        last_ret_before = off

if last_ret_before:
    print(f"Last RET before 0x405D5A: 0x{BASE+last_ret_before:08X}")
    # Show code from RET+1 to 0x405D5A
    print(f"\nCode from 0x{BASE+last_ret_before+1:08X} to 0x405D5A:")
    code = image[last_ret_before+1:0x5D5A+30]
    for insn in md.disasm(code, BASE + last_ret_before + 1):
        addr = insn.address
        rel = addr - BASE
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        print(f"    0x{addr:08X}:+0x{rel-0x5D5A:05X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")

# ============================================================
# 2. FULL disassembly of function containing 0x405D5A
# ============================================================
print("\n\n=== Function containing 0x405D5A (FULL) ===\n")

# Start from the code after last RET before 0x5D5A
func_start = last_ret_before + 1 if last_ret_before else 0x5D00

# Find RET after 0x5D5A
func_end = None
for off in range(0x5D5A+5, 0x5F00):
    if image[off:off+1] == b'\xc3':
        func_end = off
        break
    if image[off:off+1] == b'\xc2':
        func_end = off
        break

if func_end:
    code = image[func_start:func_end+3]
    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        rel = addr - BASE
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.address == func_end + BASE:
            print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        else:
            print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. Who calls the function at 0x405D5A area?
# ============================================================
print(f"\n\n=== Callers of function at 0x4{func_start:05X} ===\n")

# Search for calls to the function start
target = BASE + func_start
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == target:
            va = BASE + off
            print(f"CALL to 0x{target:08X} from 0x{va:08X}:")
            for insn in md.disasm(image[max(0,off-80):off+5], BASE + max(0,off-80)):
                addr = insn.address
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")
            print()

# ============================================================
# 4. Function 0x405C00 area - where data processing starts
# ============================================================
print("\n=== Function at 0x405C00 area ===\n")
# Look at the area around 0x405C00
for start in range(0x5B00, 0x5D5A):
    if image[start:start+3] == b'\x55\x8b\xec':
        code = image[start:start+500]
        found_ret = False
        for insn in md.disasm(code, BASE + start):
            if insn.mnemonic == 'ret' and insn.address - BASE > start + 50:
                found_ret = True
                break
        if not found_ret:
            continue
        print(f"Function at 0x{BASE+start:08X}:")
        code = image[start:start+300]
        for insn in md.disasm(code, BASE + start):
            addr = insn.address
            rel = addr - BASE
            op_str = insn.op_str
            highlights = []
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.disp:
                    disp = op.mem.disp
                    if 0x00C90000 <= disp <= 0x00CB0000:
                        highlights.append(f"G=0x{disp:08X}")
            hl = "  *** " + " ".join(highlights) if highlights else ""
            print(f"    0x{addr:08X}:+0x{rel-start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
            if rel - start > 290:
                break
        break
