#!/usr/bin/env python3
"""
Find the exact function start containing 0x413A8F.
The code at 0x413A00 is in the middle of a function with a very large stack frame.
Need to find the prologue.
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
# 1. Find function start by scanning backwards from 0x413A8F
# ============================================================
print("=== Scanning backwards from 0x413A8F for function prologue ===\n")

func_start = None
for off in range(0x13A8F, 0x13400, -1):
    if image[off:off+3] == b'\x55\x8b\xec':
        # Check no RET between here and 0x413A8F
        has_ret = False
        for r in range(off+3, 0x13A8F):
            if image[r:r+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            func_start = off
            print(f"Function start: 0x{BASE+off:08X}")
            break

if func_start is None:
    print("No prologue found. Looking for large stack allocation...\n")
    for off in range(0x13A8F, 0x13400, -1):
        if image[off:off+3] == b'\x55\x8b\xec':
            # Check for sub esp, large_value after prologue
            for sub_off in range(off+3, min(off+200, 0x13A8F)):
                if image[sub_off:sub_off+2] == b'\x81\xec':
                    stack_size = struct.unpack_from('<I', image, sub_off+2)[0]
                    if stack_size > 0x2000:
                        func_start = off
                        print(f"Function start: 0x{BASE+off:08X}, sub esp, 0x{stack_size:X}")
                        break
            if func_start:
                break

# ============================================================
# 2. Disassemble from function start to 0x413B00
#    Focus on WHERE [ebp-0x2C99..9C] are WRITTEN
# ============================================================
if func_start:
    print(f"\n=== Full disassembly from 0x{BASE+func_start:08X} to 0x413B00 ===")
    print("Highlighting: stack writes to 0x2Cxx area, global refs, calls\n")

    code = image[func_start:0x13B00]
    stack_writes = []

    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        rel = addr - BASE
        op_str = insn.op_str
        highlights = []

        # Check for stack writes near 0x2Cxx
        is_stack_write = False
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == 5:
                neg = op.mem.disp
                if neg < 0:
                    abs_neg = -neg
                    if 0x2C80 <= abs_neg <= 0x2DD0:
                        highlights.append(f"STK[ebp-0x{abs_neg:X}]")
                        is_stack_write = True
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
                if 0x00A00000 <= disp <= 0x00B60000:
                    highlights.append(f"D=0x{disp:08X}")

        hl = "  *** " + " ".join(highlights) if highlights else ""

        if insn.mnemonic == 'ret' and rel - func_start > 200:
            print(f"\n    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
            break

        # Print only calls, stack writes to 0x2Cxx, and globals
        if is_stack_write or insn.mnemonic in ('call',) or highlights:
            pass
        else:
            continue  # Skip non-interesting instructions

        print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. Also check 0x5ED0D0 area for date loading
# ============================================================
print("\n\n=== References to 0xA0B974 at 0x5EDxxx area ===\n")
# We found reference at 0x5ED111. Let's disassemble that area
code = image[0xED0D0:0xED200]
for insn in md.disasm(code, BASE + 0xED0D0):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
            if 0x00A00000 <= disp <= 0x00B60000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0xED0D0 > 50:
        print(f"    0x{addr:08X}:+0x{rel-0xED0D0:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0xED0D0:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
