#!/usr/bin/env python3
"""
Strict source code trace: follow the exact data flow from file loading
to the float32 records at 0x565400. NO guessing.

Step 1: The main loop at 0x408200 that calls MIN handler at 0x408E3C
Step 2: The data structure [esi] that the MIN handler operates on
Step 3: Where [esi] is initialized
Step 4: Where the output buffer is set up
Step 5: Where the float32 records are written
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
# 1. FULL disassembly of the main loop around 0x408200-0x408388
#    This is the function that calls the MIN handler
# ============================================================
print("=== Main extraction loop 0x408200-0x408388 ===\n")

# Find the function start
func_start = None
for off in range(0x8200, 0x8000, -1):
    if image[off:off+3] == b'\x55\x8b\xec':
        has_ret = False
        for r in range(off+3, 0x8200):
            if image[r:r+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            func_start = off
            break

if func_start is None:
    func_start = 0x8200
    print("No prologue found, starting at 0x408200")
else:
    print(f"Function starts at: 0x{BASE+func_start:08X}")

code = image[func_start:0x8388]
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
            if 0x00A00000 <= disp <= 0x00B60000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic in ('call', 'jmp', 'ret'):
        pass
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Who calls the function containing 0x408200?
# ============================================================
print("\n\n=== Callers of the main extraction function ===\n")

# First find where the function ends (RET after 0x8388)
ret_after = None
for off in range(0x8388, 0x8500):
    if image[off:off+1] == b'\xc3':
        ret_after = off
        break
    if image[off:off+1] == b'\xc2':
        ret_after = off
        break

if ret_after:
    print(f"Function ends at RET 0x{BASE+ret_after:08X}")
    # Find callers
    for off in range(0, 0x400000 - 5):
        if image[off] == 0xE8:
            rel = struct.unpack_from('<i', image, off+1)[0]
            target_va = off + 5 + rel + BASE
            if target_va == BASE + func_start:
                va = BASE + off
                print(f"\n  Called from 0x{va:08X}:")
                for ins in md.disasm(image[max(0,off-60):off+5], BASE + max(0,off-60)):
                    print(f"    0x{ins.address:08X}: {ins.mnemonic:<12s} {ins.op_str}")

# ============================================================
# 3. The jump table dispatch at 0xB52068
# ============================================================
print("\n\n=== Jump table at 0xB52068 ===\n")
pos = 0xB52068 - BASE
for off in range(pos, pos+80, 4):
    if off < len(image):
        u32 = struct.unpack_from('<I', image, off)[0]
        va = BASE + off
        print(f"  [{(off-pos)//4}] 0x{va:08X}: 0x{u32:08X}")
