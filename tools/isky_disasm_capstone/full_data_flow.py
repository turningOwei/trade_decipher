#!/usr/bin/env python3
"""
Complete source code analysis of the data flow.

From the file loading function (0x405CA0-0x405DA4):
1. Scans for files matching "II*" or "MM*" patterns
2. First call to 0x409CE1: loads first matching file
3. Reads [ebp-0x50] value, stores at 0xC9EB48/4C/50 if 1<=val<=3
4. Second call to 0x409CE1: loads second matching file
5. Dispatches based on [ebp-0x6c]:
   - If == 1: calls 0x406084 with params from globals
   - If == 6: calls 0x4060CF then 0x406084

Key globals set after first file load:
- 0xC9EB48: [ebp-0x58]
- 0xC9EB4C: [ebp-0x54]
- 0xC9EB50: [ebp-0x50]-1

After second file load:
- 0xC9EB84 is checked (flags from file loading)
- Then [ebp-0x6c] determines dispatch

Let's trace:
1. What [ebp-0x6c] represents
2. What 0x406084 and 0x4060CF do
3. How the data flows from MIN.DY2 to display
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Disassemble 0x406084
print("=== Function 0x406084 ===")
code = image[0x6084:0x6084+300]
for insn in md.disasm(code, BASE + 0x6084):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    if insn.mnemonic == 'ret' and off - 0x6084 > 50:
        print(f"    0x{addr:08X}:+0x{off-0x6084:04X}: {insn.mnemonic:<12s} {insn.op_str}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{off-0x6084:04X}: {insn.mnemonic:<12s} {op_str}")

# 2. Disassemble 0x4060CF
print("\n\n=== Function 0x4060CF ===")
code = image[0x60CF:0x60CF+200]
for insn in md.disasm(code, BASE + 0x60CF):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    if insn.mnemonic == 'ret' and off - 0x60CF > 40:
        print(f"    0x{addr:08X}:+0x{off-0x60CF:04X}: {insn.mnemonic:<12s} {insn.op_str}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{off-0x60CF:04X}: {insn.mnemonic:<12s} {op_str}")

# 3. What is 0xAB25A0? (referenced at 0x5CDD4)
print("\n\n=== Data at 0xAB25A0 ===")
pos = 0xAB25A0 - BASE
if pos < len(image):
    for off in range(pos, pos+100, 4):
        if off < len(image):
            u32 = struct.unpack_from('<I', image, off)[0]
            va = BASE + off
            print(f"  @0x{va:08X}: 0x{u32:08X} ({u32})")

# 4. The loop back to 0x4058C4 - let's see what's there
print("\n\n=== Code at 0x4058C4 (loop target) ===")
code = image[0x58C4:0x58C4+100]
for insn in md.disasm(code, BASE + 0x58C4):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0x58C4:04X}: {insn.mnemonic:<12s} {op_str}")

# 5. Disassemble the rest of the function at 0x5DA9 onwards
print("\n\n=== Code at 0x5DA9-0x5F00 (continuation) ===")
code = image[0x5DA9:0x5F00]
for insn in md.disasm(code, BASE + 0x5DA9):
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
        print(f"    0x{addr:08X}:+0x{off-0x5DA9:04X}: {insn.mnemonic:<12s} {insn.op_str}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{off-0x5DA9:04X}: {insn.mnemonic:<12s} {op_str}")
