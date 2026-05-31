#!/usr/bin/env python3
"""
Full disassembly of the file loading function from source code.
From 0x405C80 onwards - this function:
1. Scans for files matching "II*" or "MM*" patterns
2. Calls 0x409CE1 (file loader) for matching files
3. Stores data at 0xC9EB48/4C/50 and other globals
4. Calls 0x409CE1 again for a second file
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Full disassembly from 0x5CA0 to 0x5E00
print("=== Full file loading function 0x5CA0-0x5E00 ===")
code = image[0x5CA0:0x5E00]
for insn in md.disasm(code, BASE + 0x5CA0):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    highlight = ""

    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
                highlight = "  *** GLOBAL ***"
            elif 0x00A00000 <= disp <= 0x00B60000:
                op_str += f"  ; DATA 0x{disp:08X}"

    if insn.mnemonic in ('call',):
        highlight = "  <-- CALL"
    if insn.mnemonic == 'ret':
        highlight = "  <-- RET"
        if off - 0x5CA0 > 100:
            print(f"    0x{addr:08X}:+0x{off-0x5CA0:04X}: {insn.mnemonic:<12s} {insn.op_str}{highlight}")
            break

    print(f"    0x{addr:08X}:+0x{off-0x5CA0:04X}: {insn.mnemonic:<12s} {op_str}{highlight}")

# Now find the globals this function uses
print("\n\n=== Key globals used by this function ===")
for gbl in [0xC9EB48, 0xC9EB4C, 0xC9EB50, 0xC9EB84]:
    print(f"\nReferences to 0x{gbl:08X}:")
    target = struct.pack('<I', gbl)
    pos = 0
    while True:
        idx = image.find(target, pos, 0x400000)
        if idx < 0:
            break
        va = BASE + idx
        # Show the instruction
        for insn in md.disasm(image[max(0,idx-5):idx+10], BASE + max(0,idx-5)):
            print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
        pos = idx + 1
