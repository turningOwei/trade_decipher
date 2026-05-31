#!/usr/bin/env python3
"""
Find the function that contains 0x413A8F (date display sprintf).
The function must have a prologue after the RET at 0x41265D.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# 1. Find ALL function prologues between 0x1265D and 0x13A8F
# ============================================================
print("=== Prologues between 0x41265D and 0x413A8F ===\n")
for off in range(0x1265D, 0x13A8F):
    if image[off:off+3] == b'\x55\x8b\xec':
        print(f"  Prologue at 0x{BASE+off:08X}")

# ============================================================
# 2. Also look for the string reference "%d.%d.%d.%d" at 0xA0B974
#    and find the function that uses it
# ============================================================
print("\n\n=== String references near date format ===\n")

# Search for references to 0xA0B974
target = struct.pack('<I', 0xA0B974)
pos = 0
while True:
    idx = image.find(target, pos, 0x400000)
    if idx < 0:
        break
    print(f"\nReference to 0xA0B974 at offset 0x{idx:06X} (VA 0x{BASE+idx:08X}):")
    for insn in md.disasm(image[max(0,idx-30):idx+10], BASE + max(0,idx-30)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# Also search for 0xA0B957 ("%02d:%02d")
target2 = struct.pack('<I', 0xA0B957)
pos = 0
print("\n\n=== References to time format 0xA0B957 ===")
while True:
    idx = image.find(target2, pos, 0x400000)
    if idx < 0:
        break
    print(f"\nReference to 0xA0B957 at offset 0x{idx:06X} (VA 0x{BASE+idx:08X}):")
    for insn in md.disasm(image[max(0,idx-30):idx+10], BASE + max(0,idx-30)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# ============================================================
# 3. Find the function at 0x413A00 area - disassemble around 0x413A8F
# ============================================================
print("\n\n=== Code around 0x413A8F ===\n")
code = image[0x13A00:0x13B00]
for insn in md.disasm(code, BASE + 0x13A00):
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
    print(f"    0x{addr:08X}:+0x{rel-0x13A00:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
