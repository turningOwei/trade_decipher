#!/usr/bin/env python3
"""
Complete trace from the source code:

1. Program entry point: 0x59044A (from PE header)
2. File loading: 0x409D30 -> 0x409E66 (file loader)
3. MIN handler: 0x408E3C
4. Data iteration: 0x408388
5. Display formatting: 0x413A8F (sprintf with date format)

The critical gap: between file loading and display, where is the date set?

Let's trace the CALLER of the file loading function (0x409D30).
The only caller is at 0x409D1B, within the function starting at 0x409D30.

Actually, let's look at what calls 0x409D30's WRAPPER function.
The function at 0x409D30 is called from 0x409D1B, but 0x409D1B is
inside the function starting at 0x409CE1 (which calls 0x409D30).

Let's find callers of 0x409CE1.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Find callers of 0x409CE1
print("=== Callers of 0x409CE1 ===")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x409CE1:
            va = BASE + off
            print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
            for insn in md.disasm(image[max(0,off-40):off+5], BASE + max(0,off-40)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# 2. Also find callers of 0x409C87 (another function in this area)
print("\n=== Callers of 0x409C87 ===")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x409C87:
            va = BASE + off
            print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
            for insn in md.disasm(image[max(0,off-40):off+5], BASE + max(0,off-40)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# 3. Let's also look at the function at 0x40A4EE more carefully
# It checks "II" vs "MM" magic. Let's find who calls it.
print("\n=== Callers of 0x40A4EE ===")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x40A4EE:
            va = BASE + off
            print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
            for insn in md.disasm(image[max(0,off-40):off+5], BASE + max(0,off-40)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# 4. Let's also check: what function is at 0x408388 (data iteration)?
# And who calls it?
print("\n=== Callers of 0x408388 ===")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408388:
            va = BASE + off
            print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
            for insn in md.disasm(image[max(0,off-40):off+5], BASE + max(0,off-40)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# 5. Who calls 0x408E3C (MIN handler)?
# It should be called from the main extraction loop at 0x408200
print("\n=== Full MIN extraction loop 0x408200-0x408388 ===")
code = image[0x8200:0x8388]
for insn in md.disasm(code, BASE + 0x8200):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0x8200:04X}: {insn.mnemonic:<12s} {op_str}")
