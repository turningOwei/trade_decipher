#!/usr/bin/env python3
"""
From source code analysis of function 0x4058AD (main processing loop):

At 0x405DD4: push 0xAB25A0 (jump table for record dispatch)
This is the dispatch table for record marker type handling.

The extraction loop at 0x408200 uses jump table at 0xB52068.
The record parser at 0x4060CF uses dispatch table at 0xAB25A0.

Key connections to trace:
1. Dispatch table at 0xAB25A0 - what functions does it point to?
2. How does the MIN handler (0x408E3C) connect to the record parsing?
3. The relationship between 0xC9EF50 (buffer pointer) and the actual file data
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
# 1. Dispatch table at 0xAB25A0
# ============================================================
print("=== Dispatch table at 0xAB25A0 ===\n")
pos = 0xAB25A0 - BASE
for i in range(20):
    off = pos + i * 4
    if off + 4 <= len(image):
        u32 = struct.unpack_from('<I', image, off)[0]
        print(f"  [{i:2d}] 0x{BASE+off:08X}: 0x{u32:08X}")

# ============================================================
# 2. Who calls 0x408E3C (MIN handler)?
# ============================================================
print("\n\n=== All callers of 0x408E3C ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408E3C:
            va = BASE + off
            print(f"  CALL from 0x{va:08X} (offset 0x{off:06X})")
            # Show 5 instructions before
            for insn in md.disasm(image[max(0,off-30):off+5], BASE + max(0,off-30)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# ============================================================
# 3. Who calls 0x408E18 (alternative MIN handler)?
# ============================================================
print("\n=== All callers of 0x408E18 ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408E18:
            va = BASE + off
            print(f"  CALL from 0x{va:08X} (offset 0x{off:06X})")
            for insn in md.disasm(image[max(0,off-30):off+5], BASE + max(0,off-30)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# ============================================================
# 4. Who calls 0x408200 area function?
#    Let's search more carefully — maybe it's an indirect call
# ============================================================
print("\n=== Indirect calls that might reach 0x408200 area ===\n")
# Search for call dword ptr [xxx] where xxx could point to 0x408200
for off in range(0, 0x400000 - 6):
    if image[off:off+2] == b'\xFF\x15':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if 0x00400000 <= addr <= 0x00C00000:
            # This is call dword ptr [addr] — could be a function pointer
            # Check if the pointed-to value is near 0x408200
            ptr_off = addr - BASE
            if 0 <= ptr_off + 4 <= len(image):
                pointed = struct.unpack_from('<I', image, ptr_off)[0]
                if 0x408100 <= pointed <= 0x408200:
                    va = BASE + off
                    print(f"  0x{va:08X}: call dword ptr [0x{addr:08X}] → 0x{pointed:08X}")

# Also search for call [register+offset] patterns
for off in range(0, 0x400000 - 2):
    # FF 5X = call dword ptr [reg+disp8]
    if image[off] == 0xFF and 0x50 <= image[off+1] <= 0x5F:
        # Check if this is in a function that might call 0x408xxx
        # Look at surrounding instructions
        nearby = image[max(0,off-50):off+20]
        for insn in md.disasm(nearby, BASE + max(0,off-50)):
            if insn.address == BASE + off:
                # Check if nearby code references 0x408xxx
                context = image[max(0,off-100):off+100]
                target_bytes = struct.pack('<I', 0x00408200)
                idx = context.find(target_bytes)
                if idx >= 0:
                    print(f"  0x{BASE+off:08X}: {insn.mnemonic:<12s} {insn.op_str} (near 0x408200 reference)")

# ============================================================
# 5. The code at 0x408000-0x40808C (before the RET at 0x40808C)
# ============================================================
print("\n\n=== Code at 0x408000-0x40808C ===\n")
# Disassemble from 0x408000 to understand this code
code = image[0x8000:0x8090]
for insn in md.disasm(code, BASE + 0x8000):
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
    print(f"    0x{addr:08X}:+0x{rel-0x8000:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 6. Search for what 0xC9EB58 (data buffer pointer) is set to
# ============================================================
print("\n\n=== Writes to 0xC9EB58 (data buffer pointer) ===\n")
for off in range(0, 0x400000 - 5):
    if image[off:off+2] == b'\x89\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EB58:
            va = BASE + off
            print(f"  0x{va:08X}: mov dword ptr [0xC9EB58], reg")
            for insn in md.disasm(image[max(0,off-20):off+5], BASE + max(0,off-20)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()
