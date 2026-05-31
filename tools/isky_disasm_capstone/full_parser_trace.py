#!/usr/bin/env python3
"""
The function 0x409E66 is the file parser. It's very long.
Let me disassemble it in full, section by section.

Key findings from partial trace:
- It reads the file header (magic, size fields)
- It reads the field index (stockCount * 12 bytes)
- It dispatches on field type via jump table
- The function extends past 0xA368 where 0xC9EF24 is set

Let's find the complete function by looking for the RET after 0xA368.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# 1. The function starts at 0x9E66. Find the RET after 0xA368.
# ============================================================
print("=== Full function 0x409E66 (complete, all global refs) ===\n")
print("Searching for RET after 0xA368...\n")

# Find RET after 0xA368
ret_after = None
for off in range(0xA368, 0xA500):
    if image[off:off+1] == b'\xc3':
        ret_after = off
        break
    if image[off:off+1] == b'\xc2':
        ret_after = off
        break

if ret_after:
    print(f"RET found at: 0x{BASE+ret_after:08X}")
    # Disassemble from 0x9E66 to RET
    code = image[0x9E66:ret_after+5]
    for insn in md.disasm(code, BASE + 0x9E66):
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
        if insn.mnemonic.startswith('ret'):
            print(f"\n    0x{addr:08X}:+0x{rel-0x9E66:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
            break
        if highlights:
            print(f"    0x{addr:08X}:+0x{rel-0x9E66:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Now let's trace what happens AFTER the function 0x409E66 returns.
#    Who calls it and what do they do with the data?
# ============================================================
print("\n\n=== Callers of 0x409E66 ===")
callers = []
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x409E66:
            callers.append(BASE + off)

print(f"Found {len(callers)} callers:")
for caller in callers[:10]:
    off = caller - BASE
    print(f"\n  Caller at 0x{caller:08X}:")
    for insn in md.disasm(image[max(0,off-50):off+5], BASE + max(0,off-50)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")

# ============================================================
# 3. Where is the file data area (declared in header) stored?
#    The header at offset 0x18 contains dataSize.
#    After parsing, where does this data go?
# ============================================================
print("\n\n=== Searching for writes to 0x20C area ===")
# The data area is at offset 0x20C in the file.
# The file is loaded via CRT I/O. The data is read into a buffer.
# Let's find where the buffer pointer is set.

# Search for references to 0xC9EF50/54/58 (buffer-related globals from 0x9E66)
for gbl in [0xC9EF50, 0xC9EF54, 0xC9EF58, 0xC9EF30, 0xC9EEC8]:
    print(f"\nReferences to 0x{gbl:08X}:")
    target = struct.pack('<I', gbl)
    pos = 0
    count = 0
    while True:
        idx = image.find(target, pos, 0x400000)
        if idx < 0 or count > 10:
            break
        # Check if this is a mov instruction (write)
        for insn in md.disasm(image[max(0,idx-10):idx+10], BASE + max(0,idx-10)):
            if f'0x{gbl:x}' in insn.op_str.lower():
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
                count += 1
        pos = idx + 1
