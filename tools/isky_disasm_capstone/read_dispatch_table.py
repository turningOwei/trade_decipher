#!/usr/bin/env python3
"""
Read and analyze the file loader's type dispatch table and remaining logic.

From 0x409E66:
- Reads header, field index
- For each field entry: does byte-swap + dispatch on type
- Jump table at 0x40a4ab dispatches based on type ID
- Type is compared with 0x117, then with 0x16
- Jump table: [eax*4 + 0x40a4ab]

Need to:
1. Read the jump table at 0x40a4ab
2. Read the dispatch targets
3. Read function 0x40a56d (called for MIN data processing)
4. Read the rest of the file loader
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Read the jump table at 0x40a4ab
# The code does: jmp [eax*4 + 0x40a4ab]
# eax is the type index (0-22 range based on the cmp)
print("=== Jump table at 0x40A4AB ===")
for i in range(30):
    off = 0xA4AB + i * 4
    target = struct.unpack_from('<I', image, off)[0]
    va = BASE + off
    target_va = BASE + target
    # Try to show what's at the target
    target_bytes = image[target:target+4] if target < len(image) else b'\x00\x00\x00\x00'
    hex_str = ' '.join(f'{b:02x}' for b in target_bytes)
    print(f"  [{i:2d}] VA 0x{va:08X} -> target VA 0x{target_va:08X} (+0x{target:06X}): {hex_str}")

# 2. Read the rest of the file loader from 0x40A184 onwards
print("\n\n=== File loader continued from 0x40A184 ===")
code = image[0xA184:0xA4B0]
for insn in md.disasm(code, BASE + 0xA184):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
            elif 0x00A00000 <= disp <= 0x00B60000:
                op_str += f"  ; DATA 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0xA184:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == "ret" and off - 0xA184 > 100:
        print(f"    --- RET ---")
        break

# 3. Read function 0x40a56d (MIN data processing)
print("\n\n=== Function 0x40A56D (MIN data processing) ===")
code = image[0xA56D:0xA56D+400]
for insn in md.disasm(code, BASE + 0xA56D):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0xA56D:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == "ret" and off - 0xA56D > 40:
        print(f"    --- RET ---")
        break

# 4. Read function 0x40a67f (generic field reader)
print("\n\n=== Function 0x40A67F (generic field reader) ===")
code = image[0xA67F:0xA67F+200]
for insn in md.disasm(code, BASE + 0xA67F):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0xA67F:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == "ret" and off - 0xA67F > 30:
        print(f"    --- RET ---")
        break

# 5. Look at what the jump table targets actually do
# Let's disassemble a few key targets
print("\n\n=== Jump table target analysis ===")
# Target 0 is at whatever 0x40a4ab[0] points to
target0 = struct.unpack_from('<I', image, 0xA4AB)[0]
target1 = struct.unpack_from('<I', image, 0xA4AB + 4)[0]
target2 = struct.unpack_from('<I', image, 0xA4AB + 8)[0]

for idx, tgt in [(0, target0), (1, target1), (2, target2)]:
    print(f"\n  Target {idx} at +0x{tgt:06X} (VA 0x{BASE+tgt:08X}):")
    for insn in md.disasm(image[tgt:tgt+100], BASE + tgt):
        addr = insn.address
        off = addr - BASE
        print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}")
        if insn.mnemonic == "ret" and off - tgt > 30:
            print(f"    --- RET ---")
            break
