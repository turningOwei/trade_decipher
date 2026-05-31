#!/usr/bin/env python3
"""Find and disassemble the date parsing logic."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_func_full(offset, max_bytes=2000, label=""):
    """Disassemble a function, stop at ret."""
    code = image[offset:offset+max_bytes]
    print(f"\n{'='*80}")
    print(f"=== {label} VA 0x{BASE+offset:08X} (offset 0x{offset:06X}) ===")
    print(f"{'='*80}")

    for insn in md.disasm(code, BASE + offset):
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

        mnemonic = insn.mnemonic.ljust(12)
        line = f"    0x{addr:08X}:+0x{off-offset:05X}: {mnemonic} {op_str}"
        print(line)

        if insn.mnemonic == "ret" and off - offset > 40:
            print(f"    --- RET at +0x{off-offset:X} ---")
            return off - offset

# 1. Disassemble function at VA 0x5ED000 area - the one referencing 0xC953A0
# From the byte scan, the function starts around 0x1ED000 (VA 0x5ED000)
disasm_func_full(0x1ED000, 500, "VA 0x5ED000 area - references 0xC953A0")

# 2. Find functions that WRITE to 0xC953A0 (mov to that address)
# Search for pattern: mov [0xC953A0], reg or mov [0xC953A0 + disp], reg
print("\n\n=== Searching for writes to 0xC953A0 ===")
# Pattern: C7 05 [A0 53 C9 00] ?? ?? ?? ?? = mov dword ptr [0xC953A0], imm32
target = b'\xC7\x05\xA0\x53\xC9\x00'
pos = 0
while True:
    idx = image.find(target, pos)
    if idx < 0:
        break
    va = BASE + idx
    imm = struct.unpack_from('<I', image, idx + 6)[0]
    print(f"  mov dword ptr [0xC953A0], 0x{imm:08X} at VA 0x{va:08X} (offset 0x{idx:06X})")
    pos = idx + 1

# Pattern: 89 xx [A0 53 C9 00] = mov [0xC953A0], reg
for modrm_byte in range(0x00, 0x100):
    target = bytes([0x89, modrm_byte, 0xA0, 0x53, 0xC9, 0x00])
    pos = 0
    while True:
        idx = image.find(target, pos)
        if idx < 0:
            break
        va = BASE + idx
        print(f"  mov [0xC953A0], reg at VA 0x{va:08X} (offset 0x{idx:06X})")
        pos = idx + 1

# Also search for writes to 0xC95398 (the flag that's checked)
print("\n\n=== Searching for writes to 0xC95398 ===")
target = b'\xC7\x05\x98\x53\xC9\x00'
pos = 0
while True:
    idx = image.find(target, pos)
    if idx < 0:
        break
    va = BASE + idx
    imm = struct.unpack_from('<I', image, idx + 6)[0]
    print(f"  mov dword ptr [0xC95398], 0x{imm:08X} at VA 0x{va:08X} (offset 0x{idx:06X})")
    pos = idx + 1

# 3. Disassemble around the write locations
print("\n\n=== Context around writes to 0xC953A0 ===")
for write_off in [0x1ED0DF, 0x1ED0EA, 0x1ED15C, 0x1ED171]:
    # Go back ~100 bytes to find function start
    start = max(0, write_off - 100)
    # Find nearest function boundary (look for push ebp or call target)
    print(f"\n  Context around offset 0x{write_off:06X}:")
    for insn in md.disasm(image[start:start+200], BASE + start):
        addr = insn.address
        off = addr - BASE
        op_str = insn.op_str
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    op_str += f"  ; GLOBAL 0x{disp:08X}"
        if off == write_off:
            print(f" --> 0x{addr:08X}:+0x{off-write_off:05X}: {insn.mnemonic:<12s} {op_str}")
        else:
            print(f"     0x{addr:08X}:+0x{off-write_off:05X}: {insn.mnemonic:<12s} {op_str}")

# 4. Also: find the function that calls sprintf with %02d:%02d format
# The %02d:%02d format is at 0xA0B957. Find xrefs to it.
print("\n\n=== Searching for references to %02d:%02d at 0xA0B957 ===")
target = struct.pack('<I', 0xA0B957)
pos = 0
while True:
    idx = image.find(target, pos)
    if idx < 0:
        break
    va = BASE + idx
    # Show context
    context_bytes = image[max(0,idx-30):idx+30]
    hex_str = ' '.join(f'{b:02x}' for b in context_bytes)
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X}): {hex_str}")
    pos = idx + 1

# 5. Look at the area around the %d%02d%02d format string at 0xA0B8BE
# This is likely used for YYYYMMDD path construction
# Find xrefs
print("\n\n=== Searching for references to 0xA0B8BE ===")
target = struct.pack('<I', 0xA0B8BE)
pos = 0
while True:
    idx = image.find(target, pos)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    pos = idx + 1
