#!/usr/bin/env python3
"""
Trace the exact source code logic for timestamp-to-date conversion.

Key finding from 0x5ED0D0:
- It checks [0xC95398] - if 0, skips reading date2.exe
- The fallback at 0x5ED129 must do something else

Also need to trace:
1. What sets 0xC95398?
2. What happens at 0x5ED129 (the fallback path)?
3. How does the display code format the timestamp to "MMDD HH:MM"?

The key insight: the first uint32 in each 164-byte record has a repeating pattern.
These are NOT timestamps — they might be row indices or display markers.
The actual time info might come from elsewhere.

Let's trace the full display/rendering path.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_func(offset, max_bytes=500, label=""):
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
        print(f"    0x{addr:08X}:+0x{off-offset:04X}: {mnemonic} {op_str}")

        if insn.mnemonic == "ret" and off - offset > 40:
            print(f"    --- RET at +0x{off-offset:X} ---")
            return off - offset

# 1. The fallback path at 0x5ED129
print("=== What happens when date2.exe doesn't exist? ===")
print("From 0x5ED0D0: je 0x5ed129 (skip fopen/fread)")
disasm_func(0xD129, 200, "date fallback 0x5ED129")

# 2. What sets 0xC95398?
print("\n\n=== All references to 0xC95398 ===")
target = struct.pack('<I', 0xC95398)
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    # Show 20 bytes before for context
    ctx_start = max(0, idx - 20)
    ctx = image[ctx_start:idx+8]
    hex_str = ' '.join(f'{b:02x}' for b in ctx)
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X}): {hex_str}")
    # Disassemble at this point
    for insn in md.disasm(image[max(0,idx-10):idx+20], BASE + max(0,idx-10)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# 3. Look for the display function that formats the time string
# Search for "%02d:%02d" format string references
print("\n\n=== Searching for time format string references ===")
for fmt in [b'%02d:%02d', b'%d:%02d', b'%02d.%02d', b'%d.%d.%d']:
    pos = 0
    while True:
        idx = image.find(fmt, pos, 0xC00000)
        if idx < 0:
            break
        va = BASE + idx
        print(f"  '{fmt.decode()}' at offset 0x{idx:06X} (VA 0x{va:08X})")
        # Show surrounding code references
        # Search for PUSH of this address (nearby)
        search_area = image[max(0,idx-200):idx+20]
        for insn in md.disasm(search_area, BASE + max(0,idx-200)):
            if insn.mnemonic == 'push':
                for op in insn.operands:
                    if op.type == X86_OP_IMM and 0x00A00000 <= op.imm <= 0x00C00000:
                        if op.imm == va:
                            # Show more context around this push
                            print(f"    Referenced at 0x{insn.address:08X}: {insn.mnemonic} {insn.op_str}")
        pos = idx + 1

# 4. Search for references to the format string at 0xA0B957 ("%02d:%02d")
print("\n\n=== References to 0xA0B957 (%02d:%02d) ===")
target = struct.pack('<I', 0xA0B957)
pos = 0
count = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    # Disassemble around this reference
    start = max(0, idx - 30)
    for insn in md.disasm(image[start:idx+10], BASE + start):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1
    count += 1
    if count > 10:
        break

# 5. Search for references to 0xA0B8BE ("%d%02d%02d")
print("\n\n=== References to 0xA0B8BE (%d%02d%02d) ===")
target = struct.pack('<I', 0xA0B8BE)
pos = 0
count = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    start = max(0, idx - 30)
    for insn in md.disasm(image[start:idx+10], BASE + start):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1
    count += 1
    if count > 10:
        break

# 6. Search for references to 0xA0B974 ("%d.%d.%d.%d")
print("\n\n=== References to 0xA0B974 (%d.%d.%d.%d) ===")
target = struct.pack('<I', 0xA0B974)
pos = 0
count = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    start = max(0, idx - 30)
    for insn in md.disasm(image[start:idx+10], BASE + start):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1
    count += 1
    if count > 10:
        break
