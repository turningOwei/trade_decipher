#!/usr/bin/env python3
"""
Find ALL callers of function 0x409D30 (the file loading wrapper).
Then trace the complete call chain to understand how data flows.

Also: find where 0xC9EF28 is SET to 1 (not just referenced).
And: find the data buffer initialization — where does the processed data go?
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Find callers of 0x409D30
print("=== ALL callers of 0x409D30 ===")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x409D30:
            va = BASE + off
            print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
            # Show 40 bytes of context before the call
            for insn in md.disasm(image[max(0,off-50):off+5], BASE + max(0,off-50)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# 2. Find ALL places where 0xC9EF28 is SET (mov with value 1)
print("\n\n=== Where 0xC9EF28 is SET to 1 ===")
# Pattern: C7 05 28 EF C9 00 01 00 00 00 (mov dword ptr [0xC9EF28], 1)
target = b'\xc7\x05\x28\xef\xc9\x00\x01\x00\x00\x00'
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  SET 0xC9EF28 = 1 at offset 0x{idx:06X} (VA 0x{va:08X})")
    # Show context
    for insn in md.disasm(image[max(0,idx-20):idx+20], BASE + max(0,idx-20)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# 3. Find ALL places where 0xC9EF24 is SET
print("\n\n=== Where 0xC9EF24 is SET ===")
# This stores the record count from field index
target = struct.pack('<I', 0xC9EF24)
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    # Check if this is a write (mov to [0xC9EF24])
    preceding = image[max(0,idx-5):idx]
    # mov dword ptr [addr], reg = 89 05 XX XX XX XX or 89 15 XX XX XX XX
    # mov dword ptr [addr], imm = C7 05 XX XX XX XX
    is_write = False
    if len(preceding) >= 2:
        if preceding[-2] in (0x89, 0xC7, 0x8B, 0x33, 0x3B, 0x83, 0x85):
            # Could be a write or read
            is_write = True
    if is_write or True:  # Show all refs
        print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
        for insn in md.disasm(image[max(0,idx-10):idx+15], BASE + max(0,idx-10)):
            print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# 4. Search for the function at 0x408200 (main extraction loop) and its callers
print("\n\n=== Callers of 0x408200 (main extraction loop) ===")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408200:
            va = BASE + off
            print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
            for insn in md.disasm(image[max(0,off-40):off+5], BASE + max(0,off-40)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")

# 5. Look at the data buffer 0xC9EEA8 (used by MIN handler for bit extraction)
print("\n\n=== All references to 0xC9EEA8 ===")
target = struct.pack('<I', 0xC9EEA8)
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    for insn in md.disasm(image[max(0,idx-5):idx+10], BASE + max(0,idx-5)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1
