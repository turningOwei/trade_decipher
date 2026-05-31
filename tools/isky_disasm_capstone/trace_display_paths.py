#!/usr/bin/env python3
"""
Detailed trace of display function dispatch logic.
From 0x5FD010, the code dispatches based on field_index (from [esi+8]-1).
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = 0x00400000
with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(start_rva, end_rva):
    code = image[start_rva:end_rva]
    for insn in md.disasm(code, BASE + start_rva):
        print(f"  0x{insn.address:08X}: {insn.mnemonic:12s} {insn.op_str}")

def disasm_target(table_rva, index, label=""):
    """Follow a jump table entry and disassemble the target."""
    jt_entry = table_rva + index * 4
    target = struct.unpack_from('<I', image, jt_entry)[0]
    target_rva = target - BASE
    print(f"\n--- {label} (index {index}): 0x{target:08X} ---")
    # Disassemble ~30 instructions from target
    code = image[target_rva:target_rva+100]
    for insn in md.disasm(code, target):
        print(f"  0x{insn.address:08X}: {insn.mnemonic:12s} {insn.op_str}")
        if insn.mnemonic in ('ret', 'jmp') and not insn.op_str.startswith('dword'):
            break

# Display function jump table targets (valid entries only)
print("=== Display function dispatch targets ===")
jt_rva = 0x1FD658
valid_indices = {0, 1, 2, 3, 4, 5, 6, 15, 23, 24, 25, 26, 27, 28}

# First, read the secondary jump table at 0x5FD678 (used by display function)
# This maps field_index (0-63) to secondary index (0-6)
print("\n--- Secondary dispatch table at 0x5FD678 ---")
jt2_rva = 0x1FD678
for i in range(64):
    val = image[jt2_rva + i]
    if i < 8 or (i >= 14 and i <= 16) or (i >= 22 and i <= 28) or val != 7:
        print(f"  field_index {i:2d} → dispatch_group {val}")

# Disassemble key display targets
print("\n=== Key display function targets ===")
disasm_target(0x1FD658, 0, "field_index=1 → default case")
disasm_target(0x1FD658, 1, "field_index=2")
disasm_target(0x1FD658, 3, "field_index=4")
disasm_target(0x1FD658, 4, "field_index=5")
disasm_target(0x1FD658, 5, "field_index=16")
disasm_target(0x1FD658, 6, "field_index=24")
disasm_target(0x1FD658, 15, "field_index=16 (special)")
disasm_target(0x1FD658, 23, "field_index=24 (special)")
disasm_target(0x1FD658, 24, "field_index=25")
disasm_target(0x1FD658, 25, "field_index=26")
disasm_target(0x1FD658, 26, "field_index=27")
disasm_target(0x1FD658, 27, "field_index=28")
disasm_target(0x1FD658, 28, "field_index=29")

# Transform function jump table
print("\n=== Transform function dispatch targets (0x5FD7F8) ===")
jt3_rva = 0x1FD7F8
for i in range(4):
    disasm_target(jt3_rva, i, f"transform index {i}")

# Read the format string at 0xA105FC (used in display)
print("\n=== Format string at 0xA105FC ===")
fmt_rva = 0x6105FC
fmt_bytes = image[fmt_rva:fmt_rva+50]
fmt_str = fmt_bytes.split(b'\x00')[0].decode('ascii', errors='replace')
print(f"  format string: '{fmt_str}'")

# Read the string at 0xA0B788 (constant used in transform)
print("\n=== Data at 0xA0B788 ===")
const_rva = 0x60B788
const_bytes = image[const_rva:const_rva+16]
print(f"  hex: {const_bytes.hex(' ')}")
const_d = struct.unpack_from('<d', const_bytes, 0)[0]
print(f"  as double: {const_d}")
const_f = struct.unpack_from('<f', const_bytes, 0)[0]
print(f"  as float: {const_f}")

# Read strings around 0xA105FC to understand format strings used
print("\n=== Format strings area (0xA10500-0xA10700) ===")
area_rva = 0x610500
area = image[area_rva:area_rva+0x200]
# Find null-terminated strings
start = 0
for i, b in enumerate(area):
    if b == 0 and i > start:
        s = area[start:i].decode('ascii', errors='replace')
        if len(s) > 2 and ('%' in s or s[0].isalpha()):
            print(f"  0x{area_rva+start:06X}: '{s}'")
        start = i + 1
    elif b != 0 and (i == 0 or area[i-1] == 0):
        start = i
