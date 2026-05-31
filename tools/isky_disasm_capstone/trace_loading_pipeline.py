#!/usr/bin/env python3
"""
Trace from the FILE LOADER (0x409E66) through the entire data processing pipeline.
Follow the EXACT code flow:
1. File is opened and header is read
2. Field index is parsed
3. Data area is loaded
4. Type dispatch routes to specific handler (MIN handler at 0x408E3C)
5. Bit-stream extraction happens
6. Data is stored in memory buffers
7. After loading, the data is formatted for display

Key question: Where does the program get the BASE DATE for the records?
The display code reads 4 bytes at [ebp-0x2C9C..99] but these must be set by
something during the loading/initialization phase.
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
# STEP 1: Trace what happens AFTER the file is fully loaded
# The function at 0x409C0E is called after loading
# ============================================================
print("=== POST-LOAD function 0x409C0E ===")
code = image[0x9C0E:0x9C0E+400]
for insn in md.disasm(code, BASE + 0x9C0E):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0x9C0E:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == "ret" and off - 0x9C0E > 50:
        print(f"    --- RET at +0x{off-0x9C0E:X} ---")
        break

# ============================================================
# STEP 2: Search for all references to the global 0xC9EF28
# This is the flag that's set to 1 after MIN processing
# ============================================================
print("\n\n=== ALL references to global 0xC9EF28 ===")
target = struct.pack('<I', 0xC9EF28)
pos = 0
refs = []
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    refs.append(idx)
    # Show the instruction at this address
    for insn in md.disasm(image[max(0,idx-5):idx+15], BASE + max(0,idx-5)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# ============================================================
# STEP 3: Search for the global variable that stores the date
# From 0x5ED0D0, the date function reads from 0xC953A0
# Let's find ALL places that WRITE to 0xC953A0
# ============================================================
print("\n\n=== ALL references to global 0xC953A0 ===")
target = struct.pack('<I', 0xC953A0)
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    for insn in md.disasm(image[max(0,idx-5):idx+15], BASE + max(0,idx-5)):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# ============================================================
# STEP 4: Find the main entry point and trace from there
# Look for WinMain or the main function
# ============================================================
print("\n\n=== Searching for WinMain / main entry ===")
# Check the PE entry point
e_lfanew = struct.unpack_from('<I', image, 0x3C)[0]
print(f"  PE header at offset 0x{e_lfanew:06X}")

# Parse the optional header to find entry point
pe_off = e_lfanew
# PE signature: 4 bytes
# COFF header: 20 bytes
# Optional header starts at pe_off + 4 + 20
opt_hdr_off = pe_off + 4 + 20
# In PE32: AddressOfEntryPoint is at offset 16 from start of optional header
entry_point = struct.unpack_from('<I', image, opt_hdr_off + 16)[0]
print(f"  Entry point RVA: 0x{entry_point:08X}")
print(f"  Entry point file offset: 0x{entry_point - BASE:06X}")

# Show first instructions at entry point
code = image[entry_point - BASE:entry_point - BASE + 100]
for insn in md.disasm(code, entry_point):
    print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    if insn.mnemonic == 'ret' and insn.address - entry_point > 50:
        break

# ============================================================
# STEP 5: Find all CALL instructions to 0x409E66 (file loader)
# ============================================================
print("\n\n=== Callers of file loader 0x409E66 ===")
# call rel32: E8 xx xx xx xx
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x409E66:
            va = BASE + off
            print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
            # Show context
            for insn in md.disasm(image[max(0,off-40):off+10], BASE + max(0,off-40)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
