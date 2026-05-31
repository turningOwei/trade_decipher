#!/usr/bin/env python3
"""
Find the correct function that contains 0x405D5A (reads 0xC9EF50).
Also trace the function at 0x408093 correctly (first instruction at 0x408093 is push ebx).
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
# 1. Scan 0x405D00-0x405E00 for prologues
# ============================================================
print("=== Prologues in 0x405D00-0x405E00 ===\n")
for off in range(0x5D00, 0x5E00):
    if image[off:off+3] == b'\x55\x8b\xec':
        print(f"Prologue at 0x{BASE+off:08X}")
        # Show a few instructions
        code = image[off:off+50]
        for insn in md.disasm(code, BASE + off):
            print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
        print()

# ============================================================
# 2. Function at 0x408093 (push ebx is the actual start)
# ============================================================
print("=== Function at 0x408093 ===\n")
off = 0x8093
for end in range(off+10, off+300):
    if image[end:end+1] == b'\xc3':
        break
    if image[end:end+3] == b'\xc2':
        break
code = image[off:end+3]
for insn in md.disasm(code, BASE + off):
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
    print(f"    0x{addr:08X}:+0x{rel-0x8093:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. The actual bytes at 0x40808C-0x408093
# ============================================================
print("\n=== Bytes at 0x40808C-0x408093 ===\n")
for off in range(0x808C, 0x8094):
    print(f"  0x4{off:05X}: 0x{image[off]:02X}")

# Disassemble backward from 0x408090 to find function boundary
print("\n=== Disassembling backward from 0x408090 ===\n")
# Capstone can't disassemble backward, so let's look at bytes
# The bytes at 0x40808C are: C2 14 00 = ret 0x14
# So the function before ends with ret 0x14 at 0x40808C
# Then 0x40808F: 8B = start of "mov ebx, ..." at 0x408095
# Actually: 0x40808F: 8B 1D 3C A6 A0 00 = mov ebx, [0xA0A63C]
# Wait, let me check: 0x408093: 53 = push ebx
# So: 0x40808F: 8B = first byte of mov ebx, [0xA0A63C]
# That's: 8B 1D 3C A6 A0 00
# At offset 0x808F: 8B 1D 3C A6 A0 00
print("  0x40808F-0x408094: ", ' '.join(f'{image[i]:02x}' for i in range(0x808F, 0x8095)))
# This is: 8B 1D 3C A6 A0 00 = mov ebx, [0xA0A63C]
# But wait, at 0x408093 we have 53 = push ebx
# So: 8B 1D 3C A6 A0 00 starts at 0x808F, ends at 0x8094
# 53 at 0x8095? No, 0x808F + 6 = 0x8095, but we see 53 at 0x8093

# Let me re-check
print("  0x408090-0x4080A0: ", ' '.join(f'{image[i]:02x}' for i in range(0x8090, 0x80A1)))

# So the actual function starts at 0x408093 (push ebx)
# But what about the 2 bytes before? 0x408091-0x408092: 44 24
# 0x40808F-0x408090: 8B 44 = mov eax, [esp+XX]
# Hmm, let me just disassemble from 0x408080

print("\n=== Disassembly from 0x408080 ===\n")
code = image[0x8080:0x80C0]
for insn in md.disasm(code, BASE + 0x8080):
    print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")

# ============================================================
# 4. Who calls 0x405D5A? Search for callers
# ============================================================
print("\n\n=== Callers of function containing 0x405D5A ===\n")

# First, find the function start around 0x405D5A
for start in range(0x5C00, 0x5E00):
    if image[start:start+3] == b'\x55\x8b\xec':
        code = image[start:start+400]
        found_5d5a = False
        for insn in md.disasm(code, BASE + start):
            if insn.address == 0x405D5A or insn.address == BASE + 0x5D5A:
                found_5d5a = True
                break
        if found_5d5a:
            print(f"Function containing 0x405D5A starts at 0x{BASE+start:08X}")
            print(f"  First 20 instructions:")
            code = image[start:start+100]
            for insn in md.disasm(code, BASE + start):
                addr = insn.address
                rel = addr - BASE
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                print(f"    0x{addr:08X}:+0x{rel-start:04X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")
                if rel - start > 90:
                    break
            break

# ============================================================
# 5. Search for all reads of 0xC9EF50 in a wider pattern
# ============================================================
print("\n\n=== All references to 0xC9EF50 ===\n")
target_bytes = struct.pack('<I', 0xC9EF50)
pos = 0
while True:
    idx = image.find(target_bytes, pos)
    if idx == -1 or idx >= 0x400000:
        break
    va = BASE + idx
    # Show surrounding bytes
    context = image[max(0,idx-3):idx+5]
    hex_str = ' '.join(f'{b:02x}' for b in context)
    # Disassemble the instruction
    for insn in md.disasm(image[max(0,idx-5):idx+10], BASE + max(0,idx-5)):
        if insn.address >= va - 5 and insn.address <= va + 5:
            print(f"  0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}  (0xC9EF50 at 0x{va:08X})")
    pos = idx + 4
