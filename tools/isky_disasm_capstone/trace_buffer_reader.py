#!/usr/bin/env python3
"""
Trace the function at 0x405D5A (reads 0xC9EF50) and 0x408090 (setup function).
These are the key connections between file parsing and data extraction.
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
# 1. Function containing 0x405D5A (reads 0xC9EF50)
# ============================================================
print("=== Function at 0x405D5A (uses buffer pointer) ===\n")

# Find prologue
for start in range(0x5D00, 0x5E00):
    if image[start:start+3] == b'\x55\x8b\xec':
        code = image[start:start+300]
        print(f"Prologue at 0x{BASE+start:08X}\n")
        for insn in md.disasm(code, BASE + start):
            addr = insn.address
            rel = addr - BASE
            op_str = insn.op_str
            highlights = []
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.disp:
                    disp = op.mem.disp
                    if 0x00C90000 <= disp <= 0x00CB0000:
                        highlights.append(f"G=0x{disp:08X}")
                    elif 0x00560000 <= disp <= 0x00800000:
                        highlights.append(f"D=0x{disp:08X}")
            hl = "  *** " + " ".join(highlights) if highlights else ""
            if insn.mnemonic == 'ret':
                print(f"    0x{addr:08X}:+0x{rel-start:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
                break
            print(f"    0x{addr:08X}:+0x{rel-start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
        break

# ============================================================
# 2. Function at 0x408090 (setup with indirect calls)
# ============================================================
print("\n\n=== Function at 0x408090 (file data loading) ===\n")
off = 0x8090
for end in range(off+10, off+400):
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
            elif 0x00560000 <= disp <= 0x00800000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0x8090 > 20:
        print(f"    0x{addr:08X}:+0x{rel-0x8090:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8090:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. Who calls 0x408090?
# ============================================================
print("\n\n=== Callers of 0x408090 ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408090:
            va = BASE + off
            print(f"CALL to 0x408090 from 0x{va:08X}:")
            for insn in md.disasm(image[max(0,off-100):off+5], BASE + max(0,off-100)):
                addr = insn.address
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")
            print()

# ============================================================
# 4. The code between 0x408072 and 0x408090
# ============================================================
print("\n=== Bytes at 0x408072-0x408090 ===\n")
for off in range(0x8072, 0x8090):
    print(f"  0x4{off:05X}: 0x{image[off]:02X}")

# ============================================================
# 5. Function 0x405F00 area — where record data is processed
# ============================================================
print("\n\n=== Function at 0x405F00 area (data processing) ===\n")
off = 0x5F00
for end in range(off+10, off+500):
    if image[end:end+1] == b'\xc3':
        break
code = image[off:end+1]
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
            elif 0x00560000 <= disp <= 0x00800000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-0x5F00:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x5F00:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
