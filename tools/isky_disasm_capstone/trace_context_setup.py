#!/usr/bin/env python3
"""
Trace the function that calls 0x4083CE (context setup for extraction).
The caller at 0x40816B sets up [esi] and calls 0x4083CE.

Need to find:
1. Where does esi come from?
2. Who calls the function containing 0x40816B?
3. The complete flow from context setup to extraction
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
# 1. Full disassembly from 0x408000 to 0x408200
#    to find the complete function containing 0x40816B
# ============================================================
print("=== Full disassembly 0x408000-0x408200 ===\n")

# Find prologue
for off in range(0x8000, 0x8200):
    if image[off:off+3] == b'\x55\x8b\xec':
        code = image[off:0x8200]
        print(f"Prologue at 0x{BASE+off:08X}\n")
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
            if insn.address == BASE + 0x81FF:
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")
                break
            if insn.mnemonic == 'ret':
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- early RET")
                # Check if there's code after
                print(f"\n    --- Code continues after RET ---\n")
            print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")
        break

# ============================================================
# 2. Who calls the function at 0x408107 area?
# ============================================================
print("\n\n=== Callers of function containing 0x408107 ===\n")

# The function likely starts at 0x408107 (after RET at 0x40811F)
# Let's find who calls 0x408122
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408122:
            va = BASE + off
            print(f"CALL to 0x408122 from 0x{va:08X}:")
            for insn in md.disasm(image[max(0,off-100):off+5], BASE + max(0,off-100)):
                addr = insn.address
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                        elif 0x00560000 <= disp <= 0x00800000:
                            highlights.append(f"D=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")
            print()

# ============================================================
# 3. Function 0x408D2E (called from setup function)
# ============================================================
print("\n\n=== Function 0x408D2E (called from context setup) ===\n")
off = 0x8D2E
for end in range(off+10, off+400):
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
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-0x8D2E:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8D2E:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Function 0x408DB4 (called from 0x408EB9)
# ============================================================
print("\n\n=== Function 0x408DB4 (called from 0x408EB9) ===\n")
off = 0x8DB4
for end in range(off+10, off+400):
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
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-0x8DB4:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8DB4:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. The record marker parsing function 0x4060CF FULL
#    Let me get the FULL function including all called dispatch handlers
# ============================================================
print("\n\n=== Function 0x4060CF FULL (up to 0x6400) ===\n")
code = image[0x60CF:0x6400]
for insn in md.disasm(code, BASE + 0x60CF):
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
        print(f"    0x{addr:08X}:+0x{rel-0x60CF:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x60CF:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
