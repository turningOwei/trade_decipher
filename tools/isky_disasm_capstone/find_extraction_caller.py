#!/usr/bin/env python3
"""
Find who calls the extraction loop function (0x408200 area).
Since no direct CALL was found, it may be called via:
1. Indirect call through a function pointer
2. Called from within a loop that sets up esi
3. Part of a larger data processing pipeline

Also trace:
- The complete function 0x408E3C (MIN handler)
- Function 0x408EB9 (called by 0x408644)
- Function 0x409AF2 (called by 0x409B44)
- Where 0x4083CE is called from (sets up context for extraction)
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
# 1. Search for indirect calls to 0x408200 function
#    The function at 0x408200 could be called through the
#    dispatch mechanism at 0x4060CF
# ============================================================
print("=== Searching for indirect callers of 0x408200 function ===\n")

# Search for calls to 0x408388 (the buffer management sub-function)
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408388:
            va = BASE + off
            print(f"CALL to 0x408388 from 0x{va:08X}")

# ============================================================
# 2. Function 0x408E3C (MIN handler) FULL
# ============================================================
print("\n\n=== Function 0x408E3C (MIN handler) ===\n")
off = 0x8E3C
for end in range(off+10, off+600):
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
        print(f"    0x{addr:08X}:+0x{rel-0x8E3C:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8E3C:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. Function 0x408EB9 (called by 0x408644)
# ============================================================
print("\n\n=== Function 0x408EB9 (called by buffer management) ===\n")
off = 0x8EB9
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
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-0x8EB9:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8EB9:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Function 0x409AF2 (called by 0x409B44)
# ============================================================
print("\n\n=== Function 0x409AF2 (called by 0x409B44) ===\n")
off = 0x9AF2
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
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-0x9AF2:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9AF2:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. Who calls 0x4083CE? (context setup for extraction)
# ============================================================
print("\n\n=== Callers of 0x4083CE (context setup) ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x4083CE:
            va = BASE + off
            print(f"Called from 0x{va:08X}:")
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
# 6. Function 0x4060CF (record marker parsing) FULL
#    This is where the data processing starts
# ============================================================
print("\n\n=== Function 0x4060CF (record marker parsing) FULL ===\n")
off = 0x60CF
for end in range(off+10, off+800):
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
        print(f"    0x{addr:08X}:+0x{rel-0x60CF:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x60CF:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 7. Function 0x406084 (data processing) FULL
# ============================================================
print("\n\n=== Function 0x406084 (data processing) FULL ===\n")
off = 0x6084
for end in range(off+10, off+200):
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
        print(f"    0x{addr:08X}:+0x{rel-0x6084:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x6084:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
