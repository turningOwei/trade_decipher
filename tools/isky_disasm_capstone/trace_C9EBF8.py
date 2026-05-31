#!/usr/bin/env python3
"""
Trace the 0xDAFF handler (0x405F34) completely from start.
This is where record data gets written to the buffer.
Also trace function 0x587730.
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
# 1. Full 0xDAFF handler from 0x405F34
# ============================================================
print("=== 0xDAFF Handler (0x405F34 to 0x406081) ===\n")
code = image[0x5F34:0x6082]
for insn in md.disasm(code, BASE + 0x5F34):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    print(f"    0x{addr:08X}:+0x{rva-0x5F34:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# 2. Function 0x587730
# ============================================================
print("\n\n=== Function 0x587730 ===\n")
# Find end
func_end = None
for end in range(0x587730, 0x587800):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
    if image[end:end+1] == b'\xc2':
        func_end = end
        break

if func_end:
    code = image[0x587730:func_end+1]
    for insn in md.disasm(code, BASE + 0x587730):
        addr = insn.address
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if disp > 0:
                    highlights.append(f"MEM=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("No RET found in range")

# ============================================================
# 3. Function 0x40624E (called from 0x405FB4 in 0xDAFF handler)
# ============================================================
print("\n\n=== Function 0x40624E ===\n")
func_end = None
for end in range(0x624E, 0x6300):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break

if func_end:
    code = image[0x624E:func_end+1]
    for insn in md.disasm(code, BASE + 0x624E):
        addr = insn.address
        rva = addr - BASE
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.mnemonic == 'ret':
            print(f"    0x{addr:08X}:+0x{rva-0x624E:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< RET")
        else:
            print(f"    0x{addr:08X}:+0x{rva-0x624E:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("No RET found")

# ============================================================
# 4. Function 0x406294 (called from 0x40600D in 0xDAFF handler)
# ============================================================
print("\n\n=== Function 0x406294 ===\n")
func_end = None
for end in range(0x6294, 0x6350):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break

if func_end:
    code = image[0x6294:func_end+1]
    for insn in md.disasm(code, BASE + 0x6294):
        addr = insn.address
        rva = addr - BASE
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.mnemonic == 'ret':
            print(f"    0x{addr:08X}:+0x{rva-0x6294:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< RET")
        else:
            print(f"    0x{addr:08X}:+0x{rva-0x6294:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("No RET found")

# ============================================================
# 5. Function 0x5FD700 (called by display function, gets next record)
# ============================================================
print("\n\n=== Function 0x5FD700 (display: get next record) ===\n")
func_end = None
for end in range(0x1FD700, 0x1FDD00):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break

if func_end:
    code = image[0x1FD700:func_end+1]
    for insn in md.disasm(code, BASE + 0x1FD700):
        addr = insn.address
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.mnemonic == 'ret':
            print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< RET")
        else:
            print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("No RET found")
