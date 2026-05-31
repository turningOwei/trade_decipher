#!/usr/bin/env python3
"""
Trace the caller of the function at 0x408200 to understand:
1. What context structure is passed as [esi]
2. Where the output buffer is allocated
3. What happens after the extraction loop returns

Also trace:
- Function 0x4090CA (bit-stream decompression) FULL
- Function 0x409A8E (bit extraction) FULL
- Function 0x408644 (buffer management) FULL
- Function 0x40867B (buffer finalize) FULL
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
# 1. Who calls the function containing 0x408200?
# ============================================================
# Function starts at 0x8200 (no prologue found before), ends at RET 0x8385
print("=== Callers of function at 0x408200 ===\n")
func_start = 0x8200
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == BASE + func_start:
            va = BASE + off
            print(f"Called from 0x{va:08X} (offset 0x{off:06X}):")
            for insn in md.disasm(image[max(0,off-200):off+5], BASE + max(0,off-200)):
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
# 2. Function 0x4090CA (bit-stream decompression) FULL
# ============================================================
print("\n=== Function 0x4090CA (bit-stream decompression) ===\n")
off = 0x90CA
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
        print(f"    0x{addr:08X}:+0x{rel-0x90CA:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x90CA:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. Function 0x409A8E (bit extraction) FULL
# ============================================================
print("\n\n=== Function 0x409A8E (bit extraction) ===\n")
off = 0x9A8E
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
        print(f"    0x{addr:08X}:+0x{rel-0x9A8E:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9A8E:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Function 0x408644 FULL
# ============================================================
print("\n\n=== Function 0x408644 (buffer management) ===\n")
off = 0x8644
for end in range(off+10, off+300):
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
        print(f"    0x{addr:08X}:+0x{rel-0x8644:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8644:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. Function 0x40867B FULL
# ============================================================
print("\n\n=== Function 0x40867B (buffer finalize) ===\n")
off = 0x867B
for end in range(off+10, off+300):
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
        print(f"    0x{addr:08X}:+0x{rel-0x867B:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x867B:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 6. Function 0x409B44 (called by 0x408E18)
# ============================================================
print("\n\n=== Function 0x409B44 (called by alt MIN handler) ===\n")
off = 0x9B44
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
        print(f"    0x{addr:08X}:+0x{rel-0x9B44:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9B44:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
