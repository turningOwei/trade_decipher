#!/usr/bin/env python3
"""
Trace the complete setup function at 0x408000 area.
This function:
1. Allocates memory for the context
2. Sets up input/output buffers
3. Calls 0x408122 (which calls 0x4083CE and 0x408D2E)

Key questions:
- Where is [esi+8] set (input buffer pointer)?
- What does [esi+0x30] point to?
- How does the file data get connected?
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
# ============================================================
print("=== Full disassembly 0x408000-0x408200 ===\n")

# Scan for prologue
for start in range(0x8000, 0x8200):
    if image[start:start+3] == b'\x55\x8b\xec':
        # Found prologue, disassemble to 0x408200
        code = image[start:0x8200]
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
                if op.type == X86_OP_IMM and op.imm:
                    imm = op.imm
                    if 0x00C90000 <= imm <= 0x00CB0000:
                        highlights.append(f"G=0x{imm:08X}")
                    elif 0x00560000 <= imm <= 0x00800000:
                        highlights.append(f"D=0x{imm:08X}")
            hl = "  *** " + " ".join(highlights) if highlights else ""
            print(f"    0x{addr:08X}:+0x{rel-start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
        break

# ============================================================
# 2. Who calls the function at 0x408000 area?
# ============================================================
print("\n\n=== Who calls the function at 0x408000 area? ===\n")

# Let's find who calls 0x408000
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408000:
            va = BASE + off
            print(f"CALL to 0x408000 from 0x{va:08X}:")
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
# 3. Where are [esi+8] and [esi+0x30] set?
#    Search for writes to these context fields
# ============================================================
print("\n\n=== References to context field initialization ===\n")

# Find where 0xC9EF50 (buffer pointer) is set
print("Writes to 0xC9EF50 (buffer pointer):")
for off in range(0, 0x400000 - 5):
    if image[off:off+2] == b'\x89\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EF50:
            va = BASE + off
            print(f"  0x{va:08X}: mov dword ptr [0xC9EF50], reg")

# Find where 0xC9EF54 (buffer size) is set
print("\nWrites to 0xC9EF54 (buffer size):")
for off in range(0, 0x400000 - 5):
    if image[off:off+2] == b'\x89\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EF54:
            va = BASE + off
            print(f"  0x{va:08X}: mov dword ptr [0xC9EF54], reg")

# ============================================================
# 4. Function 0x4099FF (called from 0x408ED3)
# ============================================================
print("\n\n=== Function 0x4099FF (called from 0x408EB9) ===\n")
off = 0x99FF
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
        print(f"    0x{addr:08X}:+0x{rel-0x99FF:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x99FF:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. Function 0x4091A7 (called from 0x408EE0 and 0x408EEC)
# ============================================================
print("\n\n=== Function 0x4091A7 (called from 0x408EB9) ===\n")
off = 0x91A7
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
        print(f"    0x{addr:08X}:+0x{rel-0x91A7:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x91A7:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 6. Function 0x409635 (called from 0x408EF3)
# ============================================================
print("\n\n=== Function 0x409635 (called from 0x408EB9) ===\n")
off = 0x9635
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
        print(f"    0x{addr:08X}:+0x{rel-0x9635:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9635:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 7. Function 0x409835 (called from 0x408F77)
# ============================================================
print("\n\n=== Function 0x409835 (called from 0x408EB9) ===\n")
off = 0x9835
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
        print(f"    0x{addr:08X}:+0x{rel-0x9835:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9835:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
