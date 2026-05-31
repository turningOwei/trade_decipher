#!/usr/bin/env python3
"""
Fix: Find function containing 0x4082B8 and disassemble key functions.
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
# 1. Find RETs in 0x408177 to 0x408400 area to locate function boundaries
# ============================================================
print("=== RETs between 0x408177 and 0x408400 ===\n")
rets = []
for off in range(0x8177, 0x8400):
    if image[off:off+1] == b'\xc3':
        rets.append(off)
        print(f"  RET at 0x{BASE+off:08X}")

# ============================================================
# 2. Disassemble from 0x408177 to see the full flow
# ============================================================
print("\n\n=== Disassembly from 0x408177 (first 200 instructions) ===\n")
off = 0x8177
code = image[off:off+1500]
count = 0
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
    marker = ""
    if addr == 0x4082B8: marker = "  <<< JUMP TABLE DISPATCH"
    elif addr == 0x4082E7: marker = "  <<< CALL 0x408E3C"
    elif addr == 0x4082F6: marker = "  <<< CALL 0x408E18"
    elif addr == BASE + off: marker = "  <<< FUNCTION START"
    print(f"    0x{addr:08X}:+0x{rel-off:05X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
    if insn.mnemonic == 'ret':
        print(f"    ^^^ RET encountered")
        # Continue after this RET to see if there's more code
        print()
    count += 1
    if count > 300:
        print("    ... (truncated)")
        break

# ============================================================
# 3. Disassemble 0x408E18 to find RET and understand the function
# ============================================================
print("\n\n=== Disassembly from 0x408E18 (first 200 instructions) ===\n")
off = 0x8E18
code = image[off:off+1500]
count = 0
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
    marker = ""
    if addr == 0x408E3C: marker = "  <<< Label 0x408E3C"
    print(f"    0x{addr:08X}:+0x{rel-0x8E18:05X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
    if insn.mnemonic == 'ret':
        print(f"    ^^^ RET at 0x{addr:08X}")
        break
    count += 1
    if count > 300:
        print("    ... (truncated, no RET found)")
        break

# ============================================================
# 4. Handler function 0x408451
# ============================================================
print("\n\n=== Handler function 0x408451 ===\n")
off = 0x8451
code = image[off:off+500]
count = 0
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
    print(f"    0x{addr:08X}:+0x{rel-0x8451:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
    if insn.mnemonic == 'ret':
        break
    count += 1
    if count > 100:
        break

# ============================================================
# 5. Handler function 0x4086AB (first 60 instructions)
# ============================================================
print("\n\n=== Handler function 0x4086AB ===\n")
off = 0x86AB
code = image[off:off+500]
count = 0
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
    print(f"    0x{addr:08X}:+0x{rel-0x86AB:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
    if insn.mnemonic == 'ret':
        break
    count += 1
    if count > 60:
        break

# ============================================================
# 6. Handler function 0x408996 (first 60 instructions)
# ============================================================
print("\n\n=== Handler function 0x408996 ===\n")
off = 0x8996
code = image[off:off+500]
count = 0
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
    print(f"    0x{addr:08X}:+0x{rel-0x8996:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
    if insn.mnemonic == 'ret':
        break
    count += 1
    if count > 60:
        break
