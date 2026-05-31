#!/usr/bin/env python3
"""
Trace the complete extraction pipeline from source code:

1. The function at 0x408200 is the main extraction loop that calls 0x408388
2. 0x408E3C is the MIN-specific handler
3. The data flows: file loaded -> decompressed -> extracted -> displayed

Key question: where does the float32 data at 0x565400 come from?
The data area declared in the header (0x20C) is mostly zeros.
The real data is at the END of the file.

Let's trace the extraction loop and find where data is written.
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
# 1. The MIN handler at 0x408E3C - FULL disassembly
# ============================================================
print("=== MIN handler 0x408E3C ===\n")
code = image[0x8E3C:0x8E3C+600]
for insn in md.disasm(code, BASE + 0x8E3C):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
            if 0x00A00000 <= disp <= 0x00B60000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0x8E3C > 100:
        print(f"    0x{addr:08X}:+0x{rel-0x8E3C:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8E3C:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. The data iteration function at 0x408388
# ============================================================
print("\n\n=== Data iteration 0x408388 ===\n")
code = image[0x8388:0x8388+400]
for insn in md.disasm(code, BASE + 0x8388):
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
    if insn.mnemonic == 'ret' and rel - 0x8388 > 50:
        print(f"    0x{addr:08X}:+0x{rel-0x8388:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8388:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. The function at 0x409C87 - caller of 0x409CE1 (file loader wrapper)
# ============================================================
print("\n\n=== File loading wrapper 0x409C87 ===\n")
code = image[0x9C87:0x9C87+500]
for insn in md.disasm(code, BASE + 0x9C87):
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
    if insn.mnemonic == 'ret' and rel - 0x9C87 > 50:
        print(f"    0x{addr:08X}:+0x{rel-0x9C87:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9C87:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. The file loader at 0x409CE1
# ============================================================
print("\n\n=== File loader 0x409CE1 ===\n")
code = image[0x9CE1:0x9CE1+400]
for insn in md.disasm(code, BASE + 0x9CE1):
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
    if insn.mnemonic == 'ret' and rel - 0x9CE1 > 50:
        print(f"    0x{addr:08X}:+0x{rel-0x9CE1:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9CE1:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. Where is 0xC9EF24 (record count) written?
# ============================================================
print("\n\n=== Writes to 0xC9EF24 (record count) ===")
target = struct.pack('<I', 0xC9EF24)
pos = 0
writes = []
while True:
    idx = image.find(target, pos, 0x400000)
    if idx < 0:
        break
    # Show surrounding instructions
    for insn in md.disasm(image[max(0,idx-20):idx+15], BASE + max(0,idx-20)):
        if '0xc9ef24' in insn.op_str.lower():
            writes.append((insn.address, insn.mnemonic, insn.op_str))
    pos = idx + 1

for addr, mnem, ops in writes[:20]:
    print(f"  0x{addr:08X}: {mnem:<12s} {ops}")
