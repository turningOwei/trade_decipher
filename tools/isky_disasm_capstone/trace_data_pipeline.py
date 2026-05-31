#!/usr/bin/env python3
"""
Trace the data transformation pipeline:
How does raw data at 0x20C (mostly zeros) become float32 records at 0x565400?

Key functions to trace:
1. 0x4090CA - bit-stream decompression
2. 0x409A8E - bit extraction
3. 0x408388 - data iteration loop
4. 0x4060CF - record marker parsing
5. 0x406084 - data processing

The flow is:
File loaded -> bit-stream extracted -> byte-swapped -> float records assembled

Let's trace each function and find the complete data flow.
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
# 1. Full disassembly of 0x406084 with ALL global references
# ============================================================
print("=== Function 0x406084 (data processing) - FULL ===\n")
code = image[0x6084:0x6084+600]
for insn in md.disasm(code, BASE + 0x6084):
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
    if insn.mnemonic == 'ret' and rel - 0x6084 > 100:
        print(f"    0x{addr:08X}:+0x{rel-0x6084:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    if insn.mnemonic in ('call', 'jmp', 'retn'):
        hl = "  <-- CALL/JMP" if not highlights else hl
    print(f"    0x{addr:08X}:+0x{rel-0x6084:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Full disassembly of 0x4060CF (record marker parsing)
# ============================================================
print("\n\n=== Function 0x4060CF (record marker parsing) - FULL ===\n")
code = image[0x60CF:0x60CF+500]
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
            if 0x00A00000 <= disp <= 0x00B60000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0x60CF > 50:
        print(f"    0x{addr:08X}:+0x{rel-0x60CF:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x60CF:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. The data at 0xAB25A0 - what does this table contain?
# ============================================================
print("\n\n=== Dispatch table at 0xAB25A0 ===\n")
pos = 0xAB25A0 - BASE
for off in range(pos, pos+256, 4):
    if off < len(image):
        u32 = struct.unpack_from('<I', image, off)[0]
        va = BASE + off
        print(f"  [0x{off-pos:03X}] 0x{va:08X}: 0x{u32:08X}")

# ============================================================
# 4. The bit-stream decompression at 0x4090CA
# ============================================================
print("\n\n=== Bit-stream decompression 0x4090CA ===\n")
code = image[0x90CA:0x90CA+400]
for insn in md.disasm(code, BASE + 0x90CA):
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
    if insn.mnemonic == 'ret' and rel - 0x90CA > 80:
        print(f"    0x{addr:08X}:+0x{rel-0x90CA:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x90CA:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. The bit extraction at 0x409A8E
# ============================================================
print("\n\n=== Bit extraction 0x409A8E ===\n")
code = image[0x9A8E:0x9A8E+300]
for insn in md.disasm(code, BASE + 0x9A8E):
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
    if insn.mnemonic == 'ret' and rel - 0x9A8E > 50:
        print(f"    0x{addr:08X}:+0x{rel-0x9A8E:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9A8E:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
