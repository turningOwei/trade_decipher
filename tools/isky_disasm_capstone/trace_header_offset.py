#!/usr/bin/env python3
"""
Trace how the parser uses header offset 0x18 (value 0x560200).

The file structure:
  +0x00: version (2)
  +0x04: magic "____" (0x5F5F5F5F)
  +0x08: flags (0x00010000)
  +0x0C: field count (41)
  +0x10: field index size (1024 = 0x400)
  +0x14: unknown (16)
  +0x18: DATA OFFSET (0x560200) — where compressed data starts!
  +0x1C: data region count (2)

So the actual float32 records at 0x565400 ARE part of the file data.
The data from 0x560200 to 0x565400 (0x5200 = 21,024 bytes) is metadata/index.

Let's trace in source code how header +0x18 is read and used.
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
# 1. In parser function 0x409E66, find where header fields are read
#    We know the function reads "MM" magic at 0x9E7F-0x9EA1
#    and header values after that
# ============================================================
print("=== Parser 0x409E66: header reading section ===\n")
code = image[0x9E66:0x9F80]
for insn in md.disasm(code, BASE + 0x9E66):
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
    print(f"    0x{addr:08X}:+0x{rel-0x9E66:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Find where 0xC9EEF4 (file handle) is used for seeking
# ============================================================
print("\n\n=== References to file handle 0xC9EEF4 ===\n")
for off in range(0, 0x400000 - 5):
    if image[off:off+2] == b'\x8B\x05' or image[off:off+2] == b'\x89\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EEF4:
            va = BASE + off
            mnemonic = 'mov eax' if image[off:off+2] == b'\x8B\x05' else 'mov'
            print(f"  0x{va:08X}: {mnemonic} [0xC9EEF4]")

# ============================================================
# 3. Function 0x40A56D (data extractor) FULL
# ============================================================
print("\n\n=== Function 0x40A56D (data extractor) FULL ===\n")
off = 0xA56D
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
        print(f"    0x{addr:08X}:+0x{rel-0xA56D:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0xA56D:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Function 0x40A4EE (magic check, called from file loader)
# ============================================================
print("\n\n=== Function 0x40A4EE (magic check) ===\n")
off = 0xA4EE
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
        print(f"    0x{addr:08X}:+0x{rel-0xA4EE:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0xA4EE:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. Function 0x40A368 context: what happens after record count write?
#    This is within function 0x409E66.
#    Let's see from 0xA360 to 0xA4A8 (RET of 0x409E66)
# ============================================================
print("\n\n=== Function 0x409E66: from record count write (0xA368) to end ===\n")
code = image[0xA360:0xA4A8]
for insn in md.disasm(code, BASE + 0xA360):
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
    print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 6. Function 0x40969A (called from multiple places)
# ============================================================
print("\n\n=== Function 0x40969A (called from 0x409635, 0x409835, 0x408EB9) ===\n")
off = 0x969A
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
        print(f"    0x{addr:08X}:+0x{rel-0x969A:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x969A:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
