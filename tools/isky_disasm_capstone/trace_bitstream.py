#!/usr/bin/env python3
"""
Trace the bit-stream decompression context structure.

From the source code:
- 0x4090CA (bit-stream decompression) uses:
  [eax+0x16B0]: bit buffer (word)
  [eax+0x16B4]: bit count (dword)
  [eax+8]: output buffer pointer
  [eax+0x14]: output offset

- 0x409A8E (bit extraction) uses the same structure

- 0x408E3C (MIN handler) calls these functions with [esi] as the context

The context structure at [esi]:
  +0: input data pointer (from caller)
  +8: output buffer pointer
  +0x14: output offset/position
  +0x400: field from 0xC9EEA8 (word)
  +0x402: field from 0xC9EEA8 (word)
  +0x16AC: some counter
  +0x16B0: bit buffer
  +0x16B4: bit count

Let's trace:
1. Where is the context structure allocated?
2. Where is the output buffer?
3. How does the output become float32 records?
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# 1. The main extraction loop that calls MIN handler
#    We need to find where 0x408E3C is called from
# ============================================================
print("=== Callers of MIN handler 0x408E3C ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408E3C:
            va = BASE + off
            print(f"Called from 0x{va:08X} (offset 0x{off:06X}):")
            for insn in md.disasm(image[max(0,off-100):off+5], BASE + max(0,off-100)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# ============================================================
# 2. The function at 0x409C0E (called at end of 0x409E66)
# ============================================================
print("\n=== Function 0x409C0E (post-parse processing) ===\n")
code = image[0x9C0E:0x9C0E+120]
for insn in md.disasm(code, BASE + 0x9C0E):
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
    if insn.mnemonic == 'ret' and rel - 0x9C0E > 20:
        print(f"    0x{addr:08X}:+0x{rel-0x9C0E:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9C0E:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. The function at 0x40A67F (called for each field type)
# ============================================================
print("\n\n=== Function 0x40A67F (field value reader) ===\n")
code = image[0xA67F:0xA67F+100]
for insn in md.disasm(code, BASE + 0xA67F):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    print(f"    0x{addr:08X}:+0x{rel-0xA67F:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == 'ret' and rel - 0xA67F > 20:
        print("    <-- RET")
        break

# ============================================================
# 4. The function at 0x40A63C (called for field index processing)
# ============================================================
print("\n\n=== Function 0x40A63C (field index processor) ===\n")
code = image[0xA63C:0xA63C+80]
for insn in md.disasm(code, BASE + 0xA63C):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    print(f"    0x{addr:08X}:+0x{rel-0xA63C:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == 'ret' and rel - 0xA63C > 20:
        print("    <-- RET")
        break

# ============================================================
# 5. The function at 0x40A56D (called for data extraction)
# ============================================================
print("\n\n=== Function 0x40A56D (data extractor) ===\n")
code = image[0xA56D:0xA56D+200]
for insn in md.disasm(code, BASE + 0xA56D):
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
    if insn.mnemonic == 'ret' and rel - 0xA56D > 30:
        print(f"    0x{addr:08X}:+0x{rel-0xA56D:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0xA56D:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
