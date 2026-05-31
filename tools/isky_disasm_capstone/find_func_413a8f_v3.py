#!/usr/bin/env python3
"""
Trace forward from 0x4137A2 to find where ebp-based stack frame is set up.
The RET at 0x41379F ends one function. The next code starts at 0x4137A2.
But the code at 0x413A00 references [ebp-0x20f], so there must be an ebp setup.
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
# Full disassembly from 0x4137A2 to 0x413B00
# ============================================================
print("=== Full disassembly from 0x4137A2 to 0x413B00 ===\n")
code = image[0x137A2:0x13B00]
for insn in md.disasm(code, BASE + 0x137A2):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == 5:
            neg = op.mem.disp
            if neg < 0:
                abs_neg = -neg
                if 0x2C00 <= abs_neg <= 0x2E00:
                    highlights.append(f"STK[ebp-0x{abs_neg:X}]")
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0x137A2 > 0x200:
        print(f"    0x{addr:08X}:+0x{rel-0x137A2:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x137A2:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
