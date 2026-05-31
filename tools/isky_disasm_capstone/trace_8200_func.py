#!/usr/bin/env python3
"""
Find the function containing 0x408200. It has no prologue before it,
so the prologue must be further back. Find the RET before 0x408200.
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
# 1. Find RET before 0x408200
# ============================================================
print("=== RET instructions before 0x408200 ===\n")
for off in range(0x81F0, 0x8000, -1):
    if image[off:off+1] == b'\xc3':
        print(f"  RET at 0x{BASE+off:08X}")
    if image[off:off+1] == b'\xc2':
        ret_imm = struct.unpack_from('<H', image, off+1)[0]
        print(f"  RETN {ret_imm} at 0x{BASE+off:08X}")

# ============================================================
# 2. Find prologue after the last RET before 0x408200
# ============================================================
print("\n=== Finding prologue after last RET before 0x408200 ===\n")
last_ret = None
for off in range(0x81F0, 0x8000, -1):
    if image[off:off+1] == b'\xc3':
        last_ret = off
        break
    if image[off:off+1] == b'\xc2':
        last_ret = off
        break

if last_ret:
    print(f"Last RET at 0x{BASE+last_ret:08X}")
    for off in range(last_ret+1, 0x8200):
        if image[off:off+3] == b'\x55\x8b\xec':
            print(f"Prologue at 0x{BASE+off:08X}")
            # Show the function from prologue to 0x408200
            code = image[off:0x8200]
            print(f"\n  Instructions before 0x408200:")
            for insn in md.disasm(code, BASE + off):
                addr = insn.address
                rel = addr - BASE
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")
                if insn.address == BASE + 0x81FF:
                    break
            break

# ============================================================
# 3. Disassemble functions at 0x408451, 0x4086AB, 0x408996
#    (the function pointers in the jump table)
# ============================================================
for func_va in [0x408451, 0x4086AB, 0x408996]:
    print(f"\n\n=== Function at 0x{func_va:08X} ===\n")
    off = func_va - BASE
    code = image[off:off+300]
    for insn in md.disasm(code, func_va):
        addr = insn.address
        rel = addr - func_va
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.mnemonic == 'ret' and rel > 50:
            print(f"    0x{addr:08X}:+0x{rel:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
            break
        print(f"    0x{addr:08X}:+0x{rel:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. The other MIN handler: 0x408E18
# ============================================================
print("\n\n=== Function 0x408E18 (alternative MIN handler) ===\n")
code = image[0x8E18:0x8E18+40]
for insn in md.disasm(code, BASE + 0x8E18):
    addr = insn.address
    rel = addr - BASE
    print(f"    0x{addr:08X}:+0x{rel-0x8E18:04X}: {insn.mnemonic:<12s} {insn.op_str}")
