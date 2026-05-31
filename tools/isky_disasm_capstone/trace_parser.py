#!/usr/bin/env python3
"""
Trace the critical data parsing function 0x409E66.
This is called from the file reading loop to parse file headers and data.

Also trace the function containing 0x40A368 where record count is set.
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
# 1. Function 0x409E66 - data parser
# ============================================================
print("=== Function 0x409E66 (data parser) ===\n")
code = image[0x9E66:0x9E66+1000]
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
            if 0x00A00000 <= disp <= 0x00B60000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0x9E66 > 100:
        print(f"    0x{addr:08X}:+0x{rel-0x9E66:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9E66:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Find function start for 0x40A368 by scanning for the nearest
#    prologue without a ret before it
# ============================================================
print("\n\n=== Finding function containing 0x40A368 ===\n")

# Scan backwards from 0xA368 looking for function starts
# Check which one has no ret before 0xA368
candidates = []
for off in range(0xA000, 0xA368):
    if image[off:off+3] == b'\x55\x8b\xec':
        has_ret = False
        for r in range(off+3, min(off+2000, 0xA368)):
            if image[r:r+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            candidates.append(off)

if candidates:
    # The last candidate before 0xA368 is most likely
    func_start = candidates[-1]
    print(f"Function starts at: 0x{BASE+func_start:08X}")
    code = image[func_start:func_start+1500]
    count = 0
    for insn in md.disasm(code, BASE + func_start):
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
        if insn.mnemonic == 'ret' and rel - func_start > 100:
            print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
            break
        if highlights or insn.mnemonic in ('call',):
            pass
        print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
        count += 1
        if count > 200:
            print("    ... (truncated)")
            break

# ============================================================
# 3. The magic check function 0x40A4EE
# ============================================================
print("\n\n=== Magic check 0x40A4EE ===\n")
code = image[0xA4EE:0xA4EE+200]
for insn in md.disasm(code, BASE + 0xA4EE):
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
    if insn.mnemonic == 'ret' and rel - 0xA4EE > 30:
        print(f"    0x{addr:08X}:+0x{rel-0xA4EE:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0xA4EE:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Byte swap functions
# ============================================================
print("\n\n=== Byte swap 0x40A6E5 (16-bit) ===\n")
code = image[0xA6E5:0xA6E5+50]
for insn in md.disasm(code, BASE + 0xA6E5):
    addr = insn.address
    rel = addr - BASE
    print(f"    0x{addr:08X}:+0x{rel-0xA6E5:04X}: {insn.mnemonic:<12s} {insn.op_str}")

print("\n\n=== Byte swap 0x40A709 (32-bit) ===\n")
code = image[0xA709:0xA709+50]
for insn in md.disasm(code, BASE + 0xA709):
    addr = insn.address
    rel = addr - BASE
    print(f"    0x{addr:08X}:+0x{rel-0xA709:04X}: {insn.mnemonic:<12s} {insn.op_str}")
