#!/usr/bin/env python3
"""
Trace the COMPLETE main processing function that starts before 0x405D00.
This function:
1. Loads the file (0x409CE1 at 0x405D13)
2. Parses records (0x4060CF at 0x405D63)
3. Processes data (0x406084 at 0x405D91)

The key connection: 0xC9EF50 (set by parser at 0x40A3AC) is the buffer pointer
that points to the actual data in the file.

Also trace function 0x409CE1 (file loader wrapper) FULL.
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
# 1. Trace BACK from 0x405D00 to find function start
#    Scan for prologue going further back
# ============================================================
print("=== Searching for function start before 0x405D00 ===\n")

# Scan backwards from 0x405D00
for start in range(0x5800, 0x5D00):
    if image[start:start+3] == b'\x55\x8b\xec':
        # Check if this function contains 0x405D00
        has_d00 = False
        has_ret = False
        ret_addr = None
        for off in range(start, 0x5F00):
            if image[off:off+1] == b'\xc3' or (image[off:off+1] == b'\xc2'):
                if off > 0x5D00:
                    has_ret = True
                    ret_addr = off
                    break
        if off >= 0x5D00:
            has_d00 = True
        if has_d00 and has_ret:
            print(f"Found function: prologue at 0x{BASE+start:08X}, RET at 0x{BASE+ret_addr:08X}")
            # Disassemble FULL function
            code = image[start:ret_addr+3]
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
                hl = "  *** " + " ".join(highlights) if highlights else ""
                # Mark key addresses
                marker = ""
                if addr == 0x405D13: marker = "  <<< FILE LOADER"
                elif addr == 0x405D63: marker = "  <<< RECORD PARSER"
                elif addr == 0x405D91: marker = "  <<< DATA PROCESSOR"
                elif addr == 0x405DA4: marker = "  <<< LOOP BACK"
                print(f"    0x{addr:08X}:+0x{rel-start:05X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
            break

# ============================================================
# 2. Function 0x409CE1 (file loader wrapper) FULL
# ============================================================
print("\n\n=== Function 0x409CE1 (file loader wrapper) ===\n")
off = 0x9CE1
for end in range(off+10, off+200):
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
        print(f"    0x{addr:08X}:+0x{rel-0x9CE1:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9CE1:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. The loop at 0x405DA4 — trace where it jumps back to
# ============================================================
print("\n\n=== The loop target at 0x4058C4 ===\n")
# 0x405DA4: jmp 0x4058C4
# Let's disassemble from 0x4058C4
code = image[0x58C4:0x5900]
for insn in md.disasm(code, BASE + 0x58C4):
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
    print(f"    0x{addr:08X}:+0x{rel-0x58C4:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Also find where 0x405D00 function is called from
# ============================================================
print("\n\n=== Callers of function at 0x4058C4 area ===\n")

# If the function starts at 0x4058C4, search for callers
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x4058C4:
            va = BASE + off
            print(f"CALL to 0x4058C4 from 0x{va:08X}:")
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
