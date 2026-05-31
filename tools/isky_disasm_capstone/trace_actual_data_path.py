#!/usr/bin/env python3
"""
1. Complete the rest of function 0x4058AD (after 0x405E4B to final RET at 0x405E44 or later)
2. Find ALL string references in the binary (look for push offset string patterns)
3. Search for functions called by the main processing loop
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
# 1. Continue 0x4058AD from 0x405E4B to the real end
# ============================================================
print("=== Function 0x4058AD (from 0x405E4B to end) ===\n")
off = 0x5E4B
code = image[off:0x6100]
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
        print(f"    0x{addr:08X}:+0x{rel-0x58AD:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< FINAL RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x58AD:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Find ALL string references (push <offset> where offset points to string data)
#    Search for 68 [addr4] where addr is in data section (0x600000+)
# ============================================================
print("\n\n=== String references (push <data_addr>) ===\n")
for off in range(0x40000, 0x400000 - 5):
    if image[off:off+1] == b'\x68':
        addr = struct.unpack_from('<I', image, off+1)[0]
        if 0x00600000 <= addr <= 0x00C00000:
            # Check if this points to a string
            str_off = addr - BASE
            if 0 <= str_off < len(image):
                # Read a few bytes
                s = image[str_off:str_off+30]
                if s.find(b'\x00') > 0:
                    text = s[:s.find(b'\x00')]
                    if len(text) >= 3:
                        va = BASE + off
                        try:
                            decoded = text.decode('gbk', errors='replace')
                            if len(decoded) >= 2:
                                print(f"  0x{va:08X}: push 0x{addr:08X} -> \"{decoded[:60]}\"")
                        except:
                            pass

# ============================================================
# 3. Function 0x4060CF (record parser) — FULL disassembly
# ============================================================
print("\n\n=== Function 0x4060CF (record parser, FULL) ===\n")
off = 0x60CF
for end in range(off+10, 0x6300):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
code = image[off:func_end+1]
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
    print(f"    0x{addr:08X}:+0x{rel-0x60CF:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Function 0x406084 (data processor) — FULL disassembly
# ============================================================
print("\n\n=== Function 0x406084 (data processor, FULL) ===\n")
off = 0x6084
for end in range(off+10, 0x6100):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
code = image[off:func_end+1]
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
    print(f"    0x{addr:08X}:+0x{rel-0x6084:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
