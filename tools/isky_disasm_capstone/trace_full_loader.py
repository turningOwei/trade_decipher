#!/usr/bin/env python3
"""
Complete analysis of the file loading caller function.

From source code analysis:
- File loader 0x409E66 is called from 0x409DAA and 0x409E17
- Both calls are within the same enclosing function
- After loading, the return value is tested and processing continues
- The post-load dispatch function 0x409C0E determines what type of data was loaded

Let's disassemble the ENTIRE function that calls the file loader.
This function starts somewhere before 0x409D82 and ends after 0x409E51.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Find the function start - scan backward from 0x409D82
print("=== Finding function start before 0x409D82 ===")
for search_off in range(0x9C80, 0x9D82):
    if image[search_off:search_off+2] == b'\x55\x8b':
        has_ret = False
        for check in range(search_off+2, 0x9D82):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            print(f"  Function start at 0x{BASE+search_off:08X}")
            # Show prologue
            for insn in md.disasm(image[search_off:search_off+30], BASE + search_off):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            break

# Also look for ret instructions between 0x9C84 and 0x9D82
print("\n=== RETs between 0x9C84 and 0x9D82 ===")
for off in range(0x9C84, 0x9D82):
    if image[off:off+1] == b'\xc3':
        for insn in md.disasm(image[off:off+1], BASE + off):
            print(f"  RET at 0x{BASE+off:08X}")
    elif image[off:off+3] and image[off] == 0xC2:
        for insn in md.disasm(image[off:off+3], BASE + off):
            if insn.mnemonic in ('ret', 'retn'):
                print(f"  RET {insn.op_str} at 0x{BASE+off:08X}")

# Disassemble the entire function from 0x9C84 to ~0x9E60
# (the file loader starts at 0x9E66)
print("\n\n=== Full function 0x9C84-0x9E60 ===")
code = image[0x9C84:0x9E60]
for insn in md.disasm(code, BASE + 0x9C84):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    highlight = ""
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
                highlight = "  *** GLOBAL ***"
            elif 0x00B50000 <= disp <= 0x00B60000:
                op_str += f"  ; TABLE 0x{disp:08X}"
    if insn.mnemonic == 'call':
        highlight = "  <-- CALL"
    if insn.mnemonic == 'ret':
        highlight = "  <-- RET"
    print(f"    0x{addr:08X}:+0x{off-0x9C84:04X}: {insn.mnemonic:<12s} {op_str}{highlight}")

# Now: also disassemble the post-load processing after the file loader returns
# From 0x409DAF onwards
print("\n\n=== After file loader returns (0x409DAF onwards) ===")
code = image[0x9DAF:0x9E60]
for insn in md.disasm(code, BASE + 0x9DAF):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    highlight = ""
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
                highlight = "  *** GLOBAL ***"
    if insn.mnemonic == 'call':
        highlight = "  <-- CALL"
    if insn.mnemonic == 'ret':
        highlight = "  <-- RET"
    print(f"    0x{addr:08X}:+0x{off-0x9DAF:04X}: {insn.mnemonic:<12s} {op_str}{highlight}")

# What about 0x40A4EE? It's called before the file loader
print("\n\n=== Function 0x40A4EE (called before file loader) ===")
code = image[0xA4EE:0xA4EE+100]
for insn in md.disasm(code, BASE + 0xA4EE):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    if insn.mnemonic == 'call':
        pass  # highlight = "  <-- CALL"
    if insn.mnemonic == 'ret':
        highlight = "  <-- RET"
    print(f"    0x{addr:08X}:+0x{off-0xA4EE:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == 'ret' and off - 0xA4EE > 30:
        break
