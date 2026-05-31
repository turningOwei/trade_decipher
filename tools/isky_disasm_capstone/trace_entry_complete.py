#!/usr/bin/env python3
"""
PRECISELY trace entry point from 0x406339 to understand:
1. How file data is read into buffer [0xC9EB58]
2. What data the main loop actually processes
3. Where the 0xFF marker scanning starts
NO assumptions - follow code exactly.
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
# 1. Entry point: 0x406339 to end of function
# ============================================================
print("=" * 70)
print("ENTRY POINT (0x406339 to 0x406490)")
print("=" * 70)

# Find function end
func_end = None
for i in range(0x6490, 0x6600):
    if image[i:i+1] == b'\xc3':
        func_end = i
        break
    if image[i:i+1] == b'\xc2':
        func_end = i
        break

if func_end is None:
    func_end = 0x6490

code = image[0x6339:func_end+1]
for insn in md.disasm(code, BASE + 0x6339):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    highlights = []

    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
        if op.type == X86_OP_IMM and insn.mnemonic == 'call':
            target = op.value.imm
            highlights.append(f"CALL_0x{target:08X}")

    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    if insn.mnemonic == 'call':
        marker = "  <<< CALL"

    print(f"    0x{addr:08X}:+0x{rva-0x6339:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# 2. Find where file is READ (search for fread/ReadFile calls)
# The entry point calls:
# - 0x407B11: file open
# - 0x9650A0: memory alloc
# - 0x404D9E: init
# - 0x969D06: alloc 0x10000
# - 0x4058AD: main processing
#
# Let's check 0x404D9E (the init function between alloc and main)
# ============================================================
print("\n" + "=" * 70)
print("INIT FUNCTION 0x404D9E (called between alloc and main loop)")
print("=" * 70)

# Find function boundary
for i in range(0x4D9E, 0x5000):
    if image[i:i+1] == b'\xc3':
        func_end_4d9e = i
        break

code = image[0x4D9E:func_end_4d9e+1]
for insn in md.disasm(code, BASE + 0x4D9E):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    highlights = []

    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
        if op.type == X86_OP_IMM and insn.mnemonic == 'call':
            target = op.value.imm
            highlights.append(f"CALL_0x{target:08X}")

    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    if insn.mnemonic == 'call':
        marker = "  <<< CALL"

    print(f"    0x{addr:08X}:+0x{rva-0x4D9E:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# 3. Function 0x407B11 (file open - called at entry)
# ============================================================
print("\n" + "=" * 70)
print("FILE OPEN FUNCTION 0x407B11")
print("=" * 70)

for i in range(0x7B11, 0x7C00):
    if image[i:i+1] == b'\xc3':
        func_end_7b11 = i
        break

code = image[0x7B11:func_end_7b11+1]
for insn in md.disasm(code, BASE + 0x7B11):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    highlights = []

    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
        if op.type == X86_OP_IMM and insn.mnemonic == 'push':
            imm = op.value.imm
            imm_rva = imm - BASE
            if 0x600000 <= imm_rva <= 0x660000:
                s = image[imm_rva:imm_rva+50]
                if b'\x00' in s:
                    text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
                    highlights.append(f"'{text}'")
        if op.type == X86_OP_IMM and insn.mnemonic == 'call':
            target = op.value.imm
            highlights.append(f"CALL_0x{target:08X}")

    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    if insn.mnemonic == 'call':
        marker = "  <<< CALL"

    print(f"    0x{addr:08X}:+0x{rva-0x7B11:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# 4. Find ALL calls to fread/ReadFile in the binary
# Search for common patterns:
# - CRT: call _fread, call fread
# - WinAPI: call ReadFile, call CreateFileA
# ============================================================
print("\n" + "=" * 70)
print("Searching for file I/O API calls in the binary")
print("=" * 70)

# Check for any strings related to file I/O
for off in range(0x600000, 0x660000):
    s = image[off:off+50]
    if b'\x00' in s:
        text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
        if any(kw in text.lower() for kw in ['fread', 'fopen', 'readfile', 'createfile', 'fseek', 'dy2', 'min']):
            # Find xrefs to this string
            for xref_off in range(0, 0x400000):
                if image[xref_off:xref_off+1] == b'\x68':  # push imm
                    imm = struct.unpack_from('<I', image, xref_off+1)[0]
                    if imm == BASE + off:
                        va = BASE + xref_off
                        # Show surrounding calls
                        for insn in md.disasm(image[max(0,xref_off-20):xref_off+30], BASE + max(0,xref_off-20)):
                            if insn.address >= va - 15:
                                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
                        print(f"      ↑ pushes string: '{text}'")
                        print()
