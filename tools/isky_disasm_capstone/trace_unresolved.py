#!/usr/bin/env python3
"""
Trace unresolved functions:
1. 0x587730 - string->double converter (expand search range)
2. 0x40624E - called from 0xDAFF handler
3. 0x406294 - called from 0xDAFF handler
Use RET-based function boundary detection to find actual start/end.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_func(start_rva, max_scan=0x2000, label=""):
    """Find function start by scanning backward for prologue, then forward for RET."""
    print(f"\n{'='*60}")
    print(f"=== {label} (RVA 0x{start_rva:X}) ===")
    print(f"{'='*60}\n")

    # Scan backward to find function start
    func_start = None
    for i in range(start_rva, max(0, start_rva - 0x1000), -1):
        if image[i:i+3] == b'\x55\x89\xe5':
            func_start = i
            break
        if image[i:i+4] == b'\x55\x8b\xec':
            func_start = i
            break
        # Also check for push ebp; lea ebp,[esp-N]
        if image[i:i+2] == b'\x55\x8d' and i+3 < len(image):
            func_start = i
            break

    if func_start is None:
        func_start = start_rva
        print(f"  No prologue found, starting at 0x{start_rva:X}\n")
    else:
        print(f"  Function starts at RVA=0x{func_start:X}\n")

    # Find RET
    func_end = None
    for i in range(func_start, min(len(image), func_start + max_scan)):
        if image[i:i+1] == b'\xc3':
            func_end = i
            break
        if image[i:i+1] == b'\xc2':
            func_end = i
            break

    if func_end is None:
        print(f"  No RET found within {max_scan} bytes")
        return

    print(f"  Function ends at RVA=0x{func_end:X} (size={func_end-func_start} bytes)\n")

    code = image[func_start:func_end+1]
    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        rva = addr - BASE
        op_str = insn.op_str
        highlights = []

        # Check for format string pushes
        for op in insn.operands:
            if op.type == X86_OP_IMM and insn.mnemonic == 'push':
                imm = op.value.imm
                imm_rva = imm - BASE
                if 0x600000 <= imm_rva <= 0x660000:
                    s = image[imm_rva:imm_rva+40]
                    if b'\x00' in s:
                        text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
                        highlights.append(f"FMT='{text}'")
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")

        hl = "  *** " + " ".join(highlights) if highlights else ""
        marker = ""
        if insn.mnemonic == 'ret':
            marker = "  <<< RET"
        print(f"    0x{addr:08X}:+0x{rva-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# 1. Function 0x587730 - expand search
disasm_func(0x587730, max_scan=0x3000, label="Function 0x587730 (string->double?)")

# 2. Function 0x40624E
disasm_func(0x624E, max_scan=0x2000, label="Function 0x40624E (0xDAFF sub-record parser)")

# 3. Function 0x406294
disasm_func(0x6294, max_scan=0x2000, label="Function 0x406294 (0xDAFF record field writer)")
