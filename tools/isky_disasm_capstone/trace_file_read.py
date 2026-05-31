#!/usr/bin/env python3
"""
Trace function 0x406FB2 - this is CALLED when position >= size,
meaning it must READ more data from the file into the buffer.
This is the KEY function for understanding how file data gets loaded.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Find function 0x406FB2
print("=== Function 0x406FB2 (file read / data loader) ===\n")

func_end = None
for i in range(0x6FB2, 0x7100):
    if image[i:i+1] == b'\xc3':
        func_end = i
        break
    if image[i:i+1] == b'\xc2':
        func_end = i
        break

if func_end is None:
    print("No RET found")
else:
    print(f"Function: RVA 0x6FB2 to 0x{func_end:X} (size={func_end-0x6FB2} bytes)\n")
    code = image[0x6FB2:func_end+1]
    for insn in md.disasm(code, BASE + 0x6FB2):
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
            if op.type == X86_OP_IMM and insn.mnemonic == 'push':
                imm = op.value.imm
                imm_rva = imm - BASE
                if 0x600000 <= imm_rva <= 0x660000:
                    s = image[imm_rva:imm_rva+50]
                    if b'\x00' in s:
                        text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
                        highlights.append(f"'{text}'")

        hl = "  *** " + " ".join(highlights) if highlights else ""
        marker = ""
        if insn.mnemonic == 'ret':
            marker = "  <<< RET"
        if insn.mnemonic == 'call':
            marker = "  <<< CALL"
        if insn.mnemonic in ('jmp', 'je', 'jne', 'jl', 'jle', 'jg', 'jge', 'ja', 'jae', 'jb', 'jbe'):
            marker = "  <<< JUMP"

        print(f"    0x{addr:08X}:+0x{rva-0x6FB2:04X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

    # Also find what functions 0x406FB2 CALLS
    print("\n=== External calls from 0x406FB2 ===")
    code = image[0x6FB2:func_end+1]
    for insn in md.disasm(code, BASE + 0x6FB2):
        if insn.mnemonic == 'call':
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    target = op.value.imm
                    print(f"  CALL 0x{target:08X}")
