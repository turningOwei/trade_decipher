#!/usr/bin/env python3
"""
Disassemble key functions from isky_unpacked.exe to understand the actual call flow.

Focus on:
1. How 0x409E66 (parser) is called (indirectly?)
2. How 0x409CE1 (file_loader) is called
3. The full context of each function that references the parser globals
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

# Load the unpacked binary
with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
    data = f.read()

base = 0x400000
md = Cs(CS_ARCH_X86, CS_MODE_32)

def disasm_func(rva, max_bytes=4096):
    """Disassemble a function from the binary."""
    offset = rva  # file offset = RVA since ImageBase = 0x400000
    code = data[offset:offset + max_bytes]
    print(f"\n{'='*70}")
    print(f"Function at RVA 0x{rva:06X}")
    print(f"{'='*70}")

    for insn in md.disasm(code, base + rva):
        # Highlight interesting things
        comment = ""
        if insn.mnemonic == 'call':
            comment = f"  ; calls {insn.op_str}"
        elif insn.mnemonic in ('jmp', 'je', 'jne', 'jg', 'jl', 'jge', 'jle', 'ja', 'jb', 'jae', 'jbe'):
            comment = f"  ; {'branch' if insn.mnemonic.startswith('j') else 'jump'}"
        elif insn.mnemonic == 'ret':
            comment = "  ; <<< RETURN"
        elif '0xc9ef50' in insn.op_str:
            comment = "  ; <<< BUFFER POINTER"
        elif '0xc9ef24' in insn.op_str:
            comment = "  ; <<< RECORD COUNT"
        elif '0xc9ef28' in insn.op_str:
            comment = "  ; <<< MIN FLAG"
        elif '0xc9eb68' in insn.op_str:
            comment = "  ; <<< FREAD BUG: file_offset"
        elif '0xc9eb60' in insn.op_str:
            comment = "  ; <<< position"
        elif '0xc9eb58' in insn.op_str:
            comment = "  ; <<< data buffer"
        print(f"  0x{insn.address:08X}: {insn.mnemonic:<8} {insn.op_str:<35}{comment}")

# Key functions to disassemble
disasm_func(0x409CE1, max_bytes=400)   # file_loader
disasm_func(0x409D30, max_bytes=500)   # file_read_loop
disasm_func(0x409E66, max_bytes=2000)  # parser (MIN.DY2)
disasm_func(0x4058AD, max_bytes=2000)  # main_loop
