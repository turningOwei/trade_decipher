#!/usr/bin/env python3
"""
Disassemble the fread-like function at 0x406FB2 and the entry point at 0x406339.
These are critical for understanding the file reading flow.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
    data = f.read()

base = 0x400000
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_func(rva, max_bytes=2048):
    offset = rva
    code = data[offset:offset + max_bytes]
    print(f"\n{'='*70}")
    print(f"Function at RVA 0x{rva:06X}")
    print(f"{'='*70}")

    for insn in md.disasm(code, base + rva):
        comment = ""
        if insn.mnemonic == 'call':
            comment = f"  ; CALL"
        elif insn.mnemonic == 'ret':
            comment = "  ; <<< RETURN"
        elif insn.mnemonic.startswith('ret'):
            comment = "  ; <<< RETURN"
        elif insn.mnemonic in ('je','jne','jg','jl','jge','jle','ja','jb','jae','jbe','jz','jnz'):
            comment = f"  ; branch"
        elif insn.mnemonic == 'jmp':
            comment = "  ; jump"

        # Check if operand references known globals
        op_str = insn.op_str
        for addr, name in [
            (0xc9eb68, "file_offset"),
            (0xc9eb60, "position"),
            (0xc9eb64, "data_size"),
            (0xc9eb58, "data_buffer"),
            (0xc9eb5c, "file_handle"),
            (0xc9ebf8, "record_buf"),
            (0xc9ebf0, "data_offset"),
            (0xc9ef50, "MIN_buffer_ptr"),
            (0xc9ef24, "MIN_rec_count"),
            (0xc9ef28, "MIN_flag"),
            (0xc9ef1c, "byte_swap_flag"),
        ]:
            hex_addr = f"{addr:x}"
            if hex_addr in op_str.lower():
                comment += f"  <<< {name}"

        print(f"  0x{insn.address:08X}: {insn.mnemonic:<8} {op_str:<40}{comment}")

disasm_func(0x406FB2, max_bytes=300)
disasm_func(0x406339, max_bytes=500)
disasm_func(0x4060CF, max_bytes=500)  # record parser
