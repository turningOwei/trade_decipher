#!/usr/bin/env python3
"""
Decompile file loading related functions from isky_unpacked.exe using Capstone.

Full disassembly with control flow analysis and C-like pseudo-code generation.
Focus on:
1. 0x406339 - entry point (opens file, allocates buffer, calls main loop)
2. 0x406FB2 - file read function (WHERE THE BUG IS)
3. 0x4058AD - main processing loop (scans for 0xFF markers)
4. 0x409E66 - parser (reads header, field index, sets up data buffer)
5. 0x409CE1 - file loader
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_OP_IMM

with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
    data = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Known global variables
GLOBALS = {
    0xC9EB58: "data_buffer",
    0xC9EB5C: "file_handle",
    0xC9EB60: "position",
    0xC9EB64: "data_size",
    0xC9EB68: "file_offset",
    0xC9EBF0: "data_offset",
    0xC9EBF8: "record_buf",
    0xC9EB78: "error_flag",
    0xC9EB24: "counter",
    0xC9EB84: "type_flag",
    0xC9EAB0: "output_select",
    0xC9EAB8: "record_count",
    0xC9EE10: "counter2",
    0xC9EF50: "MIN_buf_ptr",
    0xC9EF24: "MIN_rec_count",
    0xC9EF28: "MIN_flag",
    0xC9EF54: "MIN_field_idx_count",
    0xC9EF58: "MIN_data_size",
    0xC9EF1C: "byte_swap_flag",
    0xC9EF20: "file_counter",
    0xCA15C8: "parser_var1",
    0xCA15C0: "parser_var2",
    0xCA15CC: "seek_func",
    0xCA15D0: "read_func",
    0xCA15DC: "error_handler",
}

def get_global_name(addr):
    """Get global variable name from address."""
    for g_addr, g_name in GLOBALS.items():
        if addr == g_addr:
            return g_name
    if addr > 0xC00000:
        return f"global_0x{addr:06X}"
    return None

def deasm_with_comments(rva, max_bytes=5000, show_all=False):
    """Disassemble with smart comments for global variable access."""
    offset = rva
    code = data[offset:offset + max_bytes]

    lines = []
    for insn in md.disasm(code, 0x400000 + rva):
        comment = ""

        # Check for global variable access
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                if op.mem.disp in GLOBALS:
                    gname = GLOBALS[op.mem.disp]
                    comment = f"  ; <<< {gname}"
                    break

        # Check for calls to known functions
        if insn.mnemonic == 'call':
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    target = op.value.imm - 0x400000
                    known = {
                        0x406339: "entry_point",
                        0x406FB2: "file_read",
                        0x4058AD: "main_loop",
                        0x409E66: "parser",
                        0x409CE1: "file_loader",
                        0x409D30: "file_read_loop",
                        0x4060CF: "record_parser",
                        0x40A4EE: "magic_check",
                        0x405F34: "daff_processor",
                        0x4059B9: "metadata_parser",
                        0x4058C4: "loop_check",
                        0x406084: "data_processor",
                    }
                    if target in known:
                        comment = f"  ; calls {known[target]}"

        if show_all or comment or insn.mnemonic in ('call', 'ret', 'retn', 'jmp', 'je', 'jne', 'jg', 'jl', 'jge', 'jle', 'ja', 'jb', 'push', 'pop'):
            lines.append(f"  0x{insn.address:08X}: {insn.mnemonic:<10} {insn.op_str:<40}{comment}")
    return lines

# ============================================================
# Function 1: file_read (0x406FB2) - THE BUG IS HERE
# ============================================================
print("=" * 80)
print("FUNCTION: file_read @ 0x406FB2")
print("Purpose: Seek + fread to load next chunk of file data")
print("=" * 80)
print()
for line in deasm_with_comments(0x406FB2, max_bytes=200, show_all=True):
    print(line)

print()
# ============================================================
# Function 2: entry_point (0x406339)
# ============================================================
print("=" * 80)
print("FUNCTION: entry_point @ 0x406339")
print("Purpose: Open file, allocate buffer, initialize globals, call main loop")
print("=" * 80)
print()
for line in deasm_with_comments(0x406339, max_bytes=400, show_all=True):
    print(line)

print()
# ============================================================
# Function 3: parser (0x409E66) - reads MIN.DY2 header
# ============================================================
print("=" * 80)
print("FUNCTION: parser @ 0x409E66")
print("Purpose: Parse DY2 header (version, field count, data offset)")
print("=" * 80)
print()
for line in deasm_with_comments(0x409E66, max_bytes=1800, show_all=True):
    print(line)

print()
# ============================================================
# Function 4: main_loop (0x4058AD) - key processing
# ============================================================
print("=" * 80)
print("FUNCTION: main_loop @ 0x4058AD")
print("Purpose: Scan data for 0xFF markers, dispatch by type")
print("=" * 80)
print()
for line in deasm_with_comments(0x4058AD, max_bytes=1500, show_all=True):
    print(line)
