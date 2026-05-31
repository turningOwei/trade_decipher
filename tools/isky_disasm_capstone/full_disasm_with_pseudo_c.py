#!/usr/bin/env python3
"""
Full disassembly of all file-loading related functions with pseudo-C annotations.

Based on prior analysis, these are the key functions:
1. RVA 0x4066E6 - init function (sets globals to 0)
2. RVA 0x406F00-0x407088 - fread function (bug: file_offset never updated)
3. RVA 0x4058AD - main loop (position vs data_size check)
4. RVA 0x4060CF - record parser

Each function is fully disassembled with:
- Global variable name resolution
- Stack frame tracking
- Pseudo-C annotation
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

BINARY_PATH = "f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe"
BASE = 0x400000

with open(BINARY_PATH, "rb") as f:
    binary = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Global variable map (from previous analysis)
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
    0xC9EF50: "MIN_buf_ptr",
    0xC9EF24: "MIN_rec_count",
    0xC9EF28: "MIN_flag",
    0xC9EF1C: "byte_swap_flag",
    0xCA15DC: "err_handler",
}

def resolve_global(op_str):
    """Replace global addresses with names."""
    result = op_str
    for addr, name in sorted(GLOBALS.items(), key=lambda x: -len(hex(x[0]))):
        hex_addr = f"0x{addr:x}"
        if hex_addr in result.lower():
            result = result.replace(hex_addr, name).replace(hex_addr.upper(), name)
            break
    return result

def find_function_start(binary, target_rva, max_scan=300):
    """Scan backwards to find function prologue."""
    for rva in range(target_rva, max(0, target_rva - max_scan), -1):
        if binary[rva:rva+2] in (b'\x55\x8b', b'\x55\x89', b'\x53\x56'):
            return rva
    return target_rva

def disasm_function(binary, rva, max_bytes=500, label=""):
    """Full disassembly of a single function."""
    code = binary[rva:rva + max_bytes]
    instructions = list(md.disasm(code, BASE + rva))

    # Find function end (ret/retn)
    func_end = len(instructions)
    for i, insn in enumerate(instructions):
        if insn.mnemonic in ('ret', 'retn'):
            func_end = i + 1
            break

    print(f"\n{'='*80}")
    print(f"// Function: {label}")
    print(f"// RVA: 0x{rva:06X} - 0x{rva + (instructions[func_end-1].address - (BASE+rva)) + instructions[func_end-1].size:06X}")
    print(f"// Size: {instructions[func_end-1].address - (BASE+rva) + instructions[func_end-1].size} bytes")
    print(f"{'='*80}")

    # Track stack offset for pseudo-C
    stack_delta = 0
    for i, insn in enumerate(instructions[:func_end]):
        ops = resolve_global(insn.op_str)

        # Track stack changes
        if insn.mnemonic == 'sub' and 'esp' in ops.lower():
            try:
                val = int(ops.split(', ')[1].replace('0x',''), 16)
                stack_delta = -val
            except: pass
        elif insn.mnemonic == 'add' and 'esp' in ops.lower():
            try:
                val = int(ops.split(', ')[1].replace('0x',''), 16)
                stack_delta += val
            except: pass

        # Annotate
        comment = ""

        # Check for global variable access
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp in GLOBALS:
                comment = f"  ; {GLOBALS[op.mem.disp]}"

        # Highlight key instructions
        if insn.mnemonic in ('call',):
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    target_rva = op.value.imm - BASE
                    comment += f"  -> calls RVA 0x{target_rva:06X}"

        # Pseudo-C hint for key patterns
        if insn.mnemonic == 'mov' and any(g in ops for g in GLOBALS.values()):
            # mov [global], reg  => global = reg
            comment += "  // SET"
        elif insn.mnemonic == 'add' and any(g in ops for g in GLOBALS.values()):
            comment += "  // ADD"
        elif insn.mnemonic in ('je', 'jne', 'jl', 'jle', 'jg', 'jge', 'ja', 'jb'):
            comment += "  // JUMP"

        print(f"  0x{insn.address:08X}: {insn.mnemonic:<10} {ops:<50}{comment}")

        if i >= func_end - 1:
            break

    # Pseudo-C summary
    print(f"\n  // --- Pseudo-C summary for {label} ---")
    generate_pseudo_c(label, rva)
    print()

def generate_pseudo_c(name, rva):
    """Generate pseudo-C for known functions."""
    if name == "init_file_read":
        print(f"  // void init_file_read() {{")
        print(f"  //     position    = 0;")
        print(f"  //     data_size   = 0;")
        print(f"  //     file_offset = 0;  // <-- initialized but NEVER updated later!")
        print(f"  //     // open file handle")
        print(f"  //     // allocate data_buffer (64KB)")
        print(f"  // }}")
    elif name == "main_loop":
        print(f"  // void main_loop() {{")
        print(f"  //     while (position < data_size) {{")
        print(f"  //         // scan for 0xFF markers in data_buffer")
        print(f"  //         // parse records")
        print(f"  //         position++;")
        print(f"  //     }}")
        print(f"  //     // position >= data_size => call file_read()")
        print(f"  //     file_read();")
        print(f"  // }}")
    elif name == "file_read":
        print(f"  // void file_read() {{")
        print(f"  //     seek_pos = position - file_offset;")
        print(f"  //     fseek(file_handle, seek_pos, SEEK_SET);")
        print(f"  //     bytes_read = fread(data_buffer, 1, 0x10000, file_handle);")
        print(f"  //     data_offset += position;")
        print(f"  //     data_size = bytes_read - 0x20;  // safety margin")
        print(f"  //     position = 0;")
        print(f"  //     // BUG: file_offset += bytes_read;  <-- MISSING!")
        print(f"  // }}")
    elif name == "record_parser":
        print(f"  // void record_parser() {{")
        print(f"  //     // Parse 41-byte records from data_buffer")
        print(f"  //     // Each record: anchor(4) + OHLC(16) + fields(12) + zero(4) + trailer(5)")
        print(f"  //     // Store to MIN_buf_ptr")
        print(f"  // }}")

# ============================================================
# Disassemble each function
# ============================================================

# Find exact function starts
functions = [
    (0x4058AD, "main_loop"),
    (0x4066E6, "init_file_read"),
    (0x4060CF, "record_parser"),
]

# For fread function, scan to find exact start
fread_start = find_function_start(binary, 0x406FB2)
functions.append((fread_start, "file_read"))

for rva, name in functions:
    # Find exact function start
    actual_start = find_function_start(binary, rva)
    if actual_start != rva:
        print(f"  >> {name}: adjusted from 0x{rva:06X} to 0x{actual_start:06X}")
        rva = actual_start

    disasm_function(binary, rva, max_bytes=600, label=name)
