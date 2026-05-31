#!/usr/bin/env python3
"""
Detailed disassembly of the fread function at RVA 0x6FB2 (VA 0x406FB2).
With full annotation of every instruction.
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

GLOBALS = {
    0xC9EB58: "data_buffer",
    0xC9EB5C: "file_handle",
    0xC9EB60: "position",
    0xC9EB64: "data_size",
    0xC9EB68: "file_offset",
    0xC9EBF0: "data_offset",
    0xC9EB78: "error_flag",
    0xC9EB24: "counter",
    0xCA15DC: "err_handler",
    0xC9EAA8: "fread_fn_ptr",
    0xC9EB88: "fseek_fn_ptr",
    0xC9EF50: "MIN_buf_ptr",
    0xC9EB48: "img_width",
    0xC9EB4C: "img_height",
    0xC9EB50: "img_channels",
    0xA0A5DC: "error_callback_ptr",
}

def resolve_global(op_str):
    result = op_str
    for addr, name in sorted(GLOBALS.items(), key=lambda x: -len(hex(x[0]))):
        hex_addr = f"0x{addr:x}"
        if hex_addr in result.lower():
            result = result.replace(hex_addr, name).replace(hex_addr.upper(), name)
            break
    return result

def get_global_access(insn):
    """Return (address, name) if a global is accessed."""
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp in GLOBALS:
            return (op.mem.disp, GLOBALS[op.mem.disp])
    return None

print("=" * 100)
print("DETAILED DISASSEMBLY: file_read function (RVA 0x6FB2-0x70A8)")
print("=" * 100)

rva = 0x6FB2
code = binary[rva:rva + 260]
instructions = list(md.disasm(code, BASE + rva))

for i, insn in enumerate(instructions):
    ops = resolve_global(insn.op_str)
    g = get_global_access(insn)

    annotation = ""
    if g:
        annotation = f"  <<< {g[1]}"

    # Key function calls
    if insn.mnemonic == 'call':
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                target = op.value.imm - BASE
                annotation += f"  -> CALL RVA 0x{target:06X}"
            elif op.type == X86_OP_MEM:
                annotation += f"  -> CALL [reg + {op.mem.disp:#x}] (VTABLE CALL)"

    # Conditional jumps
    if insn.mnemonic.startswith('j'):
        annotation += f"  -> JMP"

    # RET
    if insn.mnemonic in ('ret', 'retn'):
        annotation += "  <- RETURN"

    print(f"  {i:3d} 0x{insn.address:08X}: {insn.mnemonic:<12} {ops:<55}{annotation}")

print()
print("=" * 100)
print("PSEUDO-C INTERPRETATION (based on Ghidra + Capstone):")
print("=" * 100)
print("""
void file_read(void) {
    // Line ~506: fseek(file_handle, position - file_offset, SEEK_SET(0), whence=1)
    //   Note: the 4th arg (1) might be different calling convention
    (*fseek_fn_ptr)(file_handle, position - file_offset, 0, 1);

    // Line ~507: fread(file_handle, data_buffer, 0x10000, &file_offset, 0)
    //   NOTE: file_offset is used as the OUTPUT parameter (bytes_read pointer)!
    //   This is the key: fread writes the bytes_read count INTO file_offset.
    //   Then file_offset serves dual purpose: both the offset tracker AND fread's output buffer.
    iVar2 = (*fread_fn_ptr)(file_handle, data_buffer, 0x10000, &file_offset, 0);

    if (iVar2 == 0) {
        (*error_callback)(0xFFFFFF98, 0, 0, 0);  // Error handling
    }

    // Critical check: if bytes_read == 0 AND no error handler...
    if ((file_offset == 0) && (err_handler == 0)) {
        if (counter > 0) {
            error_flag = 0xFFFFFF9B;  // -101 = EOF/error
            return;
        }
        (*error_callback)(0xFFFFFF9B, 0, 0, 0);
    }

    // === THIS IS WHERE THE BUG MIGHT BE ===
    // Line ~519: data_offset += position;
    data_offset = data_offset + position;

    // Line ~520-522: data_size = file_offset (bytes_read), with -0x20 safety margin
    data_size = file_offset;
    if (file_offset - 0x20 > 0) {
        data_size = file_offset - 0x20;
    }

    // Line ~524: position = 0 (reset for new buffer)
    position = 0;

    // BUG ANALYSIS:
    // =============
    // After fread, file_offset holds the BYTES_READ count (from fread's output param).
    // Then it's used as data_size (the available data amount).
    // BUT: file_offset is supposed to track the CUMULATIVE file position.
    // Since it gets overwritten by fread's output, the cumulative offset is LOST.
    //
    // Next time fseek runs: seek = position - file_offset = 0 - bytes_read = NEGATIVE
    // This could cause fseek to seek backwards or to invalid positions.
    //
    // HOWEVER: looking more carefully at line 506:
    //   fseek(file_handle, position - file_offset, ...)
    // On first call: position=0, file_offset=0 -> seek(0)  (OK)
    // After fread:   file_offset = bytes_read (e.g., 65536)
    // Second call:   position=0, file_offset=65536 -> seek(-65536)  (WRONG!)
    //
    // THE FIX: After fread saves bytes_read to file_offset, we need to
    // accumulate it to track the total file position. The current code
    // overwrites the cumulative offset with just the latest read count.
}
""")
