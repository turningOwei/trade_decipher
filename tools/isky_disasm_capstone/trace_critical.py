#!/usr/bin/env python3
"""Disassemble the critical data loading and processing functions."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_func_with_calls(image, offset, max_bytes=600):
    """Disassemble with special highlighting of calls and memory references."""
    code = image[offset:offset+max_bytes]
    func_base = BASE + offset

    for insn in md.disasm(code, func_base):
        parts = []
        line = f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}"

        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    line += f"  ; GLOBAL 0x{disp:08X}"
                    parts.append(f"GLOBAL@0x{disp:08X}")
            if op.type == X86_OP_IMM:
                imm = op.imm
                if 0x00C90000 <= imm <= 0x00CB0000:
                    line += f"  ; GLOBAL 0x{imm:08X}"
                    parts.append(f"GLOBAL@0x{imm:08X}")

        if insn.mnemonic == "call":
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    line += f"  ; CALL -> 0x{op.imm:08X}"

        if insn.mnemonic == "ret":
            if insn.address - func_base > 30:
                print(line)
                print(f"    --- RET at +0x{insn.address - func_base:X} ---")
                return
        print(line)

# Function 0x4090CA - called by MIN handler to read data
print("=== Function 0x4090CA (data read) ===")
disasm_func_with_calls(image, 0x90CA, 600)

# Function 0x409A8E - called after reading
print("\n=== Function 0x409A8E (data post-process) ===")
disasm_func_with_calls(image, 0x9A8E, 400)

# Function 0x401736 - called by type dispatcher
print("\n=== Function 0x401736 (type processing) ===")
disasm_func_with_calls(image, 0x1736, 400)

# Function 0x409B44 - called by 5MIN handler
print("\n=== Function 0x409B44 (5MIN specific) ===")
disasm_func_with_calls(image, 0x9B44, 400)

# Look at 0x00AB25D4 - the lookup table used in 0x40A63C
# This tells us the data size per field type
print("\n=== Lookup table at 0xAB25D4 (data size per field index) ===")
table_offset = 0xAB25D4 - BASE
if table_offset < len(image):
    for i in range(20):
        val = image[table_offset + i]
        print(f"  [0xAB25D4 + {i}] = {val} (0x{val:02X})")

# Also: look at the type dispatcher function at 0x4015E8 fully
print("\n=== Type dispatcher 0x4015E8 (complete) ===")
disasm_func_with_calls(image, 0x15E8, 200)
