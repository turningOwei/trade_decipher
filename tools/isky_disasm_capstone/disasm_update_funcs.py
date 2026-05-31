#!/usr/bin/env python3
"""
Disassemble the functions around the data_size write points.

Key locations found:
- RVA 0x006443-0x006449: mov [0xC9EB60], esi; mov [0xC9EB64], esi
- RVA 0x0066EE-0x0066F4: mov [0xC9EB60], edi; mov [0xC9EB64], edi
- RVA 0x007030-0x00704E: mov ecx, [0xC9EB60]; mov [0xC9EB64], ecx

These are the places where position and size are updated after file read.
The bug is that file_offset [0xC9EB68] is never updated.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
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
    0xC9EBF8: "record_buf",
    0xC9EB78: "error_flag",
    0xC9EB24: "counter",
    0xC9EF50: "MIN_buf_ptr",
    0xC9EF24: "MIN_rec_count",
    0xC9EF28: "MIN_flag",
    0xC9EF1C: "byte_swap_flag",
}

def gname(addr):
    return GLOBALS.get(addr, f"0x{addr:06X}")

def disasm_range(rva, max_bytes=200):
    """Disassemble with global variable name resolution."""
    code = binary[rva:rva + max_bytes]
    results = []
    for insn in md.disasm(code, 0x400000 + rva):
        # Replace global addresses with names
        display = insn.op_str
        for addr, name in GLOBALS.items():
            hex_addr = f"{addr:x}"
            if hex_addr in display.lower():
                display = display.replace(f"0x{hex_addr}", name).replace(hex_addr, name)
                break
        results.append((insn.address, insn.mnemonic, display))
    return results

# ============================================================
# Function 1: Around RVA 0x6443 (position/size reset)
# ============================================================
print("=" * 80)
print("Location 1: RVA 0x006430-0x006470 (position/size update)")
print("=" * 80)
for addr, mnem, ops in disasm_range(0x006430, 80):
    highlight = ""
    for name in ["position", "data_size", "file_offset", "data_buffer"]:
        if name in ops.lower():
            highlight = f"  <<< {name}"
    print(f"  0x{addr:08X}: {mnem:<10} {ops:<40}{highlight}")

print()
# ============================================================
# Function 2: Around RVA 0x66E0
# ============================================================
print("=" * 80)
print("Location 2: RVA 0x0066E0-0x006710 (position/size update)")
print("=" * 80)
for addr, mnem, ops in disasm_range(0x0066E0, 80):
    highlight = ""
    for name in ["position", "data_size", "file_offset", "data_buffer"]:
        if name in ops.lower():
            highlight = f"  <<< {name}"
    print(f"  0x{addr:08X}: {mnem:<10} {ops:<40}{highlight}")

print()
# ============================================================
# Function 3: Around RVA 0x7020 (the fread function)
# ============================================================
print("=" * 80)
print("Location 3: RVA 0x007010-0x007060 (fread result handling)")
print("=" * 80)
for addr, mnem, ops in disasm_range(0x007010, 96):
    highlight = ""
    for name in ["position", "data_size", "file_offset", "data_buffer"]:
        if name in ops.lower():
            highlight = f"  <<< {name}"
    print(f"  0x{addr:08X}: {mnem:<10} {ops:<40}{highlight}")

print()
# ============================================================
# Identify the function boundaries
# ============================================================
# Let's find the function start by looking for the prologue (push ebp; mov ebp, esp)
# near RVA 0x6400

print("=" * 80)
print("Finding function starts near the update locations")
print("=" * 80)

# Scan backwards from 0x6443 to find function start
for rva in range(0x6443, 0x6300, -1):
    if binary[rva:rva+2] == b'\x55\x8b':  # push ebp; mov ebp, esp
        # Disassemble from here
        print(f"\nPotential function start at RVA 0x{rva:06X}:")
        for addr, mnem, ops in disasm_range(rva, 300):
            highlight = ""
            for name in ["position", "data_size", "file_offset", "data_buffer",
                         "data_offset", "record_buf", "error_flag"]:
                if name in ops.lower():
                    highlight = f"  <<< {name}"
            if addr > 0x400000 + rva + 290:
                break
            if highlight or mnem in ('push', 'pop', 'call', 'ret', 'retn', 'jmp', 'je', 'jne'):
                print(f"  0x{addr:08X}: {mnem:<10} {ops:<40}{highlight}")
        break

# Same for the function near 0x66E0
print()
for rva in range(0x66EE, 0x6600, -1):
    if binary[rva:rva+2] == b'\x55\x8b':
        print(f"Potential function start at RVA 0x{rva:06X}:")
        for addr, mnem, ops in disasm_range(rva, 200):
            highlight = ""
            for name in ["position", "data_size", "file_offset", "data_buffer",
                         "data_offset", "record_buf", "error_flag"]:
                if name in ops.lower():
                    highlight = f"  <<< {name}"
            if addr > 0x400000 + rva + 190:
                break
            if highlight or mnem in ('push', 'pop', 'call', 'ret', 'retn', 'jmp', 'je', 'jne'):
                print(f"  0x{addr:08X}: {mnem:<10} {ops:<40}{highlight}")
        break
