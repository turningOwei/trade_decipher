#!/usr/bin/env python3
"""
Full disassembly of the file read function (0x406FB2 region).

The bug location is clear:
At 0x40702B-0x407036:
  mov eax, [file_offset]    ; file_offset is STILL 0!
  mov ecx, [position]
  mov [data_size], eax      ; data_size = file_offset = 0 ← BUG!
  add [data_offset], ecx

file_offset [0xC9EB68] was initialized to 0 at 0x40644F and NEVER updated.
After fread, it should be incremented by bytes_read.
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
    0xCA15DC: "err_handler",
}

def gname(ops):
    """Replace global addresses with names in operand string."""
    result = ops
    for addr, name in sorted(GLOBALS.items(), key=lambda x: -len(str(hex(x[0])))):
        hex_addr = f"0x{addr:x}"
        if hex_addr in result.lower():
            result = result.replace(hex_addr, name).replace(hex_addr.upper(), name)
            break
    return result

def disasm_with_names(rva, max_bytes=500):
    """Disassemble with global variable names."""
    code = binary[rva:rva + max_bytes]
    results = []
    for insn in md.disasm(code, 0x400000 + rva):
        ops = gname(insn.op_str)
        results.append((insn.address, insn.mnemonic, ops))
    return results

# ============================================================
# Full disassembly of the fread function
# ============================================================

# Find function start by scanning backwards from 0x406FB2
print("=" * 80)
print("Searching for fread function start (scanning backwards from 0x406FB2)")
print("=" * 80)

# First, let's find the actual function
# Scan for function prologue patterns
for rva in range(0x406F00, 0x406FB2):
    if binary[rva:rva+2] == b'\x55\x8b':
        print(f"\nFunction prologue at RVA 0x{rva:06X}")
        lines = disasm_with_names(rva, 400)
        for addr, mnem, ops in lines:
            highlight = ""
            for name in ["position", "data_size", "file_offset", "data_buffer",
                         "data_offset", "record_buf", "error_flag", "file_handle",
                         "counter", "err_handler"]:
                if name in ops.lower():
                    highlight = f"  <<< {name}"
            print(f"  0x{addr:08X}: {mnem:<10} {ops:<45}{highlight}")
            if mnem in ('ret', 'retn'):
                break
        break
else:
    print("No function prologue found, disassembling from 0x406F00:")
    lines = disasm_with_names(0x406F00, 400)
    for addr, mnem, ops in lines:
        highlight = ""
        for name in ["position", "data_size", "file_offset", "data_buffer",
                     "data_offset", "record_buf", "error_flag", "file_handle",
                     "counter", "err_handler"]:
            if name in ops.lower():
                highlight = f"  <<< {name}"
        print(f"  0x{addr:08X}: {mnem:<10} {ops:<45}{highlight}")

# ============================================================
# Now let's also look at the function near 0x4066E6
# which seems to be the one that calls the fread function
# ============================================================

print(f"\n{'='*80}")
print("Function at 0x4066E6 (calls fread + sets globals)")
print(f"{'='*80}")
lines = disasm_with_names(0x4066E6, 300)
for addr, mnem, ops in lines:
    highlight = ""
    for name in ["position", "data_size", "file_offset", "data_buffer",
                 "data_offset", "record_buf", "error_flag", "file_handle",
                 "counter", "err_handler"]:
        if name in ops.lower():
            highlight = f"  <<< {name}"
    if highlight or mnem in ('push', 'pop', 'call', 'ret', 'retn', 'jmp', 'je', 'jne', 'mov'):
        print(f"  0x{addr:08X}: {mnem:<10} {ops:<45}{highlight}")

# ============================================================
# Let's also see what calls this function
# ============================================================

print(f"\n{'='*80}")
print("What calls the fread function?")
print(f"{'='*80}")

# Search for calls to the fread function
# The fread function appears to be around 0x406FB2 (or the one at 0x406F00)
# Let's find what calls it

# First identify the exact function address
fread_func = None
for rva in range(0x406F00, 0x406FB2):
    if binary[rva:rva+2] == b'\x55\x8b':
        fread_func = rva
        break

if fread_func is None:
    # Try the one that accesses our globals
    fread_func = 0x406FB2  # fallback

print(f"Read function appears to start at RVA 0x{fread_func:06X}")

# Search for calls to this function
target_addr = 0x400000 + fread_func
target_bytes = struct.pack('<I', target_addr)

# E8 xx xx xx xx = CALL rel32
e8 = bytes([0xE8])
pos = 0
calls_found = 0
while True:
    idx = binary.find(e8, pos)
    if idx == -1:
        break
    if idx + 5 <= len(binary):
        rel = struct.unpack_from('<i', binary, idx + 1)[0]
        call_target = idx + 5 + rel
        if call_target == target_addr:
            caller_rva = idx
            print(f"  CALL at RVA 0x{caller_rva:06X} -> 0x40{fread_func:06X}")
            calls_found += 1
            if calls_found > 20:
                break
    pos = idx + 1

if calls_found == 0:
    print("  No direct calls found. Function may be called indirectly via vtable/function pointer.")
