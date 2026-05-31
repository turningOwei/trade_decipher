#!/usr/bin/env python3
"""
Trace the actual display/rendering function that formats time strings.

From the previous search, the format string "%d.%d.%d.%d" at 0xA0B974 is referenced at:
- 0x413AB6
- 0x5ED111 (date2.exe loading function)
- 0x5ED197 (date2.exe loading function)

The one at 0x413AB6 is likely in the main display logic, not date2.exe.
Let's disassemble the full function around 0x413AB6.

Also: need to find "%02d:%02d" references at 0xA0B957 and 0xA0B95C.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_func(offset, max_bytes=800, label=""):
    """Disassemble a function, stop at ret."""
    code = image[offset:offset+max_bytes]
    print(f"\n{'='*80}")
    print(f"=== {label} VA 0x{BASE+offset:08X} (offset 0x{offset:06X}) ===")
    print(f"{'='*80}")

    for insn in md.disasm(code, BASE + offset):
        addr = insn.address
        off = addr - BASE
        op_str = insn.op_str

        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    op_str += f"  ; GLOBAL 0x{disp:08X}"
                elif 0x00A00000 <= disp <= 0x00B60000:
                    op_str += f"  ; DATA 0x{disp:08X}"

        mnemonic = insn.mnemonic.ljust(12)
        print(f"    0x{addr:08X}:+0x{off-offset:04X}: {mnemonic} {op_str}")

        if insn.mnemonic == "ret" and off - offset > 80:
            print(f"    --- RET at +0x{off-offset:X} ---")
            return off - offset

# 1. Find the function that contains 0x413AB6
# First, let's find the function start (scan backward for push ebp / push esi etc)
print("=== Finding function start around 0x413AB6 ===")
# Scan backward from 0x13AB6 looking for function prologue
for search_off in range(0x13A00, 0x13AB6):
    # Check for common prologue patterns: push ebp; mov ebp, esp or push esi
    if image[search_off:search_off+2] == b'\x55\x8b':  # push ebp; mov ebp, esp
        # Check if there's no ret between here and 0x13AB6
        has_ret = False
        for check in range(search_off, 0x13AB6):
            if image[check] == 0xC3:  # ret
                has_ret = True
                break
        if not has_ret:
            print(f"  Potential function start at 0x{BASE+search_off:08X} (offset 0x{search_off:06X})")
            # Show first few instructions
            for insn in md.disasm(image[search_off:search_off+30], BASE + search_off):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")

# Also scan for push edi or push ebx
for search_off in range(0x13980, 0x13AB6):
    if image[search_off] == 0x56:  # push esi
        if image[search_off+1] == 0x57:  # push edi
            has_ret = False
            for check in range(search_off, 0x13AB6):
                if image[check] == 0xC3:
                    has_ret = True
                    break
            if not has_ret:
                print(f"  Potential function start (push esi; push edi) at 0x{BASE+search_off:08X}")
                for insn in md.disasm(image[search_off:search_off+30], BASE + search_off):
                    print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
                break

# 2. The area around 0x413A00-0x413B00
disasm_func(0x13A00, 300, "time formatting area 0x413A00")

# 3. Also look for sprintf/sscanf usage near display code
# The program likely uses a function like:
# sprintf(buffer, "%d.%d.%d", year, month, day)
# or
# sprintf(buffer, "%02d:%02d", hour, minute)

# Search for "push 0xa0b957" (reference to %02d:%02d)
print("\n\n=== Searching for 'push 0xA0B957' instruction ===")
# The instruction "push 0xA0B957" is: 68 57 B9 A0 00
target = b'\x68\x57\xb9\xa0\x00'
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    # Show context: 30 bytes before, 30 bytes after
    start = max(0, idx - 30)
    for insn in md.disasm(image[start:idx+60], BASE + start):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# Also search for push 0xA0B95C (second %02d:%02d)
print("\n\n=== Searching for 'push 0xA0B95C' instruction ===")
target = b'\x68\x5c\xb9\xa0\x00'
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    start = max(0, idx - 30)
    for insn in md.disasm(image[start:idx+60], BASE + start):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    pos = idx + 1

# 4. Search for all sprintf references near time format strings
# The pattern is: push format_str; push output_buf; call sprintf
print("\n\n=== Searching for sprintf with time/date formats ===")
# Get address of sprintf import
# Look for CALL [0xA0A9D4] which is the sprintf import (from 0x5ED115)
target = b'\xff\x15\xd4\xa9\xa0\x00'  # call dword ptr [0xA0A9D4]
pos = 0
sprintf_refs = []
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    # Check if a time format string is pushed before this call
    area = image[max(0,idx-50):idx]
    has_time_fmt = False
    for fmt_addr in [0xA0B957, 0xA0B95C, 0xA0B974, 0xA0B8BE]:
        fmt_bytes = struct.pack('<I', fmt_addr)
        if fmt_bytes in area:
            has_time_fmt = True
            break
    if has_time_fmt:
        sprintf_refs.append(idx)
        print(f"  sprintf with time format @offset 0x{idx:06X} (VA 0x{va:08X})")
    pos = idx + 1

# 5. Disassemble the function that contains the sprintf with %02d:%02d
if sprintf_refs:
    print(f"\n\n=== Function containing sprintf with time format ===")
    # Find function start
    ref = sprintf_refs[0]
    for search_off in range(max(0, ref-500), ref):
        if image[search_off:search_off+2] == b'\x55\x8b':
            has_ret = False
            for check in range(search_off, ref):
                if image[check] == 0xC3:
                    has_ret = True
                    break
            if not has_ret:
                print(f"  Function likely starts at 0x{BASE+search_off:08X}")
                disasm_func(search_off, 500, "time format function")
                break
