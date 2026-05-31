#!/usr/bin/env python3
"""
Find date/time conversion logic from assembly source.

Key facts from disassembly:
1. Field '时间' (time): type=0xA, size=8, count=4
2. The date display uses format "%d.%d.%d.%d" with 4 individual bytes
3. The MIN handler (0x408E3C) extracts 3-bit fields via bit-stream reader
4. There's a function at 0x401736 that checks field type

Strategy: Find ALL code that references:
- The time field type value (0xA = 10)
- Date conversion functions (BCD, time_t, etc.)
- The format string %02d:%02d (time display)
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Find ALL references to format string %02d:%02d at 0xA0B957
print("=== Code referencing %02d:%02d format (0xA0B957) ===")
target = struct.pack('<I', 0xA0B957)
pos = 0
while True:
    idx = image.find(target, pos)
    if idx < 0:
        break
    va = BASE + idx
    # Disassemble the function containing this reference
    # Go back to find function start (look for push ebp or call)
    print(f"\n  Found at offset 0x{idx:06X} (VA 0x{va:08X})")

    # Search backwards for function start
    search_start = max(0, idx - 200)
    func_start = None
    for off in range(idx - 4, search_start, -1):
        # Check for push ebp (55) or call (e8) followed by reasonable function body
        if image[off] == 0x55 and image[off+1] == 0x8B and image[off+2] == 0xEC:
            func_start = off
            break
        # Or check for ret (c3) boundary
        if image[off] == 0xC3:
            if func_start is None or off < func_start:
                pass  # found a ret before, keep searching
            func_start = off + 1  # function starts after ret

    if func_start is None:
        func_start = max(0, idx - 100)

    # Disassemble
    print(f"  Function start estimate: 0x{func_start:06X}")
    for insn in md.disasm(image[func_start:func_start+300], BASE + func_start):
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
        if off == idx:
            print(f" --> {addr:08X}: {insn.mnemonic:<12s} {op_str}")
        elif abs(off - idx) < 200:
            print(f"     {addr:08X}: {insn.mnemonic:<12s} {op_str}")
        if insn.mnemonic == "ret" and off - func_start > 50:
            print(f"     --- RET ---")
            break
    pos = idx + 1

# 2. Search for BCD conversion patterns (common in Chinese stock software)
# BCD: each nibble represents a decimal digit
# e.g., 0x20240428 = 2024-04-28
print("\n\n=== Searching for BCD-related operations ===")
# Look for: and al, 0x0F (extract BCD nibble) or shr al, 4
patterns = [
    (b'\x24\x0F', 'and al, 0x0F'),
    (b'\x80\xE0\x0F', 'and al, 0x0F (alt encoding)'),
    (b'\xC0\xE8\x04', 'shr al, 4'),
    (b'\x0F\xB6', 'movzx'),
]

for pattern, desc in patterns:
    pos = 0
    count = 0
    while True:
        idx = image.find(pattern, pos, 0xC00000)
        if idx < 0:
            break
        # Check if near a date-related operation
        context = image[max(0,idx-50):idx+50]
        # Look for cmp with 10, 12, 24, 60 (time/date limits)
        if b'\x3C\x0A' in context or b'\x3C\x0C' in context or b'\x3C\x18' in context or b'\x3C\x3C' in context:
            va = BASE + idx
            print(f"  {desc} at 0x{idx:06X} (VA 0x{va:08X}) - has time-related cmp nearby")
            count += 1
            if count > 10:
                break
        pos = idx + 1

# 3. Search for functions that convert uint32 to date components
# Look for: cmp with 365 (days in year), 12 (months), 24 (hours), 60 (minutes)
print("\n\n=== Searching for date constant comparisons ===")
# Pattern: cmp reg, immediate_value where immediate is a date constant
for imm_val, name in [(365, 'days/year'), (12, 'months'), (24, 'hours'), (60, 'minutes/seconds'),
                       (31, 'days/month'), (100, 'century'), (1900, 'base year'), (2000, 'Y2K')]:
    # Encode as common cmp patterns
    if imm_val < 128:
        patterns_enc = [
            bytes([0x80, 0xF8, imm_val]),  # cmp al, imm8
            bytes([0x80, 0xF9, imm_val]),  # cmp cl, imm8
        ]
    elif imm_val < 256:
        patterns_enc = [
            bytes([0x80, 0xF8, imm_val]),
            bytes([0x80, 0xF9, imm_val]),
        ]
    else:
        # Encode as 32-bit immediate
        patterns_enc = [
            struct.pack('<BH', 0x81, 0xF8) + struct.pack('<I', imm_val),  # cmp eax, imm32
            struct.pack('<BH', 0x81, 0xF9) + struct.pack('<I', imm_val),  # cmp ecx, imm32
        ]

    for pat in patterns_enc:
        pos = 0
        while True:
            idx = image.find(pat, pos, 0xC00000)
            if idx < 0:
                break
            va = BASE + idx
            # Check if in code section (near other known functions)
            if 0x1000 < idx < 0x600000:
                # Show surrounding code
                print(f"  cmp with {name} ({imm_val}) at 0x{idx:06X} (VA 0x{va:08X})")
                for insn in md.disasm(image[max(0,idx-30):idx+60], BASE + max(0,idx-30)):
                    addr = insn.address
                    off = addr - BASE
                    if abs(off - idx) < 50:
                        marker = " --> " if off == idx else "     "
                        print(f"{marker}{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            pos = idx + 1
            break  # Only show first match per pattern

# 4. Search for the type=0xA (time field) handling
# The function at 0x401736 compares [ecx+0xe] with 0x10
# Let's look for comparisons with 0x0A (10)
print("\n\n=== Searching for type=0xA comparisons ===")
for pattern in [b'\x66\x81\xF9\x0A\x00',  # cmp cx, 0xA
                b'\x66\x83\xF9\x0A',        # cmp cx, 0xA (short)
                b'\x80\xF9\x0A',            # cmp cl, 0xA
                b'\x80\xF8\x0A',            # cmp al, 0xA
                b'\x3C\x0A',                # cmp al, 0xA
                ]:
    pos = 0
    count = 0
    while True:
        idx = image.find(pattern, pos, 0xC00000)
        if idx < 0:
            break
        if 0x1000 < idx < 0x600000:
            va = BASE + idx
            print(f"  cmp with 0xA at 0x{idx:06X} (VA 0x{va:08X})")
            for insn in md.disasm(image[max(0,idx-30):idx+60], BASE + max(0,idx-30)):
                addr = insn.address
                off = addr - BASE
                marker = " --> " if off == idx else "     "
                print(f"{marker}{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            count += 1
            if count >= 5:
                break
        pos = idx + 1
        if count >= 5:
            break

# 5. Look for the %s/%s.%d%02d%02d format at 0xA0B8BE
# This is used to build file paths with dates
print("\n\n=== Code referencing path format 0xA0B8BE ===")
target = struct.pack('<I', 0xA0B8BE)
pos = 0
while True:
    idx = image.find(target, pos)
    if idx < 0:
        break
    va = BASE + idx
    print(f"\n  Found at offset 0x{idx:06X} (VA 0x{va:08X})")
    for insn in md.disasm(image[max(0,idx-60):idx+100], BASE + max(0,idx-60)):
        addr = insn.address
        off = addr - BASE
        marker = " --> " if off == idx else "     "
        print(f"{marker}{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}")
        if insn.mnemonic == "ret" and off > idx:
            print(f"     --- RET ---")
            break
    pos = idx + 1
