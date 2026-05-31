#!/usr/bin/env python3
"""Trace the date file loading logic. Find what file is opened for date info."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. The file path is constructed at 0xC95208. Find references to 0xC95208.
print("=== References to 0xC95208 (date file path buffer) ===")
target = struct.pack('<I', 0xC95208)
pos = 0
while True:
    idx = image.find(target, pos)
    if idx < 0:
        break
    va = BASE + idx
    context = image[max(0,idx-30):idx+30]
    hex_str = ' '.join(f'{b:02x}' for b in context)
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X}): {hex_str}")
    pos = idx + 1

# 2. Also: disassemble the full date init function starting at 0x5ED129
print("\n\n=== Full date init function (VA 0x5ED0C8 area) ===")
for insn in md.disasm(image[0x1ED0C8:0x1ED200], BASE + 0x1ED0C8):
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
    print(f"    0x{addr:08X}:+0x{off-0x1ED0C8:05X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == "ret" and off - 0x1ED0C8 > 40:
        print(f"    --- RET at +0x{off-0x1ED0C8:X} ---")
        break

# 3. Find all string references near the date format strings
# The %d%02d%02d format at 0xA0B8BE is used to build paths like "PATH/FILE.YYYYMMDD"
# Find what code references these strings
print("\n\n=== Code references to format strings ===")
for fmt_off in [0x60B8BE, 0x60B94C, 0x60B957]:
    fmt_va = BASE + fmt_off
    target = struct.pack('<I', fmt_va)
    pos = 0
    count = 0
    while True:
        idx = image.find(target, pos)
        if idx < 0 or count >= 10:
            break
        va = BASE + idx
        # Show surrounding instructions
        print(f"\n  Reference to format at 0x{fmt_va:08X} found at VA 0x{va:08X} (offset 0x{idx:06X}):")
        for insn in md.disasm(image[max(0,idx-40):idx+60], BASE + max(0,idx-40)):
            iaddr = insn.address
            ioff = iaddr - BASE
            if ioff == idx:
                print(f" --> {ioff:06X}: {insn.mnemonic:<12s} {insn.op_str}")
            elif abs(ioff - idx) < 50:
                print(f"     {ioff:06X}: {insn.mnemonic:<12s} {insn.op_str}")
        count += 1
        pos = idx + 1

# 4. Look for the date file name pattern - search for common date file extensions
print("\n\n=== Searching for date-related file path strings ===")
for needle in [b'.ini', b'.dat', b'.cfg', b'Date', b'date', b'Time', b'time',
               b'20', b'19', b'.day', b'.min', b'.5mn']:
    pos = 0
    count = 0
    while True:
        idx = image.find(needle, pos, 0xB60000)
        if idx < 0 or count >= 5:
            break
        # Check if it looks like a string (null-terminated ASCII)
        end = image.find(b'\x00', idx, idx + 200)
        if end < 0:
            pos = idx + 1
            continue
        s = image[idx:end]
        try:
            decoded = s.decode('ascii')
            if len(decoded) > 3 and any(c.isalpha() for c in decoded):
                print(f"  @0x{idx:06X}: '{decoded}'")
        except:
            pass
        pos = idx + 1
        count += 1

# 5. Also: search for strings in the 0xA0B800-0xA0BA00 range (date format area)
print("\n\n=== Strings near date format area (0xA0B800-0xA0BC00) ===")
off = 0x60B800
while off < 0x60BC00:
    if image[off] != 0 and 32 <= image[off] <= 126:
        end = off
        while end < 0x60BC00 and image[end] != 0 and 32 <= image[end] <= 126:
            end += 1
        s = image[off:end].decode('ascii', errors='replace')
        if len(s) > 2:
            print(f"  @0x{off:06X}: '{s}'")
        off = end
    else:
        off += 1
