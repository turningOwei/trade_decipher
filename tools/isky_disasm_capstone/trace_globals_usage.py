#!/usr/bin/env python3
"""
Trace how 0xC9EF50 (buffer pointer) and 0xC9EF58 (data size) are USED
after being set by the parser at 0x409E66.

Also trace:
- Who reads the float32 data from the file?
- Where does the extraction pipeline get its input data?
- The connection between file loading and the context structure
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# 1. All READs of 0xC9EF50 (buffer pointer set at 0xA3AC)
# ============================================================
print("=== READs of 0xC9EF50 (buffer pointer) ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xA1:  # mov eax, [addr]
        addr = struct.unpack_from('<I', image, off+1)[0]
        if addr == 0xC9EF50:
            va = BASE + off
            print(f"  0x{va:08X}: mov eax, [0xC9EF50]")
    elif image[off:off+2] == b'\x8B\x05':  # mov reg, [addr]
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EF50:
            va = BASE + off
            print(f"  0x{va:08X}: mov reg, [0xC9EF50]")

# ============================================================
# 2. All READs of 0xC9EF58 (data size set at 0xA3D8)
# ============================================================
print("\n=== READs of 0xC9EF58 (data size) ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xA1:
        addr = struct.unpack_from('<I', image, off+1)[0]
        if addr == 0xC9EF58:
            va = BASE + off
            print(f"  0x{va:08X}: mov eax, [0xC9EF58]")
    elif image[off:off+2] == b'\x8B\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EF58:
            va = BASE + off
            print(f"  0x{va:08X}: mov reg, [0xC9EF58]")

# ============================================================
# 3. All READs of 0xC9EF54 (also set at parser)
# ============================================================
print("\n=== READs of 0xC9EF54 ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xA1:
        addr = struct.unpack_from('<I', image, off+1)[0]
        if addr == 0xC9EF54:
            va = BASE + off
            print(f"  0x{va:08X}: mov eax, [0xC9EF54]")
    elif image[off:off+2] == b'\x8B\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EF54:
            va = BASE + off
            print(f"  0x{va:08X}: mov reg, [0xC9EF54]")

# ============================================================
# 4. All READs of 0xC9EF24 (record count)
# ============================================================
print("\n=== READs of 0xC9EF24 (record count) ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xA1:
        addr = struct.unpack_from('<I', image, off+1)[0]
        if addr == 0xC9EF24:
            va = BASE + off
            print(f"  0x{va:08X}: mov eax, [0xC9EF24]")
    elif image[off:off+2] == b'\x8B\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EF24:
            va = BASE + off
            print(f"  0x{va:08X}: mov reg, [0xC9EF24]")

# ============================================================
# 5. All READs of 0xC9EF28 (MIN flag)
# ============================================================
print("\n=== READs of 0xC9EF28 (MIN flag) ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xA1:
        addr = struct.unpack_from('<I', image, off+1)[0]
        if addr == 0xC9EF28:
            va = BASE + off
            print(f"  0x{va:08X}: mov eax, [0xC9EF28]")
    elif image[off:off+2] == b'\x8B\x05':
        addr = struct.unpack_from('<I', image, off+2)[0]
        if addr == 0xC9EF28:
            va = BASE + off
            print(f"  0x{va:08X}: mov reg, [0xC9EF28]")

# ============================================================
# 6. Function 0x4084F5 (bit refill) FULL - previously truncated
# ============================================================
print("\n\n=== Function 0x4084F5 (bit refill) FULL ===\n")
off = 0x84F5
for end in range(off+10, off+300):
    if image[end:end+1] == b'\xc3':
        break
code = image[off:end+1]
for insn in md.disasm(code, BASE + off):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-0x84F5:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x84F5:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 7. The code around 0x408000-0x408100 using direct byte inspection
# ============================================================
print("\n\n=== Direct byte inspection of 0x408000-0x408100 ===\n")
for off in range(0x8000, 0x8100, 16):
    chunk = image[off:off+16]
    hex_str = ' '.join(f'{b:02x}' for b in chunk)
    print(f"  0x4{off:05X}: {hex_str}")
