#!/usr/bin/env python3
"""
Fix: Find function pointer assignments, context setup, and indirect callers.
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
# 1. Search for 0x408177 as immediate value in the binary
# ============================================================
print("=== 0x408177 as immediate value in binary ===\n")
target_bytes = struct.pack('<I', 0x408177)
pos = 0
count = 0
while True:
    idx = image.find(target_bytes, pos)
    if idx == -1:
        break
    va = BASE + idx
    section = "code" if idx < 0x100000 else "data"
    # Disassemble around it
    context = image[max(0,idx-5):idx+8]
    for insn in md.disasm(context, BASE + max(0,idx-5)):
        if abs(insn.address - va) <= 5:
            print(f"  0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}  ({section})")
    pos = idx + 4
    count += 1
print(f"Total: {count}")

# ============================================================
# 2. Function 0x408122 (context setup)
# ============================================================
print("\n\n=== Function 0x408122 (context setup) ===\n")
off = 0x8122
func_end = None
for end in range(off+5, 0x8200):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
if func_end:
    code = image[off:func_end+1]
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
        print(f"    0x{addr:08X}:+0x{rel-0x8122:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("No RET found")

# ============================================================
# 3. Function 0x409BA1 (buffer refill I/O)
# ============================================================
print("\n\n=== Function 0x409BA1 (buffer refill I/O) ===\n")
off = 0x9BA1
func_end = None
for end in range(off+5, 0x9C20):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
if func_end:
    code = image[off:func_end+1]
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
        print(f"    0x{addr:08X}:+0x{rel-0x9BA1:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("No RET found")

# ============================================================
# 4. ALL calls in main processing function 0x4058AD
# ============================================================
print("\n\n=== ALL calls in function 0x4058AD ===\n")
off = 0x58AD
for end in range(off, 0x6000):
    if image[end:end+1] == b'\xc3':
        break
    if image[end:end+1] == b'\xe8':
        rel = struct.unpack_from('<i', image, end+1)[0]
        target_va = end + 5 + rel + BASE
        print(f"  0x{BASE+end:08X}: call 0x{target_va:08X}")
    if image[end:end+2] == b'\xff\x15':
        addr = struct.unpack_from('<I', image, end+2)[0]
        print(f"  0x{BASE+end:08X}: call dword ptr [0x{addr:08X}]")
    if image[end:end+2] in [b'\xff\xd0', b'\xff\xd1', b'\xff\xd2', b'\xff\xd3']:
        reg = {b'\xff\xd0':'eax', b'\xff\xd1':'ecx', b'\xff\xd2':'edx', b'\xff\xd3':'ebx'}[image[end:end+2]]
        print(f"  0x{BASE+end:08X}: call {reg}")

# ============================================================
# 5. Function 0x409AF2 (called by 0x409B44)
# ============================================================
print("\n\n=== Function 0x409AF2 ===\n")
off = 0x9AF2
func_end = None
for end in range(off+5, 0x9BA0):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
if func_end:
    code = image[off:func_end+1]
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
        print(f"    0x{addr:08X}:+0x{rel-0x9AF2:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("No RET found")

# ============================================================
# 6. Search for C7 05 [addr4] [imm4] where imm is in 0x408xxx range
#    Raw byte search for function pointer assignments
# ============================================================
print("\n\n=== Raw search: mov dword ptr [addr], 0x408xxx ===\n")
for off in range(0, 0x400000 - 10):
    if image[off:off+2] == b'\xc7\x05':
        val = struct.unpack_from('<I', image, off+6)[0]
        if 0x00408000 <= val <= 0x0040A000:
            addr = struct.unpack_from('<I', image, off+2)[0]
            va = BASE + off
            print(f"  0x{va:08X}: mov dword ptr [0x{addr:08X}], 0x{val:08X}")

# ============================================================
# 7. Search for mov [addr], 0x408177 specifically
# ============================================================
print("\n\n=== Any reference to 0x408177 at all ===\n")
# Search for 77 81 40 00 anywhere
for off in range(0, len(image) - 4):
    if image[off:off+4] == target_bytes:
        va = BASE + off if off < 0x400000 else off
        # Show 5 bytes before
        before = ' '.join(f'{image[i]:02x}' for i in range(max(0,off-5), off))
        after = ' '.join(f'{image[i]:02x}' for i in range(off+4, min(len(image),off+9)))
        print(f"  Offset 0x{off:06X}: before=[{before}] 408177=[{after}]")
