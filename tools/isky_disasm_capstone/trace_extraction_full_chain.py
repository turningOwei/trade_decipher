#!/usr/bin/env python3
"""
1. Find callers of 0x408177 (main extraction function)
2. Find callers of 0x4084F5 (common helper called by all handlers)
3. Disassemble 0x4084F5
4. Trace 0x409B44 (called by MIN handler)
5. Find the connection from main processing loop (0x4058AD) to extraction pipeline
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
# 1. Find callers of 0x408177
# ============================================================
print("=== Callers of 0x408177 (main extraction function) ===\n")
found = False
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408177:
            found = True
            va = BASE + off
            print(f"CALL to 0x408177 from 0x{va:08X}:")
            for insn in md.disasm(image[max(0,off-150):off+5], BASE + max(0,off-150)):
                addr = insn.address
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")
            print()
if not found:
    print("  No direct callers found — may be called indirectly via function pointer")

# ============================================================
# 2. Find callers of 0x4084F5 (helper function)
# ============================================================
print("\n=== Callers of 0x4084F5 ===\n")
callers_84F5 = []
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x4084F5:
            va = BASE + off
            callers_84F5.append(va)
            print(f"  CALL from 0x{va:08X}")

# ============================================================
# 3. Disassemble 0x4084F5
# ============================================================
print("\n\n=== Function 0x4084F5 (helper) ===\n")
off = 0x84F5
func_end = None
for end in range(off+10, 0x8700):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
if func_end is None:
    # Try further
    for end in range(off+10, 0x8A00):
        if image[end:end+1] == b'\xc3':
            func_end = end
            break
if func_end is None:
    print("No RET found for 0x4084F5")
else:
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
        print(f"    0x{addr:08X}:+0x{rel-0x84F5:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Disassemble 0x409B44 (called by MIN handler)
# ============================================================
print("\n\n=== Function 0x409B44 ===\n")
off = 0x9B44
for end in range(off+10, 0x9D00):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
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
    print(f"    0x{addr:08X}:+0x{rel-0x9B44:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 5. Trace: who calls 0x408644 and 0x40867B (called by handler 0x408451)?
# ============================================================
print("\n\n=== Callers of 0x408644 ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408644:
            va = BASE + off
            print(f"  CALL from 0x{va:08X}")

print("\n=== Callers of 0x40867B ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x40867B:
            va = BASE + off
            print(f"  CALL from 0x{va:08X}")

# ============================================================
# 6. Search for what 0x969D01 at 0x408104 is (call inside 0x40808F)
# ============================================================
print("\n\n=== What is 0x969D01? ===")
off_969d01 = 0x969D01 - BASE
if 0 <= off_969d01 < len(image):
    print(f"  Bytes at 0x969D01: {' '.join(f'{image[off_969d01+i]:02x}' for i in range(8))}")
    # Disassemble
    code = image[off_969d01:off_969d01+50]
    for insn in md.disasm(code, 0x969D01):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
else:
    print("  0x969D01 is outside the image — likely a function pointer resolved at runtime")

# ============================================================
# 7. In the main processing function (0x4058AD), find ALL calls
#    that might reach the extraction pipeline
# ============================================================
print("\n\n=== ALL calls within 0x4058AD-0x405DFD ===\n")
off = 0x58AD
for end in range(off, 0x5F00):
    if image[end:end+1] == b'\xc3':
        break
    if image[end:end+1] == b'\xe8':
        rel = struct.unpack_from('<i', image, end+1)[0]
        target_va = end + 5 + rel + BASE
        print(f"  0x{BASE+end:08X}: call 0x{target_va:08X}")

# ============================================================
# 8. Search for writes to globals near the extraction pipeline area
#    specifically what sets up [esi+0x7c] (the jump table index)
# ============================================================
print("\n\n=== Writes to context offset [esi+0x7c] in extraction pipeline ===\n")
# In 0x408177, [esi+0x7c] is read at 0x4081D3 and 0x4082B0
# Where is it written?
# Search within 0x408000-0x409000 for mov dword ptr [esi + 0x7c]
for off in range(0x8000, 0x9000):
    # 89 76 7C = mov [esi+0x7c], esi (not likely)
    # C7 46 7C = mov dword ptr [esi+0x7c], imm32
    if image[off:off+3] == b'\xc7\x46\x7c':
        val = struct.unpack_from('<I', image, off+3)[0]
        print(f"  0x{BASE+off:08X}: mov dword ptr [esi+0x7c], 0x{val:08X}")
    # 89 xx 7C = mov [esi+0x7c], reg
    if image[off:off+1] == b'\x89' and off+3 < 0x9000:
        modrm = image[off+1]
        if modrm == 0x76:  # [esi+disp8]
            disp = image[off+2]
            if disp == 0x7C:
                print(f"  0x{BASE+off:08X}: mov dword ptr [esi+0x7c], reg")
