#!/usr/bin/env python3
"""
Connect the extraction pipeline to the float32 output buffer.

Key questions:
1. Where does the extraction loop write its final results?
2. How do WORD values become float32?
3. What happens after 0x409C0E (post-parse processing)?
4. Where is 0x565400 written to?

Focus on:
- The full extraction loop (0x408200 area) showing record assembly
- Functions that write to global buffers near 0x565400
- The complete function 0x408FA9 (was previously truncated)
- The function at 0x408E18 (alternative MIN handler)
- Where record count 0xC9EF24 connects to the output buffer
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
# 1. Function 0x408FA9 - FULL disassembly with no truncation
# ============================================================
print("=== Function 0x408FA9 (full) ===\n")
off = 0x8FA9
# Find the end by scanning for RET
for end in range(off+10, off+500):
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
            elif 0x00560000 <= disp <= 0x00800000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rel-0x8FA9:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8FA9:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Function 0x408E18 - alternative MIN handler
# ============================================================
print("\n\n=== Function 0x408E18 (full) ===\n")
off = 0x8E18
for end in range(off+10, off+400):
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
        print(f"    0x{addr:08X}:+0x{rel-0x8E18:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8E18:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. The extraction loop at 0x408200 - focus on where records are written
# ============================================================
print("\n\n=== Extraction loop 0x408200 - record write path ===\n")
# Show the full function from prologue to RET
func_start = None
for off in range(0x8200, 0x8000, -1):
    if image[off:off+3] == b'\x55\x8b\xec':
        func_start = off
        break
if func_start is None:
    func_start = 0x8200

# Find the RET
for end in range(0x8388, 0x8500):
    if image[end:end+1] == b'\xc3':
        break

code = image[func_start:end+1]
for insn in md.disasm(code, BASE + func_start):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
            elif 0x00560000 <= disp <= 0x00800000:
                highlights.append(f"D=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Who writes to 0x565400 area? Search for references
# ============================================================
print("\n\n=== References to 0x565400 area ===\n")
# Search for direct references to 0x565400
target = 0x565400
for off in range(0, 0x400000 - 5):
    # Check for mov ... dword ptr [0x5654XX]
    if image[off] == 0xC7:  # mov dword ptr
        # ModR/M = 0x05 (disp32)
        if image[off+1] == 0x05:
            addr = struct.unpack_from('<I', image, off+2)[0]
            if 0x565000 <= addr <= 0x570000:
                rel = struct.unpack_from('<i', image, off+6)[0]
                va = BASE + off
                print(f"  0x{va:08X}: mov dword ptr [0x{addr:08X}], 0x{rel:X}")
    if image[off:off+2] == b'\x89\x05':  # mov dword ptr [addr], reg
        addr = struct.unpack_from('<I', image, off+2)[0]
        if 0x565000 <= addr <= 0x570000:
            va = BASE + off
            print(f"  0x{va:08X}: mov dword ptr [0x{addr:08X}], reg")

# ============================================================
# 5. Function 0x409C0E (post-parse) - FULL
# ============================================================
print("\n\n=== Function 0x409C0E (full) ===\n")
off = 0x9C0E
for end in range(off+10, off+500):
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
        print(f"    0x{addr:08X}:+0x{rel-0x9C0E:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x9C0E:04X}: {insn.mnemonic:<12s} {op_str}{hl}")
