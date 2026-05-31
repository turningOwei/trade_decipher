#!/usr/bin/env python3
"""
Complete re-analysis of MIN handler 0x408E3C and its caller context.

From the main extraction loop at 0x408200:
- After dispatch via [eax*4 + 0xB52068], if return value = 1, call 0x408E3C
- 0x408E3C is the MIN handler
- 0x408E18 is the 5MIN handler

Let's trace the full MIN handler code AND the dispatch table at 0xB52068.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Full MIN handler 0x408E3C with ALL details
print("=== MIN HANDLER: Function 0x408E3C (complete, detailed) ===")
code = image[0x8E3C:0x8E3C+200]
for insn in md.disasm(code, BASE + 0x8E3C):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str

    # Annotate ALL memory references
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            if op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    op_str += f"  ; GLOBAL 0x{disp:08X}"
                elif 0x00B50000 <= disp <= 0x00B60000:
                    op_str += f"  ; TABLE 0x{disp:08X}"
                elif 0x00A00000 <= disp <= 0x00B00000:
                    op_str += f"  ; DATA 0x{disp:08X}"
        if op.type == X86_OP_IMM:
            imm = op.imm
            if 0x00C90000 <= imm <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{imm:08X}"

    mnemonic = insn.mnemonic.ljust(12)
    print(f"    0x{addr:08X}:+0x{off-0x8E3C:04X}: {mnemonic} {op_str}")
    if insn.mnemonic == "ret" and off - 0x8E3C > 40:
        print(f"    --- RET at +0x{off-0x8E3C:X} ---")
        break

# 2. Dispatch table at 0xB52068 (used by main extraction loop)
print("\n\n=== Dispatch table at 0xB52068 ===")
for i in range(16):
    off = 0xB52068 + i * 4
    if off < len(image):
        target = struct.unpack_from('<I', image, off)[0]
        va = BASE + off
        target_va = target  # These are absolute VAs
        print(f"  [{i}] VA 0x{va:08X} -> 0x{target_va:08X}")

# 3. The dispatch table at 0xB52068 maps index -> handler
# The code does: call dword ptr [eax*4 + 0xB52068]
# So index 0 -> handler at 0xB52068[0], index 1 -> handler at 0xB52068[1], etc.
# Let's see what's at those addresses - they're pointers to functions
print("\n=== What's at dispatch table targets? ===")
for i in range(16):
    off = 0xB52068 + i * 4
    if off < len(image):
        ptr = struct.unpack_from('<I', image, off)[0]
        # Check if ptr points to valid code
        if 0x00400000 <= ptr <= 0x00E00000:
            file_off = ptr - BASE
            if file_off < len(image):
                # Show first instruction
                for insn in md.disasm(image[file_off:file_off+16], ptr):
                    print(f"  [{i}] -> 0x{ptr:08X}: {insn.mnemonic} {insn.op_str}")
                    break

# 4. Look at what happens after MIN handler returns
# Back in 0x4082E2-0x408320
print("\n\n=== After MIN handler returns (0x4082E2-0x408320) ===")
code = image[0x82E2:0x8340]
for insn in md.disasm(code, BASE + 0x82E2):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0x82E2:04X}: {insn.mnemonic:<12s} {op_str}")

# 5. Now: let's understand the data flow
# The MIN handler reads from the file buffer and stores processed data
# The processed data has a specific format that the display code expects

# Key globals used by MIN handler:
# 0xC9EEA8 - data buffer for bit extraction
# 0xC9EEC8 - another data pointer (set by 0x40A337)
# 0xC9EF24 - field count from field index
# 0xC9EF28 - flag set to 1 after processing

# Let's see what 0xC9EEA8 contains
print("\n=== All references to 0xC9EEA8 ===")
target = struct.pack('<I', 0xC9EEA8)
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    pos = idx + 1

# 6. Look at function 0x4090CA (bit-stream reader) in detail
print("\n\n=== Bit-stream reader 0x4090CA (complete) ===")
code = image[0x90CA:0x90CA+200]
for insn in md.disasm(code, BASE + 0x90CA):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0x90CA:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == "ret" and off - 0x90CA > 40:
        print(f"    --- RET at +0x{off-0x90CA:X} ---")
        break

# 7. And function 0x409A8E (data flush)
print("\n\n=== Data flush 0x409A8E ===")
code = image[0x9A8E:0x9A8E+200]
for insn in md.disasm(code, BASE + 0x9A8E):
    addr = insn.address
    off = addr - BASE
    op_str = insn.op_str
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                op_str += f"  ; GLOBAL 0x{disp:08X}"
    print(f"    0x{addr:08X}:+0x{off-0x9A8E:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == "ret" and off - 0x9A8E > 30:
        print(f"    --- RET ---")
        break
