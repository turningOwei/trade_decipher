#!/usr/bin/env python3
"""
Trace the display/formatting function to find timestamp-to-date conversion.

From previous source code analysis:
- sprintf("%d.%d.%d.%d", ...) at 0xA0B974 - date format
- sprintf("%02d:%02d", ...) at 0xA0B957/5C - time format
- Date bytes stored at [ebp-0x2C99..9C]
- Function area around 0x413A00-0x413B00

Key: find where [ebp-0x2C99..9C] are WRITTEN (not just read by sprintf).
These must be set from the record data somewhere in this function.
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
# 1. Find the function containing 0x413A8F
#    Scan backwards for prologue, looking for large stack allocation
# ============================================================
print("=== Finding function containing 0x413A8F ===\n")

# Search for stack allocation near 0x13A8F
for off in range(0x13A8F, 0x12000, -1):
    if image[off:off+2] == b'\x81\xec':
        stack_size = struct.unpack_from('<I', image, off+2)[0]
        if stack_size >= 0x2C00:  # Large enough to include 0x2C9C
            print(f"Found: sub esp, 0x{stack_size:X} at 0x{BASE+off:08X}")
            # Check if there's a prologue before this
            for pro in range(off, max(off-20, 0), -1):
                if image[pro:pro+3] == b'\x55\x8b\xec':
                    print(f"  Function prologue at 0x{BASE+pro:08X}")
                    break
            break

# Also scan for function prologue directly
print("\nScanning for prologues before 0x413A8F...\n")
prologues = []
for off in range(0x13A8F, 0x12000, -1):
    if image[off:off+3] == b'\x55\x8b\xec':
        prologues.append(off)

print(f"Found {len(prologues)} prologues:")
for p in prologues[-5:]:  # Last 5 before 0x13A8F
    print(f"  0x{BASE+p:08X}")

# ============================================================
# 2. Disassemble from the last prologue before 0x413A8F
# ============================================================
if prologues:
    func_start = prologues[-1]
    print(f"\n=== Disassembling from 0x{BASE+func_start:08X} ===\n")
    print("Only showing instructions with stack writes to [ebp-0x2Cxx] or global refs:\n")

    code = image[func_start:func_start+3000]
    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        rel = addr - BASE
        op_str = insn.op_str
        highlights = []

        # Check for stack writes near 0x2C99-9C
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == 5:  # ebp
                neg = op.mem.disp
                if neg < 0:
                    abs_neg = -neg
                    if 0x2C90 <= abs_neg <= 0x2CB0:
                        highlights.append(f"STK[ebp-0x{abs_neg:X}]")
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
                if 0x00A00000 <= disp <= 0x00B60000:
                    highlights.append(f"D=0x{disp:08X}")

        hl = "  *** " + " ".join(highlights) if highlights else ""
        if insn.mnemonic == 'ret' and rel - func_start > 200:
            print(f"\n    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
            break
        if highlights:
            print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. Also look for writes to 0x2C99-9C by searching for the pattern
#    mov [ebp-N], ... where N is in the 0x2C90-0x2CA0 range
# ============================================================
print("\n\n=== Searching for stack byte writes near 0x2C99-9C ===")
# Pattern: mov [ebp-N], reg/imm where N is near 0x2C99
# The ebp-relative displacement is encoded as a signed 32-bit value
# 0x2C99 = 0xD367 as negative offset (0xFFFFFFFF - 0x2C99 + 1 = 0xFFFFD367)
target_neg = (0xFFFFFFFF - 0x2C9C + 1) & 0xFFFFFFFF  # -0x2C9C

for off in range(0x12000, 0x15000):
    # Look for C7 45 XX ... (mov dword ptr [ebp+disp], imm32)
    # or 88/89 45 XX ... (mov byte/word/dword ptr [ebp+disp], reg)
    if image[off:off+2] == b'\xc7\x45':
        disp_byte = image[off+2]
        if 0xD0 <= disp_byte <= 0xFF:  # Negative offset
            disp_val = disp_byte - 0x100  # Signed
            abs_disp = -disp_val
            if 0x2C90 <= abs_disp <= 0x2CA0:
                imm = struct.unpack_from('<I', image, off+3)[0]
                print(f"  0x{BASE+off:08X}: mov dword ptr [ebp-0x{abs_disp:X}], 0x{imm:X}")

    if image[off:off+2] == b'\x88\x45':
        disp_byte = image[off+2]
        if 0xD0 <= disp_byte <= 0xFF:
            disp_val = disp_byte - 0x100
            abs_disp = -disp_val
            if 0x2C90 <= abs_disp <= 0x2CA0:
                print(f"  0x{BASE+off:08X}: mov byte ptr [ebp-0x{abs_disp:X}], reg")
