#!/usr/bin/env python3
"""
Trace the display function to find where the 4 date bytes are initialized.

Key findings so far:
- Display function at 0x413A00 area uses sprintf("%d.%d.%d.%d", ...) at 0xA0B974
- Date bytes stored at [ebp-0x2C99], [ebp-0x2C9A], [ebp-0x2C9B], [ebp-0x2C9C]
- date2.exe read logic at 0x5ED0D0: if exists, reads 4 bytes; otherwise skips
- When date2.exe doesn't exist, fallback uses divps/divsd floating point math

The critical question: where do the date bytes come from when date2.exe doesn't exist?
They must be initialized from the file data itself or from globals set during loading.

Let's trace the function that contains the date display code more carefully.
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
# 1. Find the function boundary containing 0x413A8F (date display sprintf)
# ============================================================
print("=== Finding function boundary around 0x413A8F ===")

# Scan backwards from 0x413A8F for function prologue
func_start = None
for off in range(0x13A8F, 0x13000, -1):
    if image[off:off+3] == b'\x55\x8b\xec':
        # Check if there's a RET between here and 0x413A8F
        has_ret_between = False
        for r in range(off+3, 0x13A8F):
            if image[r:r+1] == b'\xc3':
                has_ret_between = True
                break
        if not has_ret_between:
            func_start = off
            print(f"Function starts at: 0x{BASE+off:08X}")
            break

if func_start is None:
    # Try finding the function by looking for large stack allocations
    print("No standard prologue found, scanning for stack frame setup...")
    for off in range(0x13A8F, 0x13000, -1):
        if image[off:off+2] == b'\x81\xec':
            stack_size = struct.unpack_from('<I', image, off+2)[0]
            if stack_size > 0x2000:  # Large stack frame like 0x2C9C
                func_start = off
                print(f"Found large stack alloc at 0x{BASE+off:08X}: sub esp, 0x{stack_size:X}")
                break

# ============================================================
# 2. Now disassemble the function from its start, looking for writes to
#    [ebp-0x2C99..9C] area — these are the date bytes
# ============================================================
if func_start:
    print(f"\n=== Disassembling function from 0x{BASE+func_start:08X} ===")
    print("Looking for writes to date byte locations...\n")

    code = image[func_start:func_start+5000]
    date_writes_found = []

    for insn in md.disasm(code, BASE + func_start):
        addr = insn.address
        rel = addr - BASE
        op_str = insn.op_str

        # Highlight global references
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"GLOBAL 0x{disp:08X}")
                if 0x00A00000 <= disp <= 0x00B60000:
                    highlights.append(f"DATA 0x{disp:08X}")

            # Check for writes to [ebp-0x2C99..9C]
            if op.type == X86_OP_MEM and op.mem.base == 5:  # ebp = reg 5
                neg_disp = op.mem.disp
                if neg_disp < 0:
                    abs_disp = -neg_disp
                    if 0x2C90 <= abs_disp <= 0x2CA0:
                        highlights.append(f"DATE BYTE [ebp-0x{abs_disp:X}]")
                        date_writes_found.append((addr, insn))

        highlight_str = "  *** " + " ".join(highlights) if highlights else ""

        # Print only interesting instructions near date writes or globals
        if highlights or insn.mnemonic in ('call', 'ret', 'jmp'):
            pass

        if insn.mnemonic == 'ret' and rel - func_start > 100:
            print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}  <-- RET")
            break

        if highlights:
            print(f"    0x{addr:08X}:+0x{rel-func_start:05X}: {insn.mnemonic:<12s} {op_str}{highlight_str}")

# ============================================================
# 3. Look at 0x5ED0D0 more carefully — the date2.exe loading function
# ============================================================
print("\n\n=== Date loading function at 0x5ED0D0 ===")
code = image[0xED0D0:0xED0D0+500]
for insn in md.disasm(code, BASE + 0xED0D0):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"GLOBAL 0x{disp:08X}")
            if 0x00A00000 <= disp <= 0x00B60000:
                highlights.append(f"DATA 0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    if insn.mnemonic == 'ret' and rel - 0xED0D0 > 50:
        print(f"    0x{addr:08X}:+0x{rel-0xED0D0:05X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0xED0D0:05X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 4. Find who calls 0x5ED0D0 (the date loading function)
# ============================================================
print("\n\n=== Callers of 0x5ED0D0 ===")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x45ED0D0:  # Wrong, let me recalculate
            pass

# 0x5ED0D0 is the VA
print("Searching for calls to 0x45ED0D0...")
# Wait — let me check: 0x5ED0D0 may be beyond image size
print(f"Image size: 0x{len(image):X}")
print(f"0x5ED0D0 - BASE = 0x{0x5ED0D0 - BASE:X}")

if 0x5ED0D0 - BASE + 5 < len(image):
    for off in range(0, 0x400000 - 5):
        if image[off] == 0xE8:
            rel = struct.unpack_from('<i', image, off+1)[0]
            target_va = off + 5 + rel + BASE
            if target_va == 0x5ED0D0:
                va = BASE + off
                print(f"  Called from 0x{va:08X} (offset 0x{off:06X})")
                for ins in md.disasm(image[max(0,off-40):off+5], BASE + max(0,off-40)):
                    print(f"    0x{ins.address:08X}: {ins.mnemonic:<12s} {ins.op_str}")
                print()
