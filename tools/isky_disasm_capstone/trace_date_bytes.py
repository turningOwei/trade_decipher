#!/usr/bin/env python3
"""
Trace where the 4 date bytes at [ebp-0x2C99] to [ebp-0x2C9C] come from.

At 0x413A8F-0x413ABB:
  movzx eax, byte ptr [ebp - 0x2c99]  ; byte 0
  movzx eax, byte ptr [ebp - 0x2c9a]  ; byte 1
  movzx eax, byte ptr [ebp - 0x2c9b]  ; byte 2
  movzx eax, byte ptr [ebp - 0x2c9c]  ; byte 3
  push 0xa0b974                        ; "%d.%d.%d.%d"
  call 0x5b40a0                        ; sprintf

These bytes are at ebp - 0x2C99 to ebp - 0x2C9C.
They must be set by a function call earlier in this function.

Let's trace the entire function from its start, looking for writes to [ebp-0x2C99].
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Find the function start by scanning backward from 0x413A00
# Looking for push ebp; mov ebp, esp with no intervening ret
print("=== Finding function containing 0x413A00 ===")
best_start = None
for search_off in range(0x13800, 0x13A00):
    if image[search_off:search_off+2] == b'\x55\x8b':  # push ebp; mov ebp, esp
        has_ret = False
        for check in range(search_off + 2, 0x13A00):
            if image[check:check+1] == b'\xc3':
                has_ret = True
                break
        if not has_ret:
            best_start = search_off

if best_start:
    print(f"Function start: 0x{BASE+best_start:08X} (offset 0x{best_start:06X})")

    # 2. Full disassembly from function start through 0x413B0C
    print(f"\n=== Full function from 0x{BASE+best_start:08X} ===")
    code = image[best_start:best_start+1200]
    for insn in md.disasm(code, BASE + best_start):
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

        # Highlight writes to [ebp-0x2C99] area
        highlight = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                # ebp is typically [base + 0], but these are negative offsets
                # In capstone, ebp-relative displacements show as negative
                # Let's check for the specific offsets
        if any(x in op_str for x in ['2c99', '2c9a', '2c9b', '2c9c', '2C99', '2C9A', '2C9B', '2C9C']):
            highlight = "  *** DATE BYTE ***"

        print(f"    0x{addr:08X}:+0x{off-best_start:04X}: {mnemonic} {op_str}{highlight}")

        if insn.mnemonic == "ret" and off - best_start > 200:
            print(f"    --- RET at +0x{off-best_start:X} ---")
            break

# 3. Also check: where does 0xA0B980 ("%d.%d" or similar) come from?
print("\n\n=== Format strings near 0xA0B974 ===")
data_area = image[0xAB950:0xABC00]
for off in range(0, len(data_area)):
    # Find null-terminated strings
    if data_area[off] != 0 and data_area[off] == ord('%'):
        end = data_area.find(b'\x00', off)
        if end > 0 and end - off < 30:
            s = data_area[off:end]
            try:
                decoded = s.decode('ascii')
                if all(c.isprintable() or c == '%' or c.isdigit() or c in '.:d' for c in decoded):
                    va = BASE + 0xAB950 + off
                    print(f"  @0x{va:08X}: \"{decoded}\"")
            except:
                pass

# 4. Also: search for where the program gets these 4 bytes
# They could come from:
# a) A global variable (date cache)
# b) A function call that converts timestamp
# c) The MIN.DY2 data area
# Search for MOV instructions that write to [ebp-0x2c99] area
# That would be: C6 45 XX YY (mov byte ptr [ebp+disp], imm8)
# or MOV [ebp+disp], reg

# Actually, let's search for the specific pattern in the function
# The bytes might be copied from a global or from a record
