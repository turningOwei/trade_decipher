#!/usr/bin/env python3
"""Disassemble date/time parsing functions from isky_unpacked.exe."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_full(offset, max_bytes=2000, label=""):
    """Full disassembly with all global/mem references highlighted."""
    code = image[offset:offset+max_bytes]
    print(f"\n{'='*80}")
    print(f"=== {label} VA 0x{BASE+offset:08X} (offset 0x{offset:06X}) ===")
    print(f"{'='*80}")

    prev_ret = False
    for insn in md.disasm(code, BASE + offset):
        addr = insn.address
        off = addr - BASE
        op_str = insn.op_str

        # Highlight memory references
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    op_str += f"  ; GLOBAL 0x{disp:08X}"
                elif 0x00A00000 <= disp <= 0x00B60000:
                    op_str += f"  ; DATA 0x{disp:08X}"

        mnemonic = insn.mnemonic.ljust(12)
        line = f"    0x{addr:08X}:+0x{off-offset:05X}: {mnemonic} {op_str}"

        if insn.mnemonic == "ret":
            if prev_ret or (off - offset > 40):
                print(line)
                print(f"    --- RET at +0x{off-offset:X} ---")
                break
            prev_ret = True
        else:
            prev_ret = False

        print(line)

# 1. BCD time conversion function
disasm_full(0x16C53F, 300, "BCD时间转换")

# 2. File loading function
disasm_full(0xFD128, 800, "文件加载")

# 3. Search for all calls to sprintf/printf with date format strings
# First, find all string references in the data section
print("\n\n=== Searching for date-related format strings ===")
for needle in [b'%d.%d.%d', b'%d%02d%02d', b'%02d:%02d', b'%m/%d', b'YYYY', b'MMDD']:
    pos = 0
    while True:
        idx = image.find(needle, pos)
        if idx < 0:
            break
        va = BASE + idx
        print(f"  Found '{needle.decode()}' at offset 0x{idx:06X} (VA 0x{va:08X})")
        pos = idx + 1

# 4. Search for all references to 0xC953A0 in code
print("\n\n=== Searching for 0xC953A0 references in code ===")
target_bytes = struct.pack('<I', 0xC953A0)
pos = 0
while True:
    idx = image.find(target_bytes, pos)
    if idx < 0:
        break
    va = BASE + idx
    # Show surrounding bytes
    context = image[max(0,idx-20):idx+20]
    hex_str = ' '.join(f'{b:02x}' for b in context)
    print(f"  @0x{idx:06X} (VA 0x{va:08X}): ...{hex_str}...")
    pos = idx + 1

# 5. Disassemble function 0x401736 which was mentioned in trace_critical.py
disasm_full(0x1736, 500, "type processing 0x401736")

# 6. Disassemble function 0x40A63C helper
disasm_full(0xA63C, 500, "helper 0x40A63C")

# 7. Disassemble function 0x408200 - main extraction loop
disasm_full(0x8200, 500, "main extraction loop 0x408200")
