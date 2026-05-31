#!/usr/bin/env python3
"""
Trace the data DISPLAY logic - how does isky.exe iterate over records to show them?

After the file is loaded:
1. Data is in memory buffers pointed to by the field index
2. The program iterates over records and displays OHLCV values
3. The display function knows the record format and stride

From assembly:
- The main extraction loop at 0x408200 iterates through records
- It calls 0x408E3C for MIN data
- The MIN handler calls 0x4090CA (bit-stream reader)
- After extraction, data goes through 0x408388 (data iteration)

Let's trace 0x408388 (data iteration) and the display function.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_func(offset, max_bytes=500, label=""):
    """Disassemble a function, stop at ret."""
    code = image[offset:offset+max_bytes]
    print(f"\n{'='*80}")
    print(f"=== {label} VA 0x{BASE+offset:08X} (offset 0x{offset:06X}) ===")
    print(f"{'='*80}")

    for insn in md.disasm(code, BASE + offset):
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
        print(f"    0x{addr:08X}:+0x{off-offset:04X}: {mnemonic} {op_str}")

        if insn.mnemonic == "ret" and off - offset > 40:
            print(f"    --- RET at +0x{off-offset:X} ---")
            return

# 1. Data iteration function 0x408388
disasm_func(0x8388, 400, "data iteration 0x408388")

# 2. The function that stores extracted data
# From the MIN handler: after 0x4090CA, data is in some buffer
# Let's look at what happens after the bit extraction

# 3. Look at the global variable 0xC9EF24 which stores the word from field index
# And 0xC9EF28 which stores 1 after MIN processing
print("\n\n=== All references to 0xC9EF24 ===")
target = struct.pack('<I', 0xC9EF24)
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    pos = idx + 1

print("\n=== All references to 0xC9EF28 ===")
target = struct.pack('<I', 0xC9EF28)
pos = 0
while True:
    idx = image.find(target, pos, 0xC00000)
    if idx < 0:
        break
    va = BASE + idx
    print(f"  @offset 0x{idx:06X} (VA 0x{va:08X})")
    pos = idx + 1

# 4. Let's look at function 0x409C0E which is called after loading
# It's called at 0x40A490 with params: [ebx+0x10] and word at 0xC9EF38
disasm_func(0x9C0E, 400, "post-load processing 0x409C0E")

# 5. Let's also look at the function that iterates over the data
# and calls the display. Search for the pattern:
# mov eax, [record_count] -> loop -> display
# This would be in the display/rendering code

# The key: after loading, where does the data go?
# The field index entries have [type:4][name:4][field3:4]
# The [field3] stores something - let's check

# From 0x40A0A2: mov [ebx+0x38], eax - stores the field value
# From 0x40A053: mov [ebx+4], eax
# From 0x40A06B: mov [ebx+8], eax
# These are storing field values into a structure

# The structure being built has offsets: +4, +8, +0x10, +0x14, +0x18, +0x1c, +0x24, +0x28, +0x2c, +0x30, +0x34, +0x38
# This looks like a record descriptor structure

# 6. Find the function that reads this structure and displays data
# It would reference the global data pointers and iterate

# Let's look at the function at 0x401736 more carefully
# It checks [ecx+0x20] and [ecx+0xe]
disasm_func(0x1736, 100, "field access 0x401736")

# 7. The function at 0x4015E8 - type dispatcher
disasm_func(0x15E8, 200, "type dispatcher 0x4015E8")
