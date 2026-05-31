#!/usr/bin/env python3
"""
Follow the EXACT source code logic to find where the display date bytes come from.

From the function at 0x413A8F:
  movzx eax, byte ptr [ebp - 0x2c99]  ; year
  movzx eax, byte ptr [ebp - 0x2c9a]  ; month
  movzx eax, byte ptr [ebp - 0x2c9b]  ; day
  movzx eax, byte ptr [ebp - 0x2c9c]  ; ???

At 0x413991:
  mov eax, dword ptr [ebp - 0x2c9c]   ; Load all 4 bytes

The bytes at [ebp-0x2C99..9C] must be set by:
1. The caller of this function (passed on stack)
2. A function call that writes to these locations
3. Initialization code earlier in the same function

Let's find the FUNCTION START by searching for the nearest preceding RET,
then find all WRITES to stack offsets near -0x2C9C.

Key: the function has a huge stack frame. These offsets are likely
local variables that are initialized from a global or from parameters.

Let's search for ALL functions in the 0x13000-0x14000 area and trace data flow.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_EBP
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Find the function start before 0x13A8F
# Method: scan backward for "push ebp; mov ebp, esp" or similar prologue
# But also check for sub esp, which would indicate a large stack frame
print("=== Scanning backward from 0x137A0 for function prologue ===")
for search_off in range(0x13700, 0x137A0):
    # Look for push ebp
    if image[search_off] == 0x55:
        # Check if next bytes are mov ebp, esp or mov ebp, something
        next2 = image[search_off+1:search_off+3]
        if next2[0] == 0x8b and next2[1] in (0xec, 0xe5):
            # push ebp; mov ebp, esp/ebp
            has_ret = False
            for check in range(search_off+3, 0x13A8F):
                if image[check:check+1] == b'\xc3':
                    has_ret = True
                    break
                if image[check:check+2] == b'\xc2':
                    has_ret = True
                    break
            if not has_ret:
                print(f"  Found at 0x{BASE+search_off:08X}")
                for insn in md.disasm(image[search_off:search_off+50], BASE + search_off):
                    print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
                func_start = search_off
                break

# Also look for sub esp pattern (large stack allocation)
print("\n=== Looking for sub esp (stack allocation) in 0x13700-0x137A0 ===")
for off in range(0x13700, 0x137A0):
    if image[off:off+3] == b'\x81\xec':  # sub esp, imm32
        imm = struct.unpack_from('<I', image, off+3)[0]
        print(f"  sub esp, 0x{imm:X} at 0x{BASE+off:08X}")
        # Check if there's a push ebp nearby
        for check in range(max(0,off-10), off):
            if image[check] == 0x55:
                print(f"    push ebp at 0x{BASE+check:08X}")
    elif image[off:off+2] == b'\x83\xec':  # sub esp, imm8
        imm = image[off+2]
        print(f"  sub esp, 0x{imm:X} at 0x{BASE+off:08X}")

# 2. Since the function is very large, let's look at it from a different angle.
# The 4 date bytes at [ebp-0x2C99..9C] are used in the display function.
# They are LOADED at 0x413A8F-0x413AAE.
# Let's search the ENTIRE binary for WRITES to these specific stack offsets.
# The encoding for "mov byte ptr [ebp-0x2C99], imm8" would be:
# C6 85 67 D3 FF FF XX (mov byte ptr [ebp-0x2C99], imm8)
# Where 0xFFFFD367 = -0x2C99 in two's complement

print("\n\n=== Searching for WRITES to stack offsets [-0x2C9C..-0x2C90] ===")
# For byte writes: C6 85 <disp32> <imm8>
# For dword writes: C7 85 <disp32> <imm32>
# For reg writes: 89 <reg> 85 <disp32>

for disp in range(-0x2CA0, -0x2C8F):
    disp_bytes = struct.pack('<i', disp)
    # Byte write: C6 85 <disp32> <imm8>
    pattern = b'\xc6\x85' + disp_bytes
    pos = 0
    while True:
        idx = image.find(pattern, pos, 0x200000)
        if idx < 0:
            break
        va = BASE + idx
        print(f"  Byte write to [ebp{disp:+#x}] at 0x{va:08X}")
        for insn in md.disasm(image[idx:idx+8], va):
            print(f"    {insn.mnemonic:<12s} {insn.op_str}")
        pos = idx + 1

    # Dword write: C7 85 <disp32> <imm32>
    pattern = b'\xc7\x85' + disp_bytes
    pos = 0
    while True:
        idx = image.find(pattern, pos, 0x200000)
        if idx < 0:
            break
        va = BASE + idx
        print(f"  Dword write to [ebp{disp:+#x}] at 0x{va:08X}")
        for insn in md.disasm(image[idx:idx+8], va):
            print(f"    {insn.mnemonic:<12s} {insn.op_str}")
        pos = idx + 1

# 3. Also check: could the bytes come from function parameters?
# If the caller pushes these bytes, they'd be at [ebp+8], [ebp+C], etc.
# But the offsets are very negative, suggesting they're local variables.

# 4. Let's look at what function 0x5E4400 does
# It's called repeatedly in the function at 0x413xxx
# It takes params: push edi, push eax, push esi, push 5, call 0x5e4400
# From its code at 0x5E4400:
#   ebp+0x14 = count (5)
#   ebp+0x20 = buffer pointer
# It seems to be a data reader/parser that extracts N bytes from some structure

print("\n\n=== Function 0x5E4400 - what does it read/write? ===")
code = image[0x1E4400:0x1E4470]
for insn in md.disasm(code, 0x5E4400):
    print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
