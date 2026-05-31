#!/usr/bin/env python3
"""
Find where [ebp-0x2C9C] to [ebp-0x2C99] are WRITTEN.

From the disassembly, the 4 bytes are used at 0x413A8F-0x413ABB:
  movzx eax, byte ptr [ebp - 0x2c99]  ; year byte
  movzx eax, byte ptr [ebp - 0x2c9a]  ; month byte
  movzx eax, byte ptr [ebp - 0x2c9b]  ; day byte
  movzx eax, byte ptr [ebp - 0x2c9c]  ; some byte

At 0x413991:
  mov eax, dword ptr [ebp - 0x2c9c]  ; Load all 4 bytes as a dword

These bytes are at a large negative offset from ebp. The function must have a huge stack frame.

The bytes could be written by:
1. The caller (pushed as parameters)
2. A function call that writes to the stack
3. A global variable that's copied to the stack

Let's search the entire binary for instructions that write to these offsets.
In x86, writes to [ebp-0x2C9C] would be:
- C7 85 XX XX XX XX YY YY YY YY  (mov dword ptr [ebp+disp32], imm32)
- 89 85 XX XX XX XX  (mov dword ptr [ebp+disp32], reg)
- C6 85 XX XX XX XX YY  (mov byte ptr [ebp+disp32], imm8)

Where disp32 = -0x2C9C = 0xFFFFD364

Also: the format string at 0xA0B96C is used at 0x41386A.
Let's check what format string that is.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Check format string at 0xA0B96C
print("=== Format strings around 0xA0B96C ===")
for addr in [0xAB96C, 0xAB974, 0xAB957, 0xAB95C, 0xAB980]:
    pos = addr - BASE
    if pos < len(image):
        end = image.find(b'\x00', pos)
        if end > 0 and end - pos < 30:
            s = image[pos:end].decode('ascii', errors='replace')
            print(f"  @0x{addr:08X}: \"{s}\"")

# 2. Search for all callers of 0x5B40A0 (sprintf-like function) in the function
# that formats the date. These will tell us all the format strings used.
print("\n\n=== All calls to 0x5B40A0 in 0x137A0-0x13C00 ===")
# call 0x5b40a0 is: E8 xx xx xx xx where xx = 0x5B40A0 - (addr+5)
call_target = 0x5B40A0
for off in range(0x137A0, 0x13C00 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target = (off + 5 + rel)
        if target == call_target:
            va = BASE + off
            print(f"  call 0x5b40a0 at 0x{va:08X} (offset 0x{off:06X})")
            # Look at what's pushed before this call
            # Disassemble 50 bytes before
            for insn in md.disasm(image[max(0,off-60):off+5], BASE + max(0,off-60)):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            print()

# 3. Search for ALL references to [ebp-0x2C9C] or [ebp-0x2C99] etc in the function
# These are encoded as mov with a 32-bit displacement
# disp = -0x2C9C = 0xFFFFD364 in two's complement (32-bit signed)
# Or: the ModR/M byte with SIB encoding
# The pattern for [ebp-0x2C9C] is: 8B 85 64 D3 FF FF (mov eax, [ebp-0x2C9C])
# Let's search for this pattern

print("\n\n=== Searching for access to stack offset -0x2C9C ===")
# The encoding of [ebp + disp32] where disp32 = -0x2C9C = 0xFFFFD364
# In x86: ModR/M = 0x85 (mod=11, r/m=101 = ebp with disp32)
# Wait, that's wrong. [ebp+disp32] would be ModR/M = 0x85 only for direct [ebp+disp]
# Actually for [ebp-0x2C9C], the encoding is:
# ModR/M byte: mod=10 (disp32), r/m=101 (ebp) = 0x85
# Followed by 32-bit displacement: -0x2C9C = 0xFFFFD364

# For mov eax, [ebp-0x2C9C]: 8B 85 64 D3 FF FF
disp_bytes = struct.pack('<i', -0x2C9C)
print(f"  Disp bytes for -0x2C9C: {disp_bytes.hex()}")

# Search for this pattern in the function area
for reg_byte in [0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,  # mov reg, [ebp+disp]
                 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,  # mov/other [ebp+disp], reg
                 0xC6, 0xC7]:  # mov [ebp+disp], imm
    pattern = bytes([reg_byte]) + b'\x85' + disp_bytes
    pos = 0x137A0
    while True:
        idx = image.find(pattern, pos, 0x13C00)
        if idx < 0:
            break
        va = BASE + idx
        print(f"  Match at 0x{va:08X} (offset 0x{idx:06X})")
        for insn in md.disasm(image[idx:idx+10], BASE + idx):
            print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
        pos = idx + 1

# Also search for -0x2C99, -0x2C9A, -0x2C9B
for name, neg_disp in [("-0x2C99", -0x2C99), ("-0x2C9A", -0x2C9A), ("-0x2C9B", -0x2C9B), ("-0x2C9E", -0x2C9E), ("-0x2C90", -0x2C90)]:
    disp_bytes = struct.pack('<i', neg_disp)
    for reg_byte in [0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
                     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
                     0xC6, 0xC7]:
        pattern = bytes([reg_byte]) + b'\x85' + disp_bytes
        pos = 0x137A0
        while True:
            idx = image.find(pattern, pos, 0x13C00)
            if idx < 0:
                break
            va = BASE + idx
            print(f"  {name} access at 0x{va:08X}")
            for insn in md.disasm(image[idx:idx+10], BASE + idx):
                print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
            pos = idx + 1
