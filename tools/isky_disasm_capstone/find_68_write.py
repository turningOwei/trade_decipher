#!/usr/bin/env python3
"""
CORRECTED simulation of main loop.
The key issue: the fread function seeks to (position - file_offset) in the FILE,
not to position in the buffer. Let me trace the EXACT code:

0x406FB2: eax = [0xC9EB60]          ; position
0x406FB7: eax -= [0xC9EB68]         ; eax = position - file_offset
0x406FCB: call fseek(handle, eax, SEEK_SET)
0x406FE8: call fread(handle, buffer, 0x10000, &bytes_read)
0x407030: [0xC9EB64] = eax          ; size = bytes_read
0x407041: ecx = eax - 0x20
0x407048: [0xC9EB64] = ecx          ; size = bytes_read - 0x20
0x40704E: [0xC9EB60] = 0            ; position = 0

So after fread:
- buffer contains data from file offset (position - file_offset)
- size = bytes_read - 0x20
- position = 0
- file_offset is NOT updated by the code!

The next time fread is called:
- seek = new_position - file_offset (but file_offset was never updated!)
- This means seek = 0 - 0 = 0 on the second call too!

Wait, that can't be right either. Let me re-check the code...

Actually [0xC9EB68] is updated at 0x40703B:
0x40703B: [0xC9EBF0] += ecx          ; data_offset += old_position
This updates data_offset, not file_offset.

But [0xC9EB68] is the value subtracted at 0x406FB7.
Is [0xC9EB68] ever updated?

Looking at entry point: 0x40644F: [0xC9EB68] = 0 (initialized to 0)
And it's never updated elsewhere in the traced code!

So file_offset stays at 0 forever, meaning:
- First fread: seek = 0 - 0 = 0, read 0x10000 bytes
- Second fread: seek = 0 - 0 = 0, read 0x10000 bytes (SAME data!)
- Third fread: same...

This is an infinite loop reading the same 64KB!

Unless... the main loop modifies [0xC9EB68] somewhere.
Let me search for writes to 0xC9EB68.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = 0x00400000
with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Search for ALL writes to 0xC9EB68 across the entire binary
print("=== Searching for ALL writes to 0xC9EB68 ===\n")

found = 0
for off in range(0, 0x400000):
    # Check for mov [0xC9EB68], ...
    if image[off:off+6] == b'\xc7\x05\x68\xeb\xc9\x00':
        va = BASE + off
        # Disassemble this instruction
        for insn in md.disasm(image[off:off+10], va):
            print(f"  0x{va:08X}: {insn.mnemonic} {insn.op_str}")
            found += 1
    # Check for add [0xC9EB68], ...
    elif image[off:off+6] == b'\x81\x05\x68\xeb\xc9\x00':
        va = BASE + off
        for insn in md.disasm(image[off:off+10], va):
            print(f"  0x{va:08X}: {insn.mnemonic} {insn.op_str}")
            found += 1
    # Check for other patterns
    elif image[off:off+5] == b'\x89\x05\x68\xeb\xc9':
        va = BASE + off
        for insn in md.disasm(image[off:off+10], va):
            print(f"  0x{va:08X}: {insn.mnemonic} {insn.op_str}")
            found += 1

if found == 0:
    print("No writes to 0xC9EB68 found in binary!")
    print("This means [0xC9EB68] stays at 0 (initialized at 0x40644F)")
    print("So fread always seeks to position 0 in the file!")
    print("The code reads the FIRST 64KB repeatedly!")
else:
    print(f"\nFound {found} writes to 0xC9EB68")
