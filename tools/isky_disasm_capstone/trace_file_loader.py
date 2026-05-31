#!/usr/bin/env python3
"""
Find the exact function that reads and converts time data from the file.

From assembly analysis:
- The MIN handler at 0x408E3C calls 0x4090CA (bit-stream reader) to extract fields
- Field type=0xA (时间/time) has size=8, count=4
- The date display at 0x5ED0D0 reads 4 bytes from 0xC953A0

Key question: Does the program load the calendar date from an external file,
or is it encoded in the MIN.DY2 data itself?

Let's trace the file loading function (0x409E66) more carefully to understand
what happens to the data after it's read.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# 1. Full disassembly of file loading function 0x409E66
print("=== FILE LOADER: Function 0x409E66 (complete) ===")
code = image[0x9E66:0x9E66+800]
for insn in md.disasm(code, BASE + 0x9E66):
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
    print(f"    0x{addr:08X}:+0x{off-0x9E66:04X}: {mnemonic} {op_str}")

    if insn.mnemonic == "ret" and off - 0x9E66 > 100:
        print(f"    --- RET at +0x{off-0x9E66:X} ---")
        break

# 2. Now: look at how the program gets the calendar date
# It either:
# a) Reads from date2.exe (external file)
# b) Extracts from the file's timestamp field
# c) Uses system time
#
# Let's search for references to "CreateFileA" / "fopen" / system time APIs
# in the import table area

print("\n\n=== Searching for time-related API references ===")
# Search for references to GetLocalTime, GetSystemTime, time(), localtime()
for api_name in [b'GetLocalTime', b'GetSystemTime', b'localtime', b'mktime',
                 b'FileTimeToSystemTime', b'GetFileTime']:
    pos = 0
    while True:
        idx = image.find(api_name, pos, 0xC00000)
        if idx < 0:
            break
        va = BASE + idx
        # Check if it's an import entry or a string reference
        print(f"  '{api_name.decode()}' at offset 0x{idx:06X} (VA 0x{va:08X})")
        # Show surrounding bytes
        context = image[max(0,idx-10):idx+10]
        hex_str = ' '.join(f'{b:02x}' for b in context)
        print(f"    Context: {hex_str}")
        pos = idx + 1

# 3. Check if there's a timestamp/epoch in the file header area
# that could serve as a base date
print("\n\n=== File header and surrounding data ===")
# The header is 32 bytes
# Bytes 0-3: magic (2)
# Bytes 4-7: separator (0x5F5F5F5F = "____")
# Bytes 8-11: bufSize (65536)
# Bytes 12-15: stockCount (41)
# Bytes 16-19: field10 (1024)
# Bytes 20-23: recSize (16)
# Bytes 24-27: dataSize (5636608)
# Bytes 28-31: dataType (2)

# What about the bytes right after the field index?
print("\nBytes 0x20C to 0x230 (right after field index):")
for off in range(0x20C, 0x230, 4):
    u32 = struct.unpack_from('<I', image, off)[0]
    print(f"  @0x{off:03X}: 0x{u32:08X} ({u32})")

# 4. Let's check: does the program access the data through a memory-mapped file?
# Or does it read through CreateFile/ReadFile?
print("\n\n=== Searching for CreateFileA/W references ===")
for api in [b'CreateFileA', b'CreateFileW', b'ReadFile', b'MapViewOfFile']:
    pos = 0
    while True:
        idx = image.find(api, pos, 0xC00000)
        if idx < 0:
            break
        va = BASE + idx
        print(f"  '{api.decode()}' at offset 0x{idx:06X} (VA 0x{va:08X})")
        pos = idx + 1

# 5. Let's also check what's at offset 0x560400 - the "extra" data region
# This is between the declared data end (0x560814) and the float data (0x565400)
print("\n\n=== Extra region 0x560400 to 0x565400 ===")
# Check for non-zero patterns
for off in range(0x560400, 0x565400, 256):
    non_zero = sum(1 for b in image[off:off+256] if b != 0)
    if non_zero > 0:
        print(f"  @0x{off:06X}: {non_zero}/256 non-zero bytes")
        # Show first 32 bytes
        sample = image[off:off+32]
        hex_str = ' '.join(f'{b:02x}' for b in sample)
        print(f"    {hex_str}")

# 6. Most importantly: check the data at the very end of the file
# There might be a header/footer with date info
print("\n\n=== End of file data ===")
file_size = len(image)
for off in range(file_size - 256, file_size, 16):
    bytes_data = image[off:off+16]
    hex_str = ' '.join(f'{b:02x}' for b in bytes_data)
    print(f"  @0x{off:06X}: {hex_str}")
