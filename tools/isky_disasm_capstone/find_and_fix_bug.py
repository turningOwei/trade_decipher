#!/usr/bin/env python3
"""
Fix the fread bug in isky_unpacked.exe and patch it.

Bug: [0xC9EB68] (file_offset) is initialized to 0 at 0x40644F and NEVER updated.
After fread, the bytes_read should be added to file_offset so the next read
advances through the file.

From the disassembly of 0x406FB2-0x407056:
  After successful fread, bytes_read is stored in [0xC9EB64]
  But [0xC9EB68] is never incremented by bytes_read.

Fix: Find the location where bytes_read is stored and add an instruction
to also update [0xC9EB68].

Alternatively, the bug might be that [0xC9EB68] should be set to the same
value as the cumulative position, and the fix might be at a different location.

Let's find the EXACT instruction sequence in the fread function.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
    data = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Disassemble the fread function (0x406FB2-0x407056)
print("=" * 80)
print("fread function 0x406FB2 - FULL disassembly")
print("=" * 80)

offset = 0x406FB2
code = data[offset:offset + 300]

for insn in md.disasm(code, 0x400000 + offset):
    # Check if instruction writes to 0xC9EB68
    comment = ""
    if '0xc9eb68' in insn.op_str.lower():
        comment = "  <<< FILE_OFFSET"
    elif '0xc9eb60' in insn.op_str.lower():
        comment = "  <<< POSITION"
    elif '0xc9eb64' in insn.op_str.lower():
        comment = "  <<< DATA_SIZE"
    elif '0xc9eb58' in insn.op_str.lower():
        comment = "  <<< BUFFER"
    elif insn.mnemonic in ('call', 'ret', 'retn', 'jmp', 'je', 'jne'):
        pass

    if comment or insn.mnemonic in ('mov', 'add', 'sub', 'call', 'ret', 'retn', 'jmp', 'lea'):
        print(f"  0x{insn.address:08X}: {insn.mnemonic:<8} {insn.op_str:<40}{comment}")

# Now find all writes to 0xC9EB68 in the entire binary
print(f"\n{'='*80}")
print("ALL writes to 0xC9EB68 (file_offset) in the entire binary")
print(f"{'='*80}")

# Search for instructions that write to [0xC9EB68]:
# C7 05 68 EB C9 00 xx xx xx xx  = MOV DWORD [0xC9EB68], imm32
# 89 xx ...                       = MOV [0xC9EB68], reg
# 01 xx ...                       = ADD [0xC9EB68], reg

target_addr = 0xC9EB68
target_bytes = struct.pack('<I', target_addr)

# MOV [addr], imm32 pattern: C7 05 68 EB C9 00 xx xx xx xx
pattern_mov = b'\xC7\x05\x68\xEB\xC9\x00'
pos = 0
count = 0
while True:
    idx = data.find(pattern_mov, pos)
    if idx == -1:
        break
    rva = idx  # file offset = RVA for this binary
    imm = struct.unpack_from('<I', data, idx + 6)[0]
    print(f"  RVA 0x{rva:06X}: MOV DWORD [0xC9EB68], 0x{imm:08X}")
    count += 1
    pos = idx + 1

if count == 0:
    print("  NO 'MOV [0xC9EB68], imm32' instructions found!")

# ADD [addr], reg pattern near 0xC9EB68
# Let's look at all instructions near where 0xC9EB68 appears
print(f"\nSearching for any access to 0xC9EB68...")
pos = 0
access_count = 0
while True:
    idx = data.find(target_bytes, pos)
    if idx == -1:
        break
    # Check if this is in an instruction operand (not just a nearby coincidence)
    # The bytes C7 05 or 89 05 or 01 xx should precede it
    pre = data[idx-2:idx] if idx >= 2 else b''

    # Common patterns for addressing [disp32]:
    # mov [disp32], eax: A3 xx xx xx xx
    # mov [disp32], reg: 89 xx xx xx xx xx xx  (modrm + SIB + disp32)
    # mov eax, [disp32]: A1 xx xx xx xx
    # add [disp32], eax: 01 05 xx xx xx xx
    # add eax, [disp32]: 03 05 xx xx xx xx
    # cmp [disp32], imm: 81 3D xx xx xx xx

    is_access = False
    if idx >= 2:
        opcode2 = data[idx-2:idx]
        if opcode2 in (b'\xC7\x05', b'\x89\x05', b'\x01\x05', b'\x81\x3D',
                       b'\x83\x05', b'\x31\x05', b'\x33\x05', b'\x8B\x05',
                       b'\x83\x3D', b'\x80\x3D'):
            is_access = True
    if idx >= 1:
        opcode1 = data[idx-1:idx]
        if opcode1 in (b'\xA1', b'\xA3'):  # mov eax, [addr] / mov [addr], eax
            is_access = True

    if is_access:
        rva = idx - 2 if idx >= 2 else idx - 1
        # Disassemble the instruction
        ins_data = data[rva:rva+10]
        for insn in md.disasm(ins_data, 0x400000 + rva):
            print(f"  RVA 0x{rva:06X}: {insn.mnemonic:<8} {insn.op_str}")
        access_count += 1

    pos = idx + 1

if access_count == 0:
    print("  NO instructions accessing 0xC9EB68 found!")
    print("\nThe variable is initialized but NEVER used in any instruction.")
    print("This confirms the bug: the code was meant to use file_offset")
    print("but it was either never connected or was optimized out.")

# Now let's look at where bytes_read (result of fread) goes
print(f"\n{'='*80}")
print("Where does fread result (bytes_read) go?")
print(f"{'='*80}")

# In 0x406FB2, after fread, the result should be in EAX or in a local variable
# Let's see the full function again
print("\nfread function complete:")
offset = 0x406FB2
code = data[offset:offset + 200]

for insn in md.disasm(code, 0x400000 + offset):
    print(f"  0x{insn.address:08X}: {insn.mnemonic:<8} {insn.op_str}")
    if insn.mnemonic in ('ret', 'retn'):
        break
