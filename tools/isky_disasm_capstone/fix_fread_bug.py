#!/usr/bin/env python3
"""
Full disassembly of the fread function at 0x406FB2 region.
Goal: Understand the exact file I/O logic, find the bug, and patch it.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
    binary = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

GLOBALS = {
    0xC9EB58: "data_buffer",
    0xC9EB5C: "file_handle",
    0xC9EB60: "position",
    0xC9EB64: "data_size",
    0xC9EB68: "file_offset",
    0xC9EBF0: "data_offset",
    0xC9EBF8: "record_buf",
    0xC9EB78: "error_flag",
    0xC9EB24: "counter",
}

def gname(ops):
    result = ops
    for addr, name in sorted(GLOBALS.items(), key=lambda x: -len(hex(x[0]))):
        hex_addr = f"0x{addr:x}"
        if hex_addr in result.lower():
            result = result.replace(hex_addr, f"[{name}]")
            break
    return result

# Find the fread function
# Scan from 0x406F00 to find the start
print("=" * 80)
print("FREAD FUNCTION - Full disassembly")
print("=" * 80)

# The function starts around 0x406F00 based on earlier analysis
# Let's find the prologue
start_rva = None
for rva in range(0x406ED0, 0x406FB2):
    if binary[rva:rva+2] == b'\x55\x8b':
        start_rva = rva
        break

if not start_rva:
    # Try to find it by looking for the known instruction sequence
    # At 0x40702B there's: mov eax, [0xC9EB68]
    # Let's scan backwards from 0x40702B
    target = b'\x8b\x05\x68\xeb\xc9\x00'  # mov eax, [0xC9EB68]
    pos = 0
    while True:
        idx = binary.find(target, pos)
        if idx == -1:
            break
        if 0x406F00 <= idx <= 0x407050:
            # Found it, scan backwards for prologue
            for rva in range(idx, max(0, idx-200), -1):
                if binary[rva:rva+2] == b'\x55\x8b':
                    start_rva = rva
                    break
            if start_rva:
                break
        pos = idx + 1

if not start_rva:
    print("Could not find function start. Disassembling from 0x406ED0:")
    start_rva = 0x406ED0

print(f"Function starts at RVA 0x{start_rva:06X}\n")

# Full disassembly
code = binary[start_rva:start_rva + 500]
all_instructions = list(md.disasm(code, 0x400000 + start_rva))

for insn in all_instructions:
    ops = gname(insn.op_str)
    comment = ""

    # Check what globals are accessed
    for op in insn.operands:
        if op.type == 2:  # X86_OP_MEM
            if op.mem.disp in GLOBALS:
                g = GLOBALS[op.mem.disp]
                comment = f"  ; {g}"
                break

    # Highlight key instructions
    if insn.mnemonic in ('ret', 'retn'):
        comment += "  <<< RETURN"
    elif insn.mnemonic == 'call':
        for op in insn.operands:
            if op.type == 1:  # X86_OP_IMM
                target_rva = op.value.imm - 0x400000
                comment += f"  calls RVA 0x{target_rva:06X}"

    print(f"  0x{insn.address:08X}: {insn.mnemonic:<10} {ops:<50}{comment}")

# ============================================================
# Now write a C-like pseudo-code based on the disassembly
# ============================================================

print(f"\n{'='*80}")
print("PSEUDO-CODE: fread function")
print(f"{'='*80}")
print("""
// Function: file_read (around RVA 0x406F00)
// Purpose: Read next chunk of file data into buffer
//
// The function does:
// 1. seek to (position - file_offset) in the file
// 2. fread up to 0x10000 bytes into data_buffer
// 3. data_size = bytes_read - 0x20 (safety margin)
// 4. data_offset += position
// 5. position = 0
//
// BUG: file_offset is NEVER updated with bytes_read!
// So next time, seek = position - file_offset = 0 - 0 = 0
// This causes infinite loop reading the same 64KB from file offset 0.
//
// FIX: Add bytes_read to file_offset after successful fread.
//
// Corrected pseudo-code:
void file_read() {
    // Step 1: Seek to file position
    seek_pos = position - file_offset;
    fseek(file_handle, seek_pos, SEEK_SET);

    // Step 2: Read data
    bytes_read = fread(data_buffer, 1, 0x10000, file_handle);

    // Step 3: Update globals
    data_offset += position;
    data_size = bytes_read;
    if (data_size > 0x20) {
        data_size -= 0x20;  // Safety margin
    }
    position = 0;

    // === BUG FIX: Update file_offset ===
    file_offset += bytes_read;  // <-- THIS LINE IS MISSING!
}
""")

# ============================================================
# Now let's write a Python implementation that correctly
# simulates what isky.exe should do with MIN.DY2
# ============================================================

print(f"{'='*80}")
print("Python implementation: correct file reading of MIN.DY2")
print(f"{'='*80}")

# Read MIN.DY2
with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    dy2_data = f.read()

print(f"MIN.DY2 file size: {len(dy2_data)} bytes")

# Parse header
version = struct.unpack_from('<I', dy2_data, 0)[0]
magic = struct.unpack_from('<I', dy2_data, 4)[0]
flags = struct.unpack_from('<I', dy2_data, 8)[0]
stock_count = struct.unpack_from('<I', dy2_data, 12)[0]
field_idx_size = struct.unpack_from('<I', dy2_data, 16)[0]
rec_size = struct.unpack_from('<I', dy2_data, 20)[0]
data_offset = struct.unpack_from('<I', dy2_data, 24)[0]
data_type = struct.unpack_from('<I', dy2_data, 28)[0]

print(f"  version={version}")
print(f"  magic=0x{magic:08X}")
print(f"  stock_count={stock_count}")
print(f"  rec_size={rec_size}")
print(f"  data_offset=0x{data_offset:06X}")
print(f"  data_type={data_type}")

# Parse field index (GBK encoded field names)
print(f"\nField index (offset 0x20, {stock_count} entries x 12 bytes):")
field_idx_offset = 0x20
for i in range(stock_count):
    entry = dy2_data[field_idx_offset + i*12 : field_idx_offset + (i+1)*12]
    rec_count = struct.unpack_from('<I', entry, 0)[0]
    name_bytes = entry[4:8]
    try:
        name = name_bytes.decode('gbk')
    except:
        name = name_bytes.hex()
    unknown = struct.unpack_from('<I', entry, 8)[0]
    print(f"  [{i:2d}] rec_count={rec_count:5d}  name='{name}'  unknown=0x{unknown:08X}")
