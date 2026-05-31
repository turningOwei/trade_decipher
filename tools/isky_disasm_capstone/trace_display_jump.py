#!/usr/bin/env python3
"""
1. Read the jump table at 0x5FD658 (64 entries * 4 bytes = 256 bytes)
2. Disassemble the rest of the display function (after 0x1FD195)
3. Analyze the record structure
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# 1. Jump table at 0x5FD658
# ============================================================
print("=== Jump table at 0x5FD658 (64 entries) ===\n")
jt_rva = 0x1FD658
for i in range(64):
    entry = struct.unpack_from('<I', image, jt_rva + i*4)[0]
    if entry != 0:
        # Check if it's a code address (within the same function area)
        if 0x1FD000 <= entry <= 0x200000:
            print(f"  Entry {i:2d} (0x{i:02X}): 0x{entry+BASE:08X}")
        else:
            print(f"  Entry {i:2d} (0x{i:02X}): 0x{entry:08X} (outside function)")
    else:
        print(f"  Entry {i:2d} (0x{i:02X}): 0x00000000 (null)")

# ============================================================
# 2. Lookup table at 0x5FD678 (byte values for each case 0-0x3F)
# ============================================================
print("\n\n=== Lookup table at 0x5FD678 (byte values for cases 0-0x3F) ===\n")
lt_rva = 0x1FD678
table_bytes = image[lt_rva:lt_rva+64]
# Group by value to see which indices map to which jump table entries
value_map = {}
for i in range(64):
    val = table_bytes[i]
    if val not in value_map:
        value_map[val] = []
    value_map[val].append(i)

print("Index -> jump_table_entry mapping:")
for val in sorted(value_map.keys()):
    indices = value_map[val]
    print(f"  jump_entry {val:2d}: used by record indices {indices}")

# ============================================================
# 3. Disassemble the rest of display function (0x1FD195 to RET)
# ============================================================
print("\n\n=== Display function continued (0x1FD195 to end) ===\n")

for end in range(0x1FD200, 0x1FE800):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break
    if image[end:end+1] == b'\xc2':
        func_end = end
        break

code = image[0x1FD195:func_end+2]
for insn in md.disasm(code, BASE + 0x1FD195):
    addr = insn.address
    rva = addr - BASE
    op_str = insn.op_str
    fmt_ref = ""
    for op in insn.operands:
        if op.type == X86_OP_IMM and insn.mnemonic == 'push':
            imm = op.value.imm
            imm_rva = imm - BASE
            if 0x600000 <= imm_rva <= 0x660000:
                s = image[imm_rva:imm_rva+30]
                if b'\x00' in s:
                    text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
                    fmt_ref = f"  <<< FORMAT: {text}"
    if insn.mnemonic == 'ret':
        print(f"    0x{addr:08X}:+0x{rva-0x1FD010:05X}: {insn.mnemonic:<12s} {op_str}{fmt_ref}  <<< RET")
        break
    print(f"    0x{addr:08X}:+0x{rva-0x1FD010:05X}: {insn.mnemonic:<12s} {op_str}{fmt_ref}")

# ============================================================
# 4. Disassemble the caller of 0x5FD010 (display function)
# ============================================================
print("\n\n=== Who calls 0x5FD010? ===\n")
target = struct.pack('<I', 0x400000 + 0x1FD010)
target_bytes_le = struct.pack('<I', 0x1FD010)
count = 0
for off in range(0x1F0000, 0x200000):
    if image[off:off+1] == b'\xe8':
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel
        if target_va == 0x1FD010:
            va = BASE + off
            print(f"  CALL from 0x{va:08X} (RVA=0x{off:X})")
            count += 1
            # Show context
            for insn in md.disasm(image[max(0,off-50):off+5], BASE + max(0,off-50)):
                if insn.address >= va - 30:
                    print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
    if count >= 5:
        break

if count == 0:
    print("  No direct callers found")
    # Search broader
    print("  Searching broader range...")
    for off in range(0, 0x400000):
        if image[off:off+1] == b'\xe8':
            rel = struct.unpack_from('<i', image, off+1)[0]
            target_va = off + 5 + rel
            if target_va == 0x1FD010:
                va = BASE + off
                print(f"  CALL from 0x{va:08X} (RVA=0x{off:X})")
                count += 1
        if count >= 5:
            break
