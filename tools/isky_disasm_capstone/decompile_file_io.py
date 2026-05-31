#!/usr/bin/env python3
"""
Targeted decompilation of the file loading path in isky_unpacked.exe.

Since the binary uses C++ virtual function dispatch (vtable calls), we need to:
1. Trace through the vtable to find actual function implementations
2. Understand the file I/O class hierarchy
3. Find where [0xC9EB68] (file_offset) should be updated

Strategy: Follow the data flow from file open → read → parse.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
    binary = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# Step 1: Find all vtable targets called from the file I/O path
# ============================================================

# In the main_loop (0x4058AD), find what functions are called
# and trace their implementations

def disasm_basic(rva, max_bytes=200):
    """Basic disassembly without comments."""
    code = binary[rva:rva + max_bytes]
    lines = []
    for insn in md.disasm(code, 0x400000 + rva):
        lines.append((insn.address, insn.mnemonic, insn.op_str))
    return lines

def find_calls(rva, max_bytes=200):
    """Find all direct calls in a code range."""
    code = binary[rva:rva + max_bytes]
    calls = []
    for insn in md.disasm(code, 0x400000 + rva):
        if insn.mnemonic == 'call':
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    calls.append((insn.address, op.value.imm))
    return calls

# ============================================================
# The key: find where data is loaded from file into the buffer
# that the main loop (0x4058AD) scans.
#
# From earlier analysis:
# - 0x406339 allocates buffer at [0xC9EB58] (64KB via alloc 0x10000)
# - 0x4058AD scans [0xC9EB58 + 0xC9EB60] for 0xFF markers
# - When position >= size, it calls a function to read more data
#
# The read function must:
# 1. Open/read the file
# 2. Store data in [0xC9EB58]
# 3. Update [0xC9EB64] with data size
# 4. Update [0xC9EB68] with cumulative file offset (THIS IS THE BUG)
# ============================================================

# Let's look at the main_loop more carefully to find the read function call
print("=" * 80)
print("Main loop (0x4058AD) - finding the data-read function call")
print("=" * 80)

# The loop checks position < size at 0x4058C4-0x4058D2
# If position >= size, it reads more data
# Let's find what function it calls

code = binary[0x4058AD:0x4058AD + 100]
for insn in md.disasm(code, 0x400000 + 0x4058AD):
    if insn.mnemonic == 'call':
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                target_rva = op.value.imm - 0x400000
                print(f"  CALL at 0x{insn.address:08X} -> 0x{op.value.imm:08X} (RVA 0x{target_rva:06X})")

# Also find indirect calls (vtable)
print("\nIndirect calls in main loop:")
for insn in md.disasm(code, 0x400000 + 0x4058AD):
    if insn.mnemonic == 'call':
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                print(f"  CALL at 0x{insn.address:08X} -> [{op.mem.disp:#x} + ...]")

# ============================================================
# Let's look at the function called at the loop boundary check
# ============================================================

# The loop at 0x4058C4 compares [0xC9EB60] < [0xC9EB64]
# If not, it calls something to read more data
# Let's trace from 0x4058C4

print(f"\n{'='*80}")
print("Loop boundary check (0x4058C4)")
print(f"{'='*80}")

code = binary[0x4058C4:0x4058C4 + 80]
for addr, mnem, ops in disasm_basic(0x4058C4, 80):
    print(f"  0x{addr:08X}: {mnem:<10} {ops}")

# ============================================================
# The CRITICAL function: what does the main loop call when
# it needs to read more data from the file?
#
# Let's look at the COMPLETE main_loop function
# ============================================================

print(f"\n{'='*80}")
print("Full main_loop disassembly (0x4058AD)")
print(f"{'='*80}")

code = binary[0x4058AD:0x4058AD + 2000]
for insn in md.disasm(code, 0x400000 + 0x4058AD):
    is_interesting = False
    comment = ""

    # Check for global variable access
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp > 0xC00000:
            for g_addr in [0xC9EB58, 0xC9EB60, 0xC9EB64, 0xC9EB68, 0xC9EF50]:
                if op.mem.disp == g_addr:
                    is_interesting = True
                    g_names = {0xC9EB58: "buf", 0xC9EB60: "pos", 0xC9EB64: "sz", 0xC9EB68: "foff", 0xC9EF50: "MIN_buf"}
                    comment = f"  ; {g_names.get(g_addr, f'0x{g_addr:06X}')}"
                    break

    if insn.mnemonic in ('call', 'ret', 'retn') or is_interesting:
        for op in insn.operands:
            if op.type == X86_OP_IMM and insn.mnemonic == 'call':
                target_rva = op.value.imm - 0x400000
                comment += f"  calls RVA 0x{target_rva:06X}"

        print(f"  0x{insn.address:08X}: {insn.mnemonic:<10} {insn.op_str:<40}{comment}")

# ============================================================
# Now let's find the actual file reading code path
# by looking at what writes to [0xC9EB64] (data size)
# and [0xC9EB60] (position reset to 0)
# ============================================================

print(f"\n{'='*80}")
print("Searching for code that writes to [0xC9EB64] (data size)")
print(f"{'='*80}")

# Common patterns for writing to [0xC9EB64]:
# mov [0xC9EB64], eax -> 89 05 64 EB C9 00
# mov [0xC9EB64], edx -> 89 15 64 EB C9 00
# mov [0xC9EB64], ecx -> 89 0D 64 EB C9 00
# etc.

target = b'\x64\xEB\xC9\x00'
pos = 0
write_count = 0
while True:
    idx = binary.find(target, pos)
    if idx == -1:
        break

    # Check preceding bytes for write instruction
    if idx >= 2:
        pre = binary[idx-2:idx]
        rva = idx - 2

        # Disassemble to see the instruction
        ins_data = binary[rva:rva+10]
        for insn in md.disasm(ins_data, 0x400000 + rva):
            if insn.mnemonic in ('mov', 'add', 'sub', 'xor', 'and', 'or') and '0xc9eb64' in insn.op_str.lower():
                print(f"  RVA 0x{rva:06X}: {insn.mnemonic} {insn.op_str}")
                write_count += 1
            elif insn.mnemonic in ('mov', 'add', 'sub') and any('0xc9eb' in insn.op_str.lower() for _ in [1]):
                # Show nearby instructions that reference our globals
                print(f"  RVA 0x{rva:06X}: {insn.mnemonic} {insn.op_str}")
                write_count += 1

    pos = idx + 1

if write_count == 0:
    print("  No direct write instructions found to 0xC9EB64.")
    print("  The value may be set through an indirect mechanism.")

# Also search for where position is reset to 0 (should be after fread)
print(f"\n{'='*80}")
print("Searching for code that resets [0xC9EB60] to 0 (position = 0)")
print(f"{'='*80}")

# Pattern: xor eax, eax; mov [0xC9EB60], eax
# Or: mov [0xC9EB60], 0
# Or: xor eax, eax at [0xC9EB60]

target2 = b'\x60\xEB\xC9\x00'
pos = 0
reset_count = 0
while True:
    idx = binary.find(target2, pos)
    if idx == -1:
        break

    if idx >= 2:
        rva = idx - 2
        ins_data = binary[rva:rva+10]
        for insn in md.disasm(ins_data, 0x400000 + rva):
            if insn.mnemonic in ('mov', 'xor', 'and') and '0xc9eb60' in insn.op_str.lower():
                print(f"  RVA 0x{rva:06X}: {insn.mnemonic} {insn.op_str}")
                reset_count += 1

    pos = idx + 1

if reset_count == 0:
    print("  No position reset found.")

# ============================================================
# Let's also search the entire binary for the known globals
# and map out which functions access them
# ============================================================

print(f"\n{'='*80}")
print("Function map: which code blocks access [0xC9EB64] (data_size)")
print(f"{'='*80}")

# Find all functions that access these globals by searching near known functions
known_funcs = [
    (0x406339, "entry/init"),
    (0x4058AD, "main_loop"),
    (0x406FB2, "file_read"),
    (0x409CE1, "file_loader"),
    (0x409D30, "read_loop"),
    (0x409E66, "parser"),
    (0x40A4EE, "magic_check"),
    (0x4060CF, "record_parser"),
    (0x406084, "data_processor"),
    (0x408E3C, "min_handler"),
]

for rva, name in known_funcs:
    code = binary[rva:rva + 2000]
    has_sz = False
    has_pos = False
    has_buf = False
    has_foff = False

    for insn in md.disasm(code, 0x400000 + rva):
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp > 0xC00000:
                if op.mem.disp == 0xC9EB64:
                    has_sz = True
                elif op.mem.disp == 0xC9EB60:
                    has_pos = True
                elif op.mem.disp == 0xC9EB58:
                    has_buf = True
                elif op.mem.disp == 0xC9EB68:
                    has_foff = True

    flags = []
    if has_buf: flags.append("buf")
    if has_pos: flags.append("pos")
    if has_sz: flags.append("sz")
    if has_foff: flags.append("foff")

    if flags:
        print(f"  0x{rva:06X} {name:20s} accesses: {', '.join(flags)}")
