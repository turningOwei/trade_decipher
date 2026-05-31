#!/usr/bin/env python3
"""Find all code that accesses the DY2 data region (0x04F3xxxx) and trace data flow."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Step 1: Find ALL instructions that reference 0x04Fxxxxx addresses
print("=== 搜索所有 0x04Fxxxxx 内存引用 ===\n")
refs = []
code = image[0x1000:]  # Start from first section

for insn in md.disasm(code, BASE + 0x1000):
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x04F30000 <= disp <= 0x04F60000:
                refs.append((insn.address, disp, insn.mnemonic, insn.op_str))
                if len(refs) <= 60:
                    print(f"  VA 0x{insn.address:08X}: {insn.mnemonic:<10s} {insn.op_str:40s}  ; DY2@0x{disp:08X}")

print(f"\n共找到 {len(refs)} 个引用")

# Step 2: Group by address range
from collections import defaultdict
by_region = defaultdict(list)
for addr, disp, mnemonic, op_str in refs:
    region = disp & 0xFFFF0000
    by_region[region].append((addr, disp, mnemonic, op_str))

print("\n=== 按内存区域分组 ===")
for region in sorted(by_region.keys()):
    items = by_region[region]
    print(f"\n  Region 0x{region:08X}: {len(items)} references")
    # Show unique code locations
    unique_addrs = set()
    for addr, disp, mnem, ops in items[:10]:
        unique_addrs.add(addr)
    for addr in sorted(unique_addrs)[:10]:
        matching = [(d, m, o) for a, d, m, o in items if a == addr]
        for disp, mnem, ops in matching:
            print(f"    VA 0x{addr:08X}: {mnem:<10s} {ops:40s}  ; 0x{disp:08X}")

# Step 3: For each unique function, disassemble the surrounding code
print("\n\n=== 关键函数上下文 ===")
unique_funcs = set()
for addr, disp, mnem, ops in refs:
    # Find function start by looking backwards for PUSH EBP / function prologue
    func_start = find_func_start(image, addr - BASE)
    unique_funcs.add(func_start)

for func_off in sorted(unique_funcs)[:15]:
    va = BASE + func_off
    print(f"\n--- Function at VA 0x{va:08X} ---")
    disasm_func(image, func_off, 200)

def find_func_start(image, offset):
    """Find function start by looking for PUSH EBP; MOV EBP, ESP pattern."""
    for i in range(offset, max(0, offset - 2000), -1):
        if i + 2 < len(image):
            if image[i] == 0x55 and image[i+1] == 0x8B and image[i+2] == 0xEC:
                return i
    return offset

def disasm_func(image, offset, max_bytes=300):
    code = image[offset:offset+max_bytes]
    for insn in md.disasm(code, BASE + offset):
        prefix = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x04F30000 <= disp <= 0x04F60000:
                    prefix = f"  ; <<< DY2 DATA 0x{disp:08X}"
                elif 0x00C90000 <= disp <= 0x00CB0000:
                    prefix = f"  ; <<< GLOBAL 0x{disp:08X}"
        if insn.mnemonic == "ret" and insn.address - (BASE + offset) > 30:
            print(f"    0x{insn.address:08X}: {insn.mnemonic:<10s} {insn.op_str}{prefix}")
            print(f"    --- RET ---")
            return
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<10s} {insn.op_str}{prefix}")
