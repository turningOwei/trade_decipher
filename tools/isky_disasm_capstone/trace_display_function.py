#!/usr/bin/env python3
"""
Find format string references and disassemble the functions using them.
Targeted approach: find string addresses first, then search for xrefs.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# Step 1: Find format string addresses
FORMAT_STRINGS = [
    ("%02d:%02d %4d", "time format"),
    ("%.7g", "compact float"),
    ("%.2lf", "float 2dp (ld variant)"),
    ("%+.2f", "signed float 2dp"),
    ("%.2f", "float 2dp"),
    ("%ld", "long int"),
    ("%d", "int"),
]

print("=== Format string addresses ===\n")
str_addrs = {}
for pattern, desc in FORMAT_STRINGS:
    idx = image.find(pattern.encode())
    if idx != -1:
        va = BASE + idx
        str_addrs[desc] = va
        print(f"  {desc}: 0x{va:08X} (rva=0x{idx:06X}) -> \"{pattern}\"")
    else:
        print(f"  {desc}: NOT FOUND")

# Step 2: Find xrefs - search for push <addr> where addr matches any format string
# We scan the code section only (up to ~0x400000)
print("\n\n=== Cross-references to format strings ===\n")
xrefs = {}  # addr -> list of function addrs
for off in range(0, 0x400000 - 5):
    if image[off:off+1] == b'\x68':  # push imm32
        addr = struct.unpack_from('<I', image, off+1)[0]
        for desc, str_addr in str_addrs.items():
            if addr == str_addr:
                va = BASE + off
                if desc not in xrefs:
                    xrefs[desc] = []
                xrefs[desc].append(va)
                print(f"  {desc}: ref at 0x{va:08X} (push 0x{addr:08X})")

# Also search for lea/mov that loads string address
for off in range(0, 0x400000 - 7):
    # mov reg, imm32 or lea reg, [rip+disp] style
    if image[off:off+1] == b'\x68':
        continue
    # Check for C7 C0/C1/C2/C3: mov eax/ecx/edx/ebx, imm32
    if image[off:off+1] == b'\xc7' and off+6 <= len(image):
        modrm = image[off+1]
        if (modrm & 0xC0) == 0xC0:  # register direct
            val = struct.unpack_from('<I', image, off+2)[0]
            for desc, str_addr in str_addrs.items():
                if val == str_addr:
                    va = BASE + off
                    for insn in md.disasm(image[off:off+6], va):
                        print(f"  {desc}: ref at 0x{va:08X} ({insn.mnemonic} {insn.op_str})")

# Step 3: For each unique function, disassemble it
print("\n\n=== Disassembling functions with format string refs ===\n")

def find_function_start(addr_rva):
    """Scan backwards to find function prologue."""
    for i in range(addr_rva, max(0, addr_rva - 5000), -1):
        if image[i:i+2] == b'\x55\x89':  # push ebp; mov ebp,esp
            return i
        # Also check for push ebp; sub esp, N
        if image[i:i+1] == b'\x55' and i+3 < addr_rva:
            if image[i+1:i+2] == b'\x81' and image[i+2:i+3] == b'\xec':
                return i
            if image[i+1:i+2] == b'\x83' and image[i+2:i+3] == b'\xec':
                return i
    return None

def find_function_end(addr_rva):
    """Scan forward to find RET."""
    depth = 0
    for i in range(addr_rva, min(len(image), addr_rva + 10000)):
        if image[i:i+1] == b'\xe8':  # call
            depth += 1
        elif image[i:i+1] == b'\xc3':  # ret
            if depth == 0:
                return i
            depth -= 1
        elif image[i:i+1] == b'\xc2':  # ret N
            if depth == 0:
                return i
            depth -= 1
    return None

all_funcs = set()
for desc, addrs in xrefs.items():
    for addr in addrs:
        rva = addr - BASE
        func_start = find_function_start(rva)
        if func_start is not None:
            all_funcs.add(func_start)

print(f"Found {len(all_funcs)} unique functions:\n")
for rva in sorted(all_funcs):
    va = BASE + rva
    func_end = find_function_end(rva)
    end_str = f" -> 0x{BASE+func_end:08X}" if func_end else " -> (no RET found)"
    print(f"  Function 0x{va:08X}{end_str}")

# Disassemble each function
count = 0
for rva in sorted(all_funcs):
    va = BASE + rva
    func_end = find_function_end(rva)
    if func_end is None:
        continue

    code = image[rva:func_end+1]
    print(f"\n\n{'='*80}")
    print(f"=== Function 0x{va:08X} (rva=0x{rva:X}, size={func_end-rva+1} bytes) ===")
    print(f"{'='*80}\n")

    for insn in md.disasm(code, va):
        addr = insn.address
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
                elif 0x00A00000 <= disp <= 0x00C00000:
                    highlights.append(f"DATA=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""

        # Highlight format string references
        if insn.mnemonic == 'push':
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    for desc, str_addr in str_addrs.items():
                        if op.value.imm == str_addr:
                            hl += f"  <<< FORMAT: {desc}"

        if insn.mnemonic == 'ret':
            print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< RET")
        else:
            print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")

    count += 1
    if count >= 8:
        print(f"\n... ({len(all_funcs) - count} more functions not shown)")
        break
