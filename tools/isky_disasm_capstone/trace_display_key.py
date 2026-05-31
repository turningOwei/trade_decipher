#!/usr/bin/env python3
"""
Disassemble the key display functions found via format string refs.
Focus on:
1. Time format function (0x47264E area)
2. Display function cluster (0x5FDxxx-0x5FEC82 area)
3. The function containing most format string refs
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def find_real_function_start(addr_rva):
    """Scan backwards to find real function prologue with larger range."""
    for i in range(addr_rva, max(0, addr_rva - 10000), -1):
        if image[i:i+3] == b'\x55\x89\xe5':  # push ebp; mov ebp, esp
            return i
        if image[i:i+1] == b'\x55' and i+3 < addr_rva:
            if image[i+1:i+3] == b'\x8b\xec':  # push ebp; mov ebp, esp (alternate encoding)
                return i
    return None

def find_real_function_end(addr_rva):
    """Scan forward to find real function end, tracking call/ret balance."""
    depth = 0
    for i in range(addr_rva, min(len(image), addr_rva + 100000)):
        if image[i:i+1] == b'\xe8':  # call
            pass  # don't track depth for calls, they return
        elif image[i:i+2] == b'\xc3':  # ret
            if depth <= 0:
                return i
        elif image[i:i+2] == b'\xc2':  # ret N
            if depth <= 0:
                return i
        # Simple approach: find first ret after we leave the main block
        # Look for ret that follows pop/pop/leave pattern
        if image[i:i+1] == b'\x5d':  # pop ebp
            if i+2 < len(image) and image[i+1:i+3] in [b'\xc3', b'\xc2']:
                return i+1
            if i+3 < len(image) and image[i+1:i+4] in [b'\x5b\x5e\x5f']:
                pass
    return None

# KEY TARGETS:
# 1. Time format: 0x47264E
# 2. Signed float cluster: 0x468318, 0x468487
# 3. Display cluster: 0x5FD1xx, 0x5FE0xx, 0x5FE1xx, 0x5FE5xx, 0x5FEBxx

targets = [
    (0x47264E, "time format"),
    (0x468318, "signed float"),
    (0x468487, "float 2dp ld"),
    (0x46E2FA, "compact float"),
    (0x5FD121, "display cluster start"),
    (0x5FD301, "display cluster"),
    (0x5FE072, "display cluster 2"),
    (0x5FE13F, "signed float 2"),
    (0x5FE526, "signed float 3"),
    (0x5FEB9B, "signed float 4"),
]

for target_rva, desc in targets:
    va = BASE + target_rva
    func_start = find_real_function_start(target_rva)
    if func_start is None:
        print(f"\n  {desc}: Could not find function start near 0x{va:08X}")
        continue

    func_end = find_real_function_end(func_start)
    if func_end is None:
        func_end = min(len(image), func_start + 5000)

    start_va = BASE + func_start
    print(f"\n\n{'='*80}")
    print(f"=== {desc}: Function 0x{start_va:08X} (rva=0x{func_start:X}, size={func_end-func_start}) ===")
    print(f"{'='*80}\n")

    code = image[func_start:func_end+1]
    for insn in md.disasm(code, start_va):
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
                elif 0x00900000 <= disp <= 0x00B00000:
                    highlights.append(f"DATA=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""

        # Highlight format strings
        if insn.mnemonic == 'push':
            for op in insn.operands:
                if op.type == X86_OP_IMM and 0x600000 <= op.value.imm - BASE <= 0x700000:
                    str_rva = op.value.imm - BASE
                    s = image[str_rva:str_rva+30]
                    if b'\x00' in s:
                        text = s[:s.find(b'\x00')].decode('ascii', errors='replace')
                        hl += f"  <<< FORMAT: {text}"

        if insn.mnemonic == 'ret':
            print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}  <<< RET")
        else:
            print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {op_str}{hl}")
