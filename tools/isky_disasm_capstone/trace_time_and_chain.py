#!/usr/bin/env python3
"""
1. Disassemble the function containing the time format ref at RVA 0x7264E
   by scanning from 0x72500 forward
2. Disassemble caller at 0x600B34 and its caller chain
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
# 1. Scan from 0x72400 forward to find the function containing 0x7264E
# ============================================================
print("=== Scanning from 0x72400 to find function boundary ===\n")

# Look for RET instructions that could mark function boundaries
rets = []
for i in range(0x72400, 0x72650):
    if image[i:i+1] == b'\xc3':
        rets.append(i)
    if image[i:i+1] == b'\xc2':
        rets.append(i)

print(f"RETs between 0x72400 and 0x72650: {[hex(r) for r in rets]}")

# The last RET before 0x7264E marks the end of the previous function
# The function containing 0x7264E starts after that RET
if rets:
    last_ret = max(r for r in rets if r < 0x7264E)
    print(f"Last RET before 0x7264E: RVA=0x{last_ret:X}")

    # Function starts after RET + 1 (or +2 for ret N)
    if image[last_ret:last_ret+1] == b'\xc2':
        func_start_rva = last_ret + 3
    else:
        func_start_rva = last_ret + 1

    print(f"Function starts at RVA=0x{func_start_rva:X}")

    # Find end of this function
    for end in range(func_start_rva, min(len(image), func_start_rva + 5000)):
        if image[end:end+1] == b'\xc3':
            func_end = end
            break
        if image[end:end+1] == b'\xc2':
            func_end = end
            break

    code = image[func_start_rva:func_end+1]
    print(f"\n=== Function 0x{BASE+func_start_rva:08X} to 0x{BASE+func_end:08X} ===\n")
    for insn in md.disasm(code, BASE + func_start_rva):
        addr = insn.address
        rva = addr - BASE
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
        marker = ""
        if rva == 0x7264E:
            marker = "  <<< TIME FORMAT REF"
        if insn.mnemonic == 'ret':
            marker = "  <<< RET"
        if insn.mnemonic == 'jmp' and '0x472890' in insn.op_str:
            marker = "  <<< JUMP TABLE DISPATCH"
        print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}{fmt_ref}{marker}")

# ============================================================
# 2. Disassemble caller at 0x600B34
# ============================================================
print("\n\n=== Caller at 0x600B34 and surrounding area ===\n")

code = image[0x200900:0x200C00]
for insn in md.disasm(code, BASE + 0x200900):
    addr = insn.address
    rva = addr - BASE
    marker = ""
    if rva == 0x200B34:
        marker = "  <<< CALL 0x600730"
    if insn.mnemonic == 'push' and 'ebp' in insn.op_str:
        marker += "  <<< PROLOGUE"
    if insn.mnemonic == 'mov' and insn.op_str == 'ebp, esp':
        marker += "  <<< MOV EBP,ESP"
    if insn.mnemonic == 'ret':
        marker = "  <<< RET"
    print(f"    0x{addr:08X}:+0x{rva-0x200900:05X}: {insn.mnemonic:<12s} {insn.op_str}{marker}")

# ============================================================
# 3. Find callers of 0x600B34's function
# ============================================================
print("\n\n=== Find callers of 0x600B34 area ===\n")

# First find the function boundary
for i in range(0x200B34, max(0, 0x200B34-3000), -1):
    if image[i:i+3] == b'\x55\x89\xe5':
        func_start = i
        print(f"Function containing 0x600B34 starts at RVA=0x{func_start:X}")
        # Find callers
        for off in range(0, 0x400000):
            if image[off:off+1] == b'\xe8':
                rel = struct.unpack_from('<i', image, off+1)[0]
                target = off + 5 + rel
                if target == func_start:
                    va = BASE + off
                    print(f"  CALL from 0x{va:08X} (RVA=0x{off:X})")
        break
    if image[i:i+4] == b'\x55\x8b\xec':
        func_start = i
        print(f"Function containing 0x600B34 starts at RVA=0x{func_start:X}")
        for off in range(0, 0x400000):
            if image[off:off+1] == b'\xe8':
                rel = struct.unpack_from('<i', image, off+1)[0]
                target = off + 5 + rel
                if target == func_start:
                    va = BASE + off
                    print(f"  CALL from 0x{va:08X} (RVA=0x{off:X})")
        break
