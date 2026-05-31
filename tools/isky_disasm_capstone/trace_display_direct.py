#!/usr/bin/env python3
"""
Compute actual call targets from format string refs,
then disassemble those call targets and trace backwards to the real display functions.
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
# 1. Compute call targets from format string refs
# ============================================================
print("=== Call targets from format string refs ===\n")

refs_with_desc = [
    (0x07264E, "time format"),
    (0x068318, "signed float"),
    (0x068487, "float 2dp ld"),
    (0x06E2FA, "compact float"),
    (0x1FD121, "display cluster"),
    (0x1FE13F, "display cluster 2"),
    (0x1FE526, "display cluster 3"),
    (0x1FEB9B, "display cluster 4"),
]

call_targets = set()
for ref_rva, desc in refs_with_desc:
    # Pattern: push <addr> (5 bytes) + push eax (1 byte) + call rel (5 bytes)
    # OR: push <addr> (5 bytes) + jmp short (2 bytes) + call rel (5 bytes)
    va = BASE + ref_rva

    # Check for call at +6 (push eax at +5)
    call_off = ref_rva + 5
    if image[call_off:call_off+1] == b'\xe8':
        rel = struct.unpack_from('<i', image, call_off+1)[0]
        target = call_off + 5 + rel
        call_targets.add(target)
        print(f"  {desc} at 0x{va:08X}: call at +5 -> target 0x{target+BASE:08X}")
    elif image[call_off:call_off+1] == b'\x50':
        # push eax, check for call at +6
        call_off2 = ref_rva + 6
        if image[call_off2:call_off2+1] == b'\xe8':
            rel = struct.unpack_from('<i', image, call_off2+1)[0]
            target = call_off2 + 5 + rel
            call_targets.add(target)
            print(f"  {desc} at 0x{va:08X}: push eax, call at +6 -> target 0x{target+BASE:08X}")
        elif image[call_off2:call_off2+1] == b'\xeb':
            # jmp short, check for call after
            jmp_disp = image[call_off2+1]
            call_off3 = call_off2 + 2 + jmp_disp
            if image[call_off3:call_off3+1] == b'\xe8':
                rel = struct.unpack_from('<i', image, call_off3+1)[0]
                target = call_off3 + 5 + rel
                call_targets.add(target)
                print(f"  {desc} at 0x{va:08X}: push eax, jmp, call at +{call_off3-ref_rva} -> target 0x{target+BASE:08X}")
            else:
                print(f"  {desc} at 0x{va:08X}: push eax, jmp, then: {' '.join(f'{image[call_off3+i]:02x}' for i in range(6))}")
        else:
            print(f"  {desc} at 0x{va:08X}: push eax, then: {' '.join(f'{image[call_off2+i]:02x}' for i in range(6))}")
    elif image[call_off:call_off+1] == b'\xeb':
        # jmp short
        jmp_disp = image[call_off+1]
        call_off2 = call_off + 2 + jmp_disp
        if image[call_off2:call_off2+1] == b'\xe8':
            rel = struct.unpack_from('<i', image, call_off2+1)[0]
            target = call_off2 + 5 + rel
            call_targets.add(target)
            print(f"  {desc} at 0x{va:08X}: jmp at +5, call at +{call_off2-ref_rva} -> target 0x{target+BASE:08X}")
        else:
            print(f"  {desc} at 0x{va:08X}: jmp at +5, then: {' '.join(f'{image[call_off2+i]:02x}' for i in range(6))}")
    else:
        print(f"  {desc} at 0x{va:08X}: after push: {' '.join(f'{image[call_off+i]:02x}' for i in range(6))}")

# ============================================================
# 2. Disassemble the sprintf wrapper function
# ============================================================
print("\n\n=== Disassemble sprintf wrapper (common target) ===\n")
for target in sorted(call_targets):
    print(f"  Target: 0x{target+BASE:08X} (RVA=0x{target:X})")
    # Disassemble 20 instructions
    code = image[target:target+100]
    for insn in md.disasm(code, BASE + target):
        print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")

# ============================================================
# 3. Now find WHO CALLS into this display area
#    Search for all calls that target addresses near the format string refs
# ============================================================
print("\n\n=== Finding callers of the display area ===\n")

# Search for calls targeting area around 0x1FD000-0x200000
# This is a large area, so let's focus on the time format function area first
# which is at 0x07264E

# Find the function that contains the time format ref
# Scan backwards from the ref to find a call that jumps HERE (i.e., find who references us)
# OR scan forwards to find the function's start

# Alternative: find all CALL instructions that target within +/-0x100 of each ref
print("\nSearching for calls near time format ref (0x07264E area)...")
for off in range(0x72000, 0x73000):
    if image[off:off+1] == b'\xe8':
        rel = struct.unpack_from('<i', image, off+1)[0]
        target = off + 5 + rel
        if abs(target - 0x7264E) < 200:
            print(f"  CALL at 0x{off+BASE:08X} -> target 0x{target+BASE:08X}")

print("\nSearching for calls near display cluster refs (0x1FD000-0x1FF000)...")
for off in range(0x1FD000, 0x1FF000):
    if image[off:off+1] == b'\xe8':
        rel = struct.unpack_from('<i', image, off+1)[0]
        target = off + 5 + rel
        # Check if any of our refs are near this target
        for ref_rva, desc in refs_with_desc:
            if abs(target - ref_rva) < 200:
                print(f"  CALL at 0x{off+BASE:08X} -> target 0x{target+BASE:08X} (near {desc} ref)")
                break

# ============================================================
# 4. Disassemble the area just BEFORE the first format string ref
#    in each cluster to find the actual function start
# ============================================================
print("\n\n=== Disassemble before display cluster (0x1FD000-0x1FD200) ===\n")
code = image[0x1FD000:0x1FD200]
for insn in md.disasm(code, BASE + 0x1FD000):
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
    marker = ""
    if insn.mnemonic in ['push', 'mov'] and rva <= 0x1FD010:
        # Check if this looks like a function prologue
        if insn.mnemonic == 'push' and 'ebp' in op_str:
            marker = "  <<< PROLOGUE"
        elif insn.mnemonic == 'mov' and 'esp' in op_str:
            marker = "  <<< MOV EBP,ESP"
    print(f"    0x{addr:08X}:+0x{rva-0x1FD000:05X}: {insn.mnemonic:<12s} {op_str}{fmt_ref}{marker}")
