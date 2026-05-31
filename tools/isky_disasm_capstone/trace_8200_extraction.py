#!/usr/bin/env python3
"""
Find the function boundaries for 0x40808F, 0x408E18, 0x408EB9 and trace callers.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def find_func_end(start_off, max_search=0x8500):
    """Find the first RET after start_off."""
    for end in range(start_off + 10, max_search):
        if image[end:end+1] == b'\xc3':
            return end
    return None

def disasm_func(start_off, end_off, label_map=None):
    """Disassemble a function with global var highlights."""
    code = image[start_off:end_off+1]
    for insn in md.disasm(code, BASE + start_off):
        addr = insn.address
        rel = addr - BASE
        op_str = insn.op_str
        highlights = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    highlights.append(f"G=0x{disp:08X}")
        hl = "  *** " + " ".join(highlights) if highlights else ""
        marker = ""
        if label_map and addr in label_map:
            marker = f"  <<< {label_map[addr]}"
        print(f"    0x{addr:08X}:+0x{rel-start_off:05X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# 1. Find actual boundaries of 0x40808F function
# ============================================================
print("=== Searching for function containing 0x40808F ===\n")

# First, find the prologue before 0x40808F
# 0x40808C = ret 0x14, so the function after starts at 0x40808F
# Scan for prologue near 0x40808F
for off in range(0x8080, 0x80A0):
    if image[off:off+3] == b'\x55\x8b\xec':
        print(f"Prologue at 0x{BASE+off:08X}")

# 0x40808F doesn't start with push ebp; mov ebp, esp
# Let's check the actual bytes
print("\nBytes at 0x40808F-0x408095:")
for i in range(0x808F, 0x8096):
    print(f"  0x{0x408000+i:08X}: 0x{image[i]:02X}")

# Check what's at 0x408093
print("\nBytes at 0x408090-0x4080A0:")
for i in range(0x8090, 0x80A1):
    print(f"  0x{0x408000+i:08X}: 0x{image[i]:02X}")

# ============================================================
# 2. Disassemble 0x40808F extended to find where it ends
# ============================================================
print("\n\n=== Disassembly from 0x40808F (looking for RET) ===\n")
off = 0x808F
count = 0
for insn in md.disasm(image[off:off+2000], BASE + off):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    highlights = []
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                highlights.append(f"G=0x{disp:08X}")
    hl = "  *** " + " ".join(highlights) if highlights else ""
    marker = ""
    if addr == 0x4082E7: marker = "  <<< CALL 0x408E3C"
    elif addr == 0x4082F6: marker = "  <<< CALL 0x408E18"
    print(f"    0x{addr:08X}:+0x{rel-off:05X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
    if insn.mnemonic == 'ret':
        if count > 20:  # Skip the first few RETs that might be internal
            print(f"    ^^^ Final RET at 0x{addr:08X}")
            break
    count += 1
    if count > 400:
        print("    ... (truncated, too many instructions)")
        break

# ============================================================
# 3. Disassemble 0x408E18 (MIN handler)
# ============================================================
print("\n\n=== Function at 0x408E18 (MIN handler) ===\n")
end = find_func_end(0x8E18, 0x9000)
if end:
    disasm_func(0x8E18, end, {})

# ============================================================
# 4. Disassemble 0x408EB9
# ============================================================
print("\n\n=== Function at 0x408EB9 ===\n")
end = find_func_end(0x8EB9, 0x9100)
if end:
    disasm_func(0x8EB9, end, {})

# ============================================================
# 5. The caller at 0x4019DB — what function contains this?
# ============================================================
print("\n\n=== Function containing 0x4019DB (caller of 0x40808F) ===\n")
for start in range(0x1800, 0x19DB):
    if image[start:start+3] == b'\x55\x8b\xec':
        end = find_func_end(start, 0x2000)
        if end:
            print(f"Function: 0x{BASE+start:08X} to 0x{BASE+end:08X}\n")
            code = image[start:end+1]
            for insn in md.disasm(code, BASE + start):
                addr = insn.address
                rel = addr - BASE
                op_str = insn.op_str
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                marker = ""
                if addr == 0x4019DB: marker = "  <<< CALL 0x40808F"
                print(f"    0x{addr:08X}:+0x{rel-start:05X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")
                if rel - start > 400:
                    print("    ... (truncated)")
                    break
        break

# ============================================================
# 6. Who calls the function containing 0x408E18? (search for calls to 0x408E18)
# ============================================================
print("\n\n=== All callers of 0x408E18 (FULL context) ===\n")
for off in range(0, 0x400000 - 5):
    if image[off] == 0xE8:
        rel = struct.unpack_from('<i', image, off+1)[0]
        target_va = off + 5 + rel + BASE
        if target_va == 0x408E18:
            va = BASE + off
            print(f"  CALL from 0x{va:08X} (offset 0x{off:06X}):")
            for insn in md.disasm(image[max(0,off-200):off+5], BASE + max(0,off-200)):
                addr = insn.address
                highlights = []
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.disp:
                        disp = op.mem.disp
                        if 0x00C90000 <= disp <= 0x00CB0000:
                            highlights.append(f"G=0x{disp:08X}")
                hl = "  *** " + " ".join(highlights) if highlights else ""
                print(f"    0x{addr:08X}: {insn.mnemonic:<12s} {insn.op_str}{hl}")
            print()
