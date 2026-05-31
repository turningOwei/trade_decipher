#!/usr/bin/env python3
"""
Key finding: At 0x4082B8 there is:
  lea eax, [eax + eax*2]         ; eax = eax * 3
  call dword ptr [eax*4 + 0xb52068]  ; jump table dispatch

This is the extraction handler dispatch. Need to:
1. Read the jump table at 0xB52068
2. Find the function that contains 0x4082B8 (find its prologue)
3. Find who calls this function
4. Also trace function 0x408E18 (wasn't disassembled)
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ============================================================
# 1. Read jump table at 0xB52068
# ============================================================
print("=== Jump table at 0xB52068 (extraction handlers) ===\n")
pos = 0xB52068 - BASE
for i in range(32):
    off = pos + i * 4
    if off + 4 <= len(image):
        u32 = struct.unpack_from('<I', image, off)[0]
        print(f"  [{i:2d}] 0x{BASE+off:08X}: 0x{u32:08X}")

# ============================================================
# 2. Find prologue before 0x4082B8 — this is the function containing it
# ============================================================
print("\n\n=== Searching for function containing 0x4082B8 ===\n")

# Scan backwards from 0x4082B8 for a prologue
last_prologue = None
for off in range(0x8100, 0x82B8):
    if image[off:off+3] == b'\x55\x8b\xec':
        last_prologue = off
    # Also look for other common prologue patterns
    if image[off:off+2] == b'\x55\x8b':
        # Check if it's mov ebp, esp
        if off + 3 < len(image) and image[off+2] == 0xEC:
            pass  # already caught above
    if image[off:off+1] == b'\x55' and image[off+1:off+2] == b'\x8b':
        if off + 3 < len(image) and image[off+2] == 0xEC:
            pass  # already caught above

if last_prologue:
    print(f"Prologue at 0x{BASE+last_prologue:08X}")
    # Find RET after 0x4082B8
    func_end = None
    for off in range(0x82B8, 0x8400):
        if image[off:off+1] == b'\xc3':
            func_end = off
            break
    if func_end:
        print(f"Function: 0x{BASE+last_prologue:08X} to 0x{BASE+func_end:08X}\n")

        code = image[last_prologue:func_end+1]
        for insn in md.disasm(code, BASE + last_prologue):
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
            if addr == 0x4082B8: marker = "  <<< JUMP TABLE DISPATCH"
            elif addr == 0x4082E7: marker = "  <<< CALL 0x408E3C"
            elif addr == 0x4082F6: marker = "  <<< CALL 0x408E18"
            elif addr == BASE + last_prologue: marker = "  <<< FUNCTION START"
            elif addr == BASE + func_end: marker = "  <<< RET"
            print(f"    0x{addr:08X}:+0x{rel-last_prologue:05X}: {insn.mnemonic:<12s} {op_str}{hl}{marker}")

# ============================================================
# 3. Also check: maybe there's a push ebp without mov ebp, esp
# ============================================================
print("\n\n=== Scanning for push ebp before 0x4082B8 ===\n")
for off in range(0x8100, 0x82B8):
    if image[off:off+1] == b'\x55':
        # Check what follows
        nxt = image[off+1]
        if nxt == 0x8B:  # push ebp; mov ...
            print(f"  0x{BASE+off:08X}: push ebp; mov ...")
        elif nxt == 0x53:  # push ebp; push ebx
            print(f"  0x{BASE+off:08X}: push ebp; push ebx")
        elif nxt == 0x56:  # push ebp; push esi
            print(f"  0x{BASE+off:08X}: push ebp; push esi")
        elif nxt == 0x57:  # push ebp; push edi
            print(f"  0x{BASE+off:08X}: push ebp; push edi")

# ============================================================
# 4. Who calls the function at the prologue found above?
# ============================================================
if last_prologue:
    target = BASE + last_prologue
    print(f"\n\n=== Callers of function at 0x{target:08X} ===\n")
    found = False
    for off in range(0, 0x400000 - 5):
        if image[off] == 0xE8:
            rel = struct.unpack_from('<i', image, off+1)[0]
            target_va = off + 5 + rel + BASE
            if target_va == target:
                found = True
                va = BASE + off
                print(f"CALL to 0x{target:08X} from 0x{va:08X}:")
                for insn in md.disasm(image[max(0,off-100):off+5], BASE + max(0,off-100)):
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
    if not found:
        print(f"  No direct callers found for 0x{target:08X}")
        print("  Function may be called indirectly via function pointer")

# ============================================================
# 5. Function at 0x408E18 — FULL disassembly
# ============================================================
print("\n\n=== Function at 0x408E18 (FULL, re-checking bytes) ===\n")
off = 0x8E18
print(f"Bytes at 0x408E18-0x408E20: {' '.join(f'{image[i]:02x}' for i in range(0x8E18, 0x8E21))}")

func_end = None
for end in range(off+10, 0x8F00):
    if image[end:end+1] == b'\xc3':
        func_end = end
        break

if func_end:
    code = image[off:func_end+1]
    for insn in md.disasm(code, BASE + off):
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
        print(f"    0x{addr:08X}:+0x{rel-0x8E18:05X}: {insn.mnemonic:<12s} {op_str}{hl}")
else:
    print("  No RET found within search range")

# ============================================================
# 6. The caller at 0x4019DB area — this is in the entry point region
#    Let's check what's at 0x401000 area (typical entry point)
# ============================================================
print("\n\n=== Entry point analysis ===\n")
# Find the actual entry point by looking at the PE header
e_lfanew = struct.unpack_from('<I', image, 0x3C)[0]
print(f"PE header at offset 0x{e_lfanew:04X}")
entry_point_rva = struct.unpack_from('<I', image, e_lfanew + 0x28)[0]
print(f"Entry point RVA: 0x{entry_point_rva:08X}")
print(f"Entry point VA: 0x{BASE + entry_point_rva:08X}")

# Disassemble from entry point
ep_off = entry_point_rva
code = image[ep_off:ep_off+200]
print(f"\nEntry point code:")
for insn in md.disasm(code, BASE + ep_off):
    print(f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}")
