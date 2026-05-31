#!/usr/bin/env python3
"""
Find the function containing 0x40A368 (where 0xC9EF24 is set) by
scanning for RET instructions and function boundaries.

Also trace the jump table at 0x40A4AB for field type dispatch.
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
# 1. Find RET instructions before 0xA368 to locate function boundary
# ============================================================
print("=== RET instructions between 0xA000 and 0xA368 ===\n")
rets = []
for off in range(0xA000, 0xA368):
    if image[off:off+1] == b'\xc3':
        rets.append(off)
        print(f"  RET at 0x{BASE+off:08X} (+0x{off-0xA000:04X} from 0xA000)")

# Find RETNs (ret with imm)
for off in range(0xA000, 0xA368):
    if image[off:off+1] == b'\xc2':
        ret_size = struct.unpack_from('<H', image, off+1)[0]
        rets.append(off)
        print(f"  RETN {ret_size} at 0x{BASE+off:08X} (+0x{off-0xA000:04X})")

# The last RET before 0xA368 marks the end of the previous function
# The next RET after that marks the end of the function containing 0xA368
if rets:
    last_ret_before = max(r for r in rets if r < 0xA368)
    print(f"\nLast RET before 0xA368: 0x{BASE+last_ret_before:08X}")

# ============================================================
# 2. Find the function start (nearest push ebp; mov ebp, esp after last RET)
# ============================================================
if rets:
    last_ret_before = max(r for r in rets if r < 0xA368)
    print(f"\n=== Function containing 0x40A368 (after RET at 0x{BASE+last_ret_before:08X}) ===\n")

    # Find function start after last RET
    func_start = None
    for off in range(last_ret_before+1, 0xA368):
        if image[off:off+3] == b'\x55\x8b\xec':
            func_start = off
            break

    if func_start:
        print(f"Function starts at: 0x{BASE+func_start:08X}")
        # Find the RET after 0xA368
        ret_after = None
        for off in range(0xA368, min(0xA368+500, 0x400000)):
            if image[off:off+1] == b'\xc3':
                ret_after = off
                break
            if image[off:off+1] == b'\xc2':
                ret_after = off
                break

        end = ret_after if ret_after else 0xA368+500
        code = image[func_start:end+5]
        for insn in md.disasm(code, BASE + func_start):
            addr = insn.address
            rel = addr - BASE
            op_str = insn.op_str
            highlights = []
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.disp:
                    disp = op.mem.disp
                    if 0x00C90000 <= disp <= 0x00CB0000:
                        highlights.append(f"G=0x{disp:08X}")
                    if 0x00A00000 <= disp <= 0x00B60000:
                        highlights.append(f"D=0x{disp:08X}")
            hl = "  *** " + " ".join(highlights) if highlights else ""
            if insn.mnemonic.startswith('ret'):
                print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
                break
            if highlights or addr == BASE + 0xA368:
                pass
            print(f"    0x{addr:08X}:+0x{rel-func_start:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 3. Jump table at 0x40A4AB (field type dispatch)
# ============================================================
print("\n\n=== Jump table at 0x40A4AB ===\n")
pos = 0xA4AB - BASE
for off in range(pos, pos+100, 4):
    if off < len(image):
        u32 = struct.unpack_from('<I', image, off)[0]
        va = BASE + off
        print(f"  [0x{off-pos:03X}] 0x{va:08X}: 0x{u32:08X}")

# ============================================================
# 4. String references near 0x40A4D7 (jump table base for field type)
# ============================================================
print("\n\n=== Data at 0x40A4D7 (field type jump base) ===\n")
pos = 0xA4D7 - BASE
for off in range(pos, pos+40):
    if off < len(image):
        byte = image[off]
        va = BASE + off
        print(f"  0x{va:08X}: 0x{byte:02X} ({byte})")
