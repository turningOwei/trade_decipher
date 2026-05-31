#!/usr/bin/env python3
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000

with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm(offset, max_bytes=500, label=""):
    """Disassemble code starting at offset, stop at RET or max_bytes."""
    code = image[offset:offset+max_bytes]
    print(f"\n{'='*80}")
    print(f"=== {label} VA 0x{BASE+offset:08X} (offset 0x{offset:06X}) ===")
    print(f"{'='*80}")

    for insn in md.disasm(code, BASE + offset):
        addr = insn.address
        off = addr - BASE

        # Build operand info
        op_str = insn.op_str

        # Highlight memory references to interesting addresses
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x04F00000 <= disp <= 0x04F70000:
                    op_str += f"  ; <-- DY2 DATA 0x{disp:08X}"
                elif 0x00C90000 <= disp <= 0x00CB0000:
                    op_str += f"  ; <-- GLOBAL 0x{disp:08X}"

        # Print with annotation
        prefix = ""
        if insn.mnemonic == "ret":
            prefix = " <<< FUNCTION END"
        elif insn.mnemonic.startswith("call"):
            # Resolve call target
            pass

        print(f"    0x{addr:08X}:  {insn.mnemonic:<10s} {op_str}{prefix}")

        # Stop at ret after some minimum length
        if insn.mnemonic == "ret" and off - offset > 40:
            print(f"    --- RET at +0x{off-offset:X} ---")
            break
        if insn.mnemonic == "ret" and op_str == "" and off - offset > 40:
            print(f"    --- RET at +0x{off-offset:X} ---")
            break

# Key functions from previous analysis
disasm(0xA30E, 400, "数据读取分发器")
disasm(0x82BF, 500, "MIN/5MIN处理")
disasm(0x81E2, 400, "数据解析")
disasm(0x10F06, 500, "SSE数据读取")
disasm(0x16C53F, 300, "BCD时间转换")
disasm(0x15E8, 400, "类型分发器")
disasm(0xFD128, 500, "文件加载")
