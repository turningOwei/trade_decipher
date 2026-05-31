#!/usr/bin/env python3
"""
根据源码分析，追踪 MIN.DY2 加载函数的完整逻辑。

重点：
1. 文件加载函数如何读取 45 字节记录（4字节头 + 41字节数据）
2. 4 字节头是如何被解析/分离的
3. 时间信息是如何存储或计算的

从反汇编中找到关键函数的完整代码路径。
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
    data = f.read()

base = 0x400000
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(rva, max_bytes=5000):
    """Disassemble a code range with detailed analysis."""
    offset = rva
    code = data[offset:offset + max_bytes]

    print(f"\n{'='*80}")
    print(f"Code at RVA 0x{rva:06X} ({max_bytes} bytes)")
    print(f"{'='*80}")

    call_targets = []
    xrefs_to_globals = []

    for insn in md.disasm(code, base + rva):
        # Track calls
        if insn.mnemonic == 'call':
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    call_targets.append((insn.address, op.value.imm))

        # Track global variable access
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                if op.mem.base == 0 and op.mem.scale == 1 and op.mem.disp > 0xC00000:
                    addr = op.mem.disp
                    if op.mem.index == 0:
                        xrefs_to_globals.append((insn.address, addr, insn.mnemonic))

        # Only print interesting instructions
        if insn.mnemonic in ('call', 'jmp', 'ret', 'retn'):
            print(f"  0x{insn.address:08X}: {insn.mnemonic:<8} {insn.op_str}")
        elif any('0xc9' in insn.op_str.lower() or '0xca' in insn.op_str.lower()
                 for _ in [1]):
            # Check if it accesses known globals
            op_str = insn.op_str.lower()
            for addr_hex, name in [
                ('c9ef50', 'MIN_buf'), ('c9ef24', 'rec_cnt'), ('c9ef28', 'MIN_flg'),
                ('c9ef54', 'fld_idx'), ('c9ef58', 'data_sz'), ('c9ef1c', 'swap'),
                ('c9eb68', 'f_off'), ('c9eb60', 'pos'), ('c9eb58', 'buf'),
                ('c9eb64', 'sz_lim'), ('c9ebf8', 'rec_buf'), ('c9eea8', 'lut'),
            ]:
                if addr_hex in op_str:
                    print(f"  0x{insn.address:08X}: {insn.mnemonic:<8} {insn.op_str:<35} <<< {name}")
                    break

    print(f"\n  Calls made:")
    for addr, target in call_targets[:30]:
        target_rva = target - base
        print(f"    0x{addr:08X} -> 0x{target:08X} (RVA 0x{target_rva:06X})")

# The parser function at 0x409E66 - disassemble with more context
# But first, find what calls it
print("Searching for functions that reference parser globals...")
print("And looking for the function that handles the 4-byte record header")

# Let's trace from the entry point (0x406339) through the call chain
disasm_range(0x406339, max_bytes=350)  # Entry point

# The main loop
disasm_range(0x4058AD, max_bytes=1500)  # Main processing loop

# Let's also look at the data region handling
# The header says data_offset = 0x560200, data starts at 0x565400
# The gap 0x560200 to 0x565400 = 0x5200 bytes
# Let's look at what code handles this gap
disasm_range(0x409E66, max_bytes=1800)  # Parser (header + field index)
