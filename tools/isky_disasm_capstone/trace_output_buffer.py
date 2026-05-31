#!/usr/bin/env python3
"""
Trace the exact output buffer from the bit-stream extraction functions.

Function 0x4086AB (called from jump table):
  - At +0x10E: reads byte from [esi+0x30 + edx + 2]
  - At +0x111: XOR with shifted value from [esi+0x40]
  - At +0x112: AND with [esi+0x4C] → lookup table index
  - At +0x115: word lookup from [ecx + eax*2] → decoded value
  - At +0x117: writes word to [output_buffer + index*2]

Function 0x408996: similar but with different constants

The key question: what is [esi+0x3C]? It's the OUTPUT BUFFER pointer.
And [esi+0x2C] is a mask. [esi+0x38] is the output offset.

The output is WORD (16-bit) values. These are NOT float32.
So there must be a CONVERSION step somewhere that turns these words into float32.

Let's trace:
1. What format are the decoded WORD values?
2. Where does the conversion to float32 happen?
3. How does the output buffer connect to the data at 0x565400?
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
# 1. Function 0x408FA9 (called from 0x408760 and 0x408A9E)
#    This is called after bit extraction with specific parameters
# ============================================================
print("=== Function 0x408FA9 (post-extraction processing) ===\n")
code = image[0x8FA9:0x8FA9+200]
for insn in md.disasm(code, BASE + 0x8FA9):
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
    if insn.mnemonic == 'ret' and rel - 0x8FA9 > 30:
        print(f"    0x{addr:08X}:+0x{rel-0x8FA9:04X}: {insn.mnemonic:<12s} {op_str}{hl}  <-- RET")
        break
    print(f"    0x{addr:08X}:+0x{rel-0x8FA9:04X}: {insn.mnemonic:<12s} {op_str}{hl}")

# ============================================================
# 2. Function 0x40867B (called from 0x4084E6)
# ============================================================
print("\n\n=== Function 0x40867B (buffer finalize?) ===\n")
code = image[0x867B:0x867B+100]
for insn in md.disasm(code, BASE + 0x867B):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    print(f"    0x{addr:08X}:+0x{rel-0x867B:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == 'ret' and rel - 0x867B > 20:
        print("    <-- RET")
        break

# ============================================================
# 3. Function 0x408644 (called from 0x4084A9 and 0x4084CC)
# ============================================================
print("\n\n=== Function 0x408644 (buffer management) ===\n")
code = image[0x8644:0x8644+60]
for insn in md.disasm(code, BASE + 0x8644):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    print(f"    0x{addr:08X}:+0x{rel-0x8644:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == 'ret' and rel - 0x8644 > 10:
        print("    <-- RET")
        break

# ============================================================
# 4. Function 0x4084F5 (called from multiple extraction functions)
# ============================================================
print("\n\n=== Function 0x4084F5 (bit refill) ===\n")
code = image[0x84F5:0x84F5+80]
for insn in md.disasm(code, BASE + 0x84F5):
    addr = insn.address
    rel = addr - BASE
    op_str = insn.op_str
    print(f"    0x{addr:08X}:+0x{rel-0x84F5:04X}: {insn.mnemonic:<12s} {op_str}")
    if insn.mnemonic == 'ret' and rel - 0x84F5 > 10:
        print("    <-- RET")
        break

# ============================================================
# 5. The context structure offsets used across all extraction functions
# ============================================================
print("\n\n=== Context structure offsets used in extraction ===")
print("  [esi+0x00]: pointer to ???")
print("  [esi+0x04]: state counter (set to 0x71 at 0x408203)")
print("  [esi+0x08]: output buffer pointer")
print("  [esi+0x0C]: ???")
print("  [esi+0x10]: ???")
print("  [esi+0x14]: input offset / bit position")
print("  [esi+0x18]: ???")
print("  [esi+0x20]: ???")
print("  [esi+0x24]: buffer size / limit")
print("  [esi+0x2C]: mask value")
print("  [esi+0x30]: data buffer pointer")
print("  [esi+0x38]: output offset")
print("  [esi+0x3C]: output buffer pointer (word array)")
print("  [esi+0x40]: shifted value accumulator")
print("  [esi+0x44]: ???")
print("  [esi+0x4C]: AND mask for lookup index")
print("  [esi+0x50]: shift count")
print("  [esi+0x54]: ???")
print("  [esi+0x58]: record count / state")
print("  [esi+0x5C]: ???")
print("  [esi+0x64]: current position counter")
print("  [esi+0x68]: ???")
print("  [esi+0x6C]: remaining bits / count")
print("  [esi+0x70]: ???")
print("  [esi+0x78]: ???")
print("  [esi+0x7C]: jump table index")
print("  [esi+0x80]: flag")
