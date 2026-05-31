from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
import struct

BASE = 0x00400000
with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_full(image, offset, max_bytes=3000, name=""):
    code = image[offset:offset+max_bytes]
    func_base = BASE + offset
    print(f"\n{'='*60}")
    print(f"=== Function {hex(BASE+offset)} ({name}) ===")
    print(f"{'='*60}")
    for insn in md.disasm(code, func_base):
        line = f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}"
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp
                if 0x00C90000 <= disp <= 0x00CB0000:
                    line += f"  ; GLOBAL 0x{disp:08X}"
                elif 0x00400000 <= disp <= 0x00D00000 and insn.mnemonic in ("push","mov","lea","cmp","add","or","and"):
                    if disp < len(image):
                        try:
                            chunk = image[disp:disp+20]
                            if all(32 <= b < 127 for b in chunk if b != 0):
                                line += f"  ; STRING? {chunk.decode('ascii', errors='replace')[:20]}"
                        except: pass
            if op.type == X86_OP_IMM:
                imm = op.imm
                if 0x00C90000 <= imm <= 0x00CB0000:
                    line += f"  ; GLOBAL 0x{imm:08X}"
                if imm >= BASE and insn.mnemonic == "call":
                    line += f"  ; CALL -> 0x{imm:08X}"
        if insn.mnemonic == "ret":
            print(line)
            print(f"    --- END at +0x{insn.address - func_base:X} bytes ({insn.address - func_base} bytes total) ---")
            return
        print(line)
    print(f"    --- NO RET found within {max_bytes} bytes ---")

# Most important: MIN handler 0x408E3C
disasm_full(image, 0x8E3C, 3000, "MIN data handler - THE CORE DECODER")

# Also important: the 5MIN handler at 0x408E18
disasm_full(image, 0x8E18, 1000, "5MIN handler")

# Data decode functions called by 0x408122
disasm_full(image, 0x8D2E, 1500, "data decode 0x8D2E")
disasm_full(image, 0x83CE, 1500, "data decode 0x83CE")

# Data processing loop (0x408200 area)
print("\n\n=== Data processing loop (0x408200 area) ===")
code = image[0x8200:0x8400]
func_base = BASE + 0x8200
for insn in md.disasm(code, func_base):
    line = f"    0x{insn.address:08X}: {insn.mnemonic:<12s} {insn.op_str}"
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp:
            disp = op.mem.disp
            if 0x00C90000 <= disp <= 0x00CB0000:
                line += f"  ; GLOBAL 0x{disp:08X}"
        if op.type == X86_OP_IMM:
            imm = op.imm
            if 0x00C90000 <= imm <= 0x00CB0000:
                line += f"  ; GLOBAL 0x{imm:08X}"
            if imm >= BASE and insn.mnemonic == "call":
                line += f"  ; CALL -> 0x{imm:08X}"
    if insn.mnemonic == "ret" and insn.address - func_base > 0x100:
        print(line)
        print(f"    --- END at +0x{insn.address - func_base:X} ---")
        break
    print(line)
