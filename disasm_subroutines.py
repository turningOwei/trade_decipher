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

# The helper 0x4090CA called by both handlers
disasm_full(image, 0x90CA, 2000, "helper 0x90CA - data fetch/extraction")

# The helper 0x409A8E called after data fetch
disasm_full(image, 0x9A8E, 2000, "helper 0x9A8E - post-fetch processing")

# The helper 0x409B44 called by 5MIN handler
disasm_full(image, 0x9B44, 2000, "helper 0x9B44 - called by 5MIN")

# The 0x408DB4 helper called by 0x8D2E
disasm_full(image, 0x8DB4, 1500, "helper 0x8DB4 - called by 0x8D2E")

# The 0x408388 helper called in the processing loop
disasm_full(image, 0x8388, 1000, "helper 0x8388 - called in processing loop")

# The dispatch table area around 0xB52060
print("\n\n=== Dispatch / Lookup table at 0xB52060 ===")
for i in range(0, 0x40, 4):
    addr = 0xB52060 + i
    offset = addr - BASE
    if offset + 4 <= len(image):
        val = struct.unpack('<I', image[offset:offset+4])[0]
        print(f"    [0x{addr:08X}] = 0x{val:08X}")

# Also read raw bytes around 0xB52062 (word accesses at +0x60..+0x66)
print("\n=== Word data at 0xB52060 area ===")
for i in range(0, 0x10, 2):
    addr = 0xB52060 + i
    offset = addr - BASE
    if offset + 2 <= len(image):
        val = struct.unpack('<H', image[offset:offset+2])[0]
        print(f"    word [0x{addr:08X}] = 0x{val:04X} ({val})")
