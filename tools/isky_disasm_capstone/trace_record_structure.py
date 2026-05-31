#!/usr/bin/env python3
"""
从源码逆向推导记录结构。
关键函数：
1. 0x5FD010 (显示): 读取 [record+0x48] 作为 double
2. 0x5FD700 (转换): 构建 [record+0x48] = 转换后的值
3. 0xA0B788: 缩放常数

记录大小 = 0x50 (80) 字节，由 0x5FD751 (add edi, 0x50) 和 0x5FD7E9 (add edx, 0x50) 确定。
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = 0x00400000
with open("f:/code/trade_decipher/data/isky_unpacked.exe", "rb") as f:
    image = f.read()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(start_rva, end_rva):
    code = image[start_rva:end_rva]
    for insn in md.disasm(code, BASE + start_rva):
        print(f"  0x{insn.address:08X}: {insn.mnemonic:12s} {insn.op_str}")

print("=" * 80)
print("1. 转换函数 0x5FD700 — 跳转表和变换逻辑")
print("=" * 80)

# The jump table dispatch values
TRANSFORM_RVA = 0x1FD700
print("\nFull disassembly:")
disasm_range(TRANSFORM_RVA, TRANSFORM_RVA + 120)

# Read the jump table at 0x5FD7F8
print("\n--- Jump table at 0x5FD7F8 (7 entries, each 4 bytes) ---")
jt_addr = 0x5FD7F8
jt_rva = 0x1FD7F8
for i in range(7):
    entry = struct.unpack_from('<I', image, jt_rva + i * 4)[0]
    target = entry - BASE
    print(f"  index {i}: 0x{entry:08X} → RVA 0x{target:06X}")

# Read the second jump table at 0x5FD808
print("\n--- Jump table at 0x5FD808 (7 entries) ---")
jt2_rva = 0x1FD808
for i in range(7):
    entry = struct.unpack_from('<I', image, jt2_rva + i * 4)[0]
    target = entry - BASE
    print(f"  index {i}: 0x{entry:08X} → RVA 0x{target:06X}")

# Read the constant at 0xA0B788
print("\n--- Constant at 0xA0B788 ---")
const_rva = 0x60B788
const_val = struct.unpack_from('<d', image, const_rva)[0]
print(f"  double = {const_val:.6f}")
const_f32 = struct.unpack_from('<f', image, const_rva)[0]
print(f"  float32 = {const_f32:.6f}")
const_hex = image[const_rva:const_rva+8].hex(' ')
print(f"  hex = {const_hex}")

# Read the display function jump tables
print("\n" + "=" * 80)
print("2. 显示函数跳转表")
print("=" * 80)

# Jump table at 0x5FD658 (display dispatch, 64 entries for field_index 0-63)
print("\n--- Jump table at 0x5FD658 (64 entries) ---")
jt3_rva = 0x1FD658
for i in range(64):
    entry = struct.unpack_from('<I', image, jt3_rva + i * 4)[0]
    target = entry - BASE
    # Group by target
    if i == 0 or i == 63 or target != struct.unpack_from('<I', image, jt3_rva + (i-1) * 4)[0] - BASE:
        print(f"  index {i:2d}: 0x{entry:08X} → RVA 0x{target:06X}")
    elif i == 1:
        print(f"  ... (same as index 0)")

# Read the display function's full logic
print("\n--- Display function 0x5FD010, key data access ---")
disasm_range(0x1FD010, 0x1FD010 + 200)

# The display function reads:
# [esi + 0x48] - double (main value)
# [esi] - dword
# [esi + 4] - dword
# [esi + 0x30] - double
# [esi + 0x38] - double (via transform, stored to [esi+0x48])
# [esi + 8] - dword (field index - 1)

print("\n" + "=" * 80)
print("3. 记录结构总结 (从源码确定)")
print("=" * 80)
print("""
记录大小: 80 字节 (0x50)
  由 0x5FD751: add edi, 0x50 和 0x5FD7E9: add edx, 0x50 确定

字段:
  +0x00: dword   (未知, 显示函数读取)
  +0x04: dword   (未知, 显示函数读取)
  +0x08: dword   (字段索引 - 1, 用于跳转表分发)
  +0x30: double  (值/缩放因子, 显示和转换函数都读取)
  +0x38: double  (价格值, 转换函数读取)
  +0x48: double  (转换后的累加值, 主要显示值)

转换逻辑 (0x5FD700):
  根据 [record+8]-1 的值分发:
    index 0: xmm0 = [record+0x38]              (直接读取)
    index 1: xmm0 = [record+0x30] + 0xA0B788   (值 + 常数)
    index 2: xmm0 = 0xA0B788 - [record+0x30]   (常数 - 值)
    index 3: xmm0 = [record+0x38] * [record+0x30] (价格 * 缩放)

  然后: [context+0xC0] += xmm0  (累加)
        [record+0x48] = xmm0   (存储结果)
""")

# Now, the 0xDAFF handler writes records to [0xC9EBF8]
# Let's trace the sub-function 0x406294 to see what it writes
print("=" * 80)
print("4. 0x406294 — 记录字段写入函数")
print("=" * 80)
disasm_range(0x5F34 + 0x360, 0x5F34 + 0x360 + 150)
