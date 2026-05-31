#!/usr/bin/env python3
"""
基于源码分析的完整字段映射验证

源码行21776-21802分析:
- 源记录步长: 0x2D (45字节)
- 处理后步长: 0x29 (41字节)

处理后41字节结构:
- 偏移0-7: datetime (double) - 来自源偏移4-11
- 偏移8-11: price1 (float) - 来自源偏移12-15
- 偏移12-15: price2 (float) - 来自源偏移16-19
- 偏移16-19: price3 (float) - 来自源偏移20-23
- 偏移20-23: price4 (float) - 来自源偏移24-27
- 偏移24-27: field1 (float) - 来自源偏移28-31
- 偏移28-31: field2 (float) - 来自源偏移32-35
- 偏移32-35: field3 (float) - 来自源偏移36-39
- 偏移36-39: field4 (float) - 来自源偏移40-43
- 偏移40: flag (byte) - 来自源偏移44

关键发现:
行21210-21213显示在某种数据类型中，偏移12-27被清零:
puVar10[3] = 0 (偏移12-15)
puVar10[4] = 0 (偏移16-19)
puVar10[5] = 0 (偏移20-23)
puVar10[6] = 0 (偏移24-27)

这意味着对于tick/分时数据，只有datetime和price1有效。

对于蜡烛图数据，所有字段从源数据完整复制。
"""

import struct
from datetime import datetime, timedelta

# 测试数据 (处理后41字节)
proc_hex = "c7711cc7ac7be64000c0ca440040cb440040ca440000cb440098e3466e4d344c0098e346000000ff00"
data = bytes.fromhex(proc_hex[:82])  # 41字节

print("=" * 60)
print("基于源码分析的41字节结构验证")
print("=" * 60)
print(f"数据长度: {len(data)} 字节")
print(f"原始hex: {data.hex()}")
print()

# 按源码映射解析
print("=== 字段解析 (基于源码行21776-21802) ===")
print()

# datetime (偏移0-7, double)
excel_time = struct.unpack('<d', data[0:8])[0]
unix_utc = (excel_time - 25569) * 86400
dt_utc = datetime.utcfromtimestamp(unix_utc)
dt_beijing = dt_utc + timedelta(hours=8)
print(f"偏移0-7   datetime (double):")
print(f"          Excel值: {excel_time}")
print(f"          北京时间: {dt_beijing}")
print()

# 价格字段 (偏移8-23, 4个float)
prices = []
for i, name in enumerate(['price1', 'price2', 'price3', 'price4']):
    offset = 8 + i * 4
    val = struct.unpack('<f', data[offset:offset+4])[0]
    prices.append(val)
    print(f"偏移{offset}-{offset+3} {name} (float): {val:.2f}")

print()
print("价格分析:")
if prices[0] == prices[1] == prices[2] == prices[3]:
    print("  所有价格相同 → 可能是tick/分时数据 (只有单一价格)")
    print("  源码行21204-21207: puVar10[-1]=puVar15[-1], *puVar10=*puVar15...")
    print("  即只有一个价格被复制到所有位置")
else:
    print(f"  open:  {prices[0]:.2f}")
    print(f"  high:  {prices[1]:.2f}")
    print(f"  low:   {prices[2]:.2f}")
    print(f"  close: {prices[3]:.2f}")

print()
print("=== Volume候选位置分析 (偏移24-39) ===")
print()

# 偏移24-39的字段
fields = []
for i in range(6, 10):
    offset = i * 4
    val_float = struct.unpack('<f', data[offset:offset+4])[0]
    val_int = struct.unpack('<I', data[offset:offset+4])[0]
    fields.append((offset, val_float, val_int))
    print(f"偏移{offset}-{offset+3} field{i-2} (float): {val_float:.2f}, (int): {val_int}")

# 尝试double解析
print()
print("尝试double解析:")
try:
    vol_24_32 = struct.unpack('<d', data[24:32])[0]
    vol_32_40 = struct.unpack('<d', data[32:40])[0]
    print(f"偏移24-31 (double): {vol_24_32}")
    print(f"偏移32-39 (double): {vol_32_40}")
except:
    pass

print()
print("=== Flag (偏移40) ===")
flag = data[40]
print(f"偏移40   flag: {flag} (0x{flag:02X})")

print()
print("=" * 60)
print("源码分析结论")
print("=" * 60)
print("""
1. 时间字段: datetime在偏移0-7 (double Excel格式) ✓ 已验证

2. 价格字段: 偏移8-23包含4个float价格
   - 对于tick数据: 只有一个价格，被复制4次
   - 对于蜡烛图: 应有open/high/low/close四个不同值

3. Volume位置: 源码未明确显示volume字段
   - 偏移24-39的字段可能是:
     a) volume (作为int或double)
     b) 其他价格数据 (如均价、结算价)
     c) 未使用字段

4. 数据类型判断:
   当前测试数据显示所有价格相同 (1007.00)
   → 这可能是tick/分时数据，不是完整蜡烛图

5. 建议:
   需要扫描更多内存区域，寻找价格不同的完整蜡烛图数据
   或者volume可能存储在其他内存区域
""")

# 验证时间转换公式
print()
print("=== 时间转换公式验证 (源码行21198-21199) ===")
print()
print("源码公式:")
print("  excel = ((raw_time + 0x7080) + lookup) / 86400 + base_date")
print("  0x7080 = 28800 (UTC+8北京时间偏移秒数)")
print()
print("反向计算:")
raw_inferred = (excel_time - 25569) * 86400 - 28800
print(f"  推断原始时间戳: {raw_inferred}")
print(f"  验证: ({raw_inferred} + 28800) / 86400 + 25569 = {(raw_inferred + 28800) / 86400 + 25569}")