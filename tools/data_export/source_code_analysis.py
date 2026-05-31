#!/usr/bin/env python3
"""
基于源码分析的完整数据处理逻辑

源码显示41字节记录结构:
- puVar10[0-9]: 10个4字节字段
- puVar10+10: 1字节flag

从行77197-77208等代码推断字段映射:
块0-1 (偏移0-7): datetime (double)
块2 (偏移8-11): 价格1
块3 (偏移12-15): 价格2
块4 (偏移16-19): 价格3
块5 (偏移20-23): 价格4
块6 (偏移24-27): 价格5/量1
块7 (偏移28-31): 价格6/量2
块8 (偏移32-35): 量3
块9 (偏移36-39): 量4
偏移40: flag

时间转换公式 (行21198-21199):
excel_time = ((raw_time + 28800) + lookup) / 86400 + base_date
"""

import struct
from datetime import datetime, timedelta

# 测试实际数据
proc_hex = "c7711cc7ac7be64000c0ca440040cb440040ca440000cb440098e3466e4d344c0098e346000000ff00"
data = bytes.fromhex(proc_hex[:82])  # 41字节

print("=== 基于41字节结构的分析 ===")
print(f"数据长度: {len(data)} 字节")
print(f"原始hex: {data.hex()}")
print()

# 分成4字节块
chunks = []
for i in range(0, 40, 4):
    chunk = data[i:i+4]
    chunks.append(chunk)
    val_int = struct.unpack('<I', chunk)[0]
    val_float = struct.unpack('<f', chunk)[0]
    print(f"块{i//4} (偏移{i}): hex={chunk.hex()}, int={val_int}, float={val_float:.2f}")

print()
print("=== datetime解析 ===")
excel_time = struct.unpack('<d', data[0:8])[0]
unix_utc = (excel_time - 25569) * 86400
dt_utc = datetime.utcfromtimestamp(unix_utc)
dt_beijing = dt_utc + timedelta(hours=8)
print(f"Excel值: {excel_time}")
print(f"UTC时间: {dt_utc}")
print(f"北京时间: {dt_beijing}")

print()
print("=== 价格解析 ===")
# 块2-5 作为float
prices = []
for i in range(2, 6):
    val = struct.unpack('<f', chunks[i])[0]
    prices.append(val)
    print(f"块{i} 价格: {val:.2f}")

print(f"open: {prices[0]:.2f}")
print(f"high: {prices[1]:.2f}")
print(f"low: {prices[2]:.2f}")
print(f"close: {prices[3]:.2f}")

print()
print("=== 块6-9 分析 ===")
# 尝试解析为double (volume)
vol_double = struct.unpack('<d', data[24:32])[0]
vol_double2 = struct.unpack('<d', data[32:40])[0]
print(f"块6-7 as double: {vol_double}")
print(f"块8-9 as double: {vol_double2}")

# 块6-9单独作为float
for i in range(6, 10):
    val = struct.unpack('<f', chunks[i])[0]
    print(f"块{i} as float: {val:.2f}")

print()
print("=== flag解析 ===")
flag = data[40]
print(f"flag: {flag}")

print()
print("=== 结论 ===")
print("""
基于源码和数据分析:
1. datetime (偏移0-7): double, Excel格式 ✓
2. open (偏移8-11): float ✓
3. high (偏移12-15): float ✓
4. low (偏移16-19): float ✓
5. close (偏移20-23): float ✓
6. 块6-9 (偏移24-39): 可能是:
   - 成交量相关数据
   - 或其他技术指标
   - 需要更多上下文分析

volume字段需要从其他数据源获取，或分析块6-9的具体含义。
""")

# 验证时间转换公式
print("=== 时间转换公式验证 ===")
# excel = (raw + 28800) / 86400 + 25569
# 反向: raw = (excel - 25569) * 86400 - 28800

raw_inferred = (excel_time - 25569) * 86400 - 28800
print(f"推断原始时间戳: {raw_inferred}")
print(f"验证: ({raw_inferred} + 28800) / 86400 + 25569 = {(raw_inferred + 28800) / 86400 + 25569}")