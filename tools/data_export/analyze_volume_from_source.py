#!/usr/bin/env python3
"""
基于源码 FUN_00594fc0 的完整字段映射分析

源码关键行 (301507-301521, 301583-301604):
- 源步长: 0x2d (45字节)
- 目标步长: 0x29 (41字节)

源数据45字节结构 (基于源码分析):
- 偏移0-7: datetime原始值 (double)
- 偏移8-11: 价格 (float)
- 偏移12-15: 成交量相关 (float, 会累加)
- 偏移16-19: 未使用?
- 偏移20-23: 成交量相关 (float, 会累加)
- 偏移24-27: 某值 (float)
- 偏移28-43: 其他数据
- 偏移44: flag (byte)

目标41字节结构:
- 偏移0-7: datetime (double Excel格式)
- 偏移8-11: open/high/low/close相关 (float)
- 偏移12-15: 累加值1 (float)
- 偏移16-19: 累加值2 (float)
- 偏移20-23: 某值 (float)
- 偏移24-27: 某值 (float)
- 偏移28-39: 其他
- 偏移40: flag (byte)

关键发现:
源码行301602-301604显示:
  pfVar6[1] = *(float *)((int)param_2 + 0xc) + pfVar6[1];  // 累加源偏移12
  pfVar6[2] = *(float *)(param_2 + 3) + pfVar6[2];         // 累加源偏移12 (同位置)
  pfVar6[3] = *(float *)((int)param_2 + 0x14);             // 源偏移20

这表明:
- 源偏移12是成交量 (累加计算)
- 源偏移20是某值 (直接赋值)

对于原始tick数据转换 (行301508-301517):
  pdVar2[-2] = *(double *)(pfVar6 + -3);  // datetime: 源偏移0
  fVar8 = pfVar6[-1];                       // 价格: 源偏移8
  *(float *)(pdVar2 + -1) = fVar8;         // open = 价格
  *(float *)((int)pdVar2 + -4) = fVar8;    // high = 价格
  *(float *)pdVar2 = fVar8;                // low = 价格
  *(float *)((int)pdVar2 + 4) = fVar8;     // close = 价格
  *(float *)(pdVar2 + 1) = *pfVar6;        // 源偏移12 (成交量?)
  *(float *)((int)pdVar2 + 0xc) = pfVar6[3]; // 源偏移24
  *(float *)(pdVar2 + 2) = pfVar6[2];      // 源偏移20
  *(undefined1 *)(pdVar2 + 3) = 0;         // flag=0

目标41字节最终结构:
- 偏移0-7: datetime (double)
- 偏移8-11: open (float)
- 偏移12-15: high (float) - 但原始转换时=open
- 偏移16-19: low (float) - 但原始转换时=open
- 偏移20-23: close (float) - 但原始转换时=open
- 偏移24-27: volume累加? (float)
- 偏移28-31: 源偏移24的值 (float)
- 偏移32-35: 源偏移20的值 (float)
- 偏移36-39: 未使用
- 偏移40: flag (byte)

注意: pdVar2是double*指针, pdVar2+1 = 偏移+8字节
重新计算:
  pdVar2[-2] = 偏移-16 (相对于某基准)
  pdVar2[-1] = 偏移-8
  pdVar2[0] = 偏移0
  pdVar2[1] = 偏移8
  pdVar2[2] = 偏移16
"""

import struct
from datetime import datetime, timedelta

# 测试数据
proc_hex = "c7711cc7ac7be64000c0ca440040cb440040ca440000cb440098e3466e4d344c0098e346000000ff00"
data = bytes.fromhex(proc_hex[:82])

print("=" * 70)
print("基于源码 FUN_00594fc0 的字段映射分析")
print("=" * 70)

# datetime
excel_time = struct.unpack('<d', data[0:8])[0]
unix_utc = (excel_time - 25569) * 86400
dt_utc = datetime.utcfromtimestamp(unix_utc)
dt_beijing = dt_utc + timedelta(hours=8)
print(f"\n偏移0-7   datetime (double Excel): {dt_beijing}")

# 价格字段 - 作为OHLC
open_p = struct.unpack('<f', data[8:12])[0]
high_p = struct.unpack('<f', data[12:16])[0]
low_p = struct.unpack('<f', data[16:20])[0]
close_p = struct.unpack('<f', data[20:24])[0]

print(f"\n偏移8-11  open (float): {open_p:.2f}")
print(f"偏移12-15 high (float): {high_p:.2f}")
print(f"偏移16-19 low (float): {low_p:.2f}")
print(f"偏移20-23 close (float): {close_p:.2f}")

# 成交量相关字段
field_24 = struct.unpack('<f', data[24:28])[0]
field_28 = struct.unpack('<f', data[28:32])[0]
field_32 = struct.unpack('<f', data[32:36])[0]
field_36 = struct.unpack('<f', data[36:40])[0]

field_24_int = struct.unpack('<I', data[24:28])[0]
field_28_int = struct.unpack('<I', data[28:32])[0]

print(f"\n偏移24-27 field1 (float): {field_24:.2f}, (int): {field_24_int}")
print(f"偏移28-31 field2 (float): {field_28:.2f}, (int): {field_28_int}")
print(f"偏移32-35 field3 (float): {field_32:.2f}")
print(f"偏移36-39 field4 (float): {field_36:.2f}")

flag = data[40]
print(f"\n偏移40    flag: {flag}")

print("\n" + "=" * 70)
print("成交量分析")
print("=" * 70)

# 检查偏移24的值是否可能是成交量
print(f"""
当前导出的"volume"来自偏移28-31:
  float值: {field_28:.2f}
  int值: {field_28_int}

这个值 ({field_28_int}) 约为1.27亿，明显不是实际成交量。

实际期货成交量分析:
  - 股指期货IF: 每分钟成交量通常几百到几千手
  - 商品期货: 每分钟成交量几十到几百手
  - 合理的成交量范围: 1 ~ 100,000

偏移24的值分析:
  float值: {field_24:.2f}
  int值: {field_24_int}

  {field_24:.2f} 作为成交量(hand) = 可能是合理的值
  {field_24_int} 作为成交量 = {field_24_int} 手，也是合理的范围

源码分析结论:
  根据源码行301514: *(float *)(pdVar2 + 1) = *pfVar6;
  - *pfVar6 是源偏移12的值
  - pdVar2 + 1 是目标偏移8

  但这是pdVar2作为double指针，pdVar2+1=+8字节
  实际上pdVar2[1]对应的是偏移8的位置

  源码中成交量累加:
  pfVar6[1] = *(float *)((int)param_2 + 0xc) + pfVar6[1];
  这表示源偏移12的值被累加到目标中

  所以成交量可能存储在:
  1. 目标偏移24-27 (源偏移12的累加值)
  2. 或者需要单独计算 (累计成交量差值)
""")

print("\n" + "=" * 70)
print("建议的volume解析方式")
print("=" * 70)
print("""
1. 如果数据是完整蜡烛图:
   volume应该在偏移24-27 (float值 {field_24:.2f})

2. 如果数据是从tick聚合的:
   volume可能是累计值，需要计算差值

3. 验证方法:
   检查偏移24的值在不同记录中的变化
   如果是成交量，相邻记录的volume应该累加或相近
""")