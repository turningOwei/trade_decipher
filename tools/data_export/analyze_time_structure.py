#!/usr/bin/env python3
"""
基于反编译代码的时间转换分析

时间转换公式 (来自 FUN_0041c840 等):
```c
excel_time = ((raw_time + 0x7080) + lookup_table[sign]) / 86400 + base_date
```

其中:
- 0x7080 = 28800 (北京时间偏移 UTC+8)
- DAT_00a0b7b0 = 86400 (一天秒数)
- DAT_00a0d2b0 = Excel基准日期

原始记录结构中时间字段位置需要从代码推断:
- puVar15[-2] 指向原始时间戳
- puVar15是数据指针，步长为10 (int*)
"""

import struct
from datetime import datetime

# 关键常量
BEIJING_OFFSET = 28800  # 0x7080
SECONDS_PER_DAY = 86400  # DAT_00a0b7b0
EXCEL_BASE = 25569  # 可能的DAT_00a0d2b0值

def convert_time_from_raw(raw_timestamp: int) -> datetime:
    """
    从原始时间戳转换为datetime
    公式: unix_ts = raw_timestamp + 28800
         excel = unix_ts / 86400 + 25569
    """
    # 加北京时间偏移
    unix_ts = raw_timestamp + BEIJING_OFFSET

    # 如果原始值已经是Unix时间戳
    if unix_ts < 1000000000:  # 可能是相对于某个基准的秒数
        # 尝试不同的解释
        pass

    try:
        dt = datetime.fromtimestamp(unix_ts)
        return dt
    except:
        return None

def analyze_raw_record_structure():
    """
    分析原始45字节记录结构
    从反编译代码推断字段位置

    代码中:
    - puVar15[-2] 被用于时间计算
    - puVar15步长为10 (每次+10)
    - 原始记录45字节

    推断: puVar15是int指针(4字节)，puVar15[-2] = 偏移-8字节
    但原始记录开始位置需要确定
    """

    print("=== 原始记录结构分析 ===")
    print("\n从代码推断:")
    print("- puVar15[-2] 用于时间计算")
    print("- puVar15是int*指针 (步长4字节)")
    print("- puVar15[-2] = 向前8字节位置")
    print("- 原始记录45字节")

    # 测试数据
    raw_hex = "00f0f20f00d06b0f00000000000000000080014000101500a9eb3d5400000004b0055bb0"

    data = bytes.fromhex(raw_hex[:90])  # 45字节

    print(f"\n测试原始数据: {raw_hex[:90]}")
    print(f"长度: {len(data)} 字节")

    # 尝试不同位置解析时间
    positions = [0, 4, 8, 12, 16, 20, 24, 28, 32]

    print("\n尝试不同位置解析时间戳:")
    for pos in positions:
        if pos + 4 <= len(data):
            val = struct.unpack('<I', data[pos:pos+4])[0]
            dt = convert_time_from_raw(val)
            if dt:
                print(f"  位置 {pos}: 原始值={val}, 转换后={dt}")
            else:
                print(f"  位置 {pos}: 原始值={val}, 转换失败")

    # 检查处理后数据的时间字段
    print("\n=== 处理后数据时间分析 ===")
    processed_hex = "c7711cc7ac7be64000c0ca440040cb440040ca440000cb44"
    proc_data = bytes.fromhex(processed_hex)

    excel_time = struct.unpack('<d', proc_data[0:8])[0]
    print(f"处理后Excel时间: {excel_time}")

    # 反向计算原始时间戳
    # excel = (raw + 28800) / 86400 + 25569
    # raw = (excel - 25569) * 86400 - 28800
    raw_from_excel = (excel_time - EXCEL_BASE) * SECONDS_PER_DAY - BEIJING_OFFSET
    print(f"反向计算原始时间戳: {raw_from_excel}")

    dt = datetime.fromtimestamp(raw_from_excel)
    print(f"对应datetime: {dt}")

    # 但当前显示的时间是凌晨，可能公式需要调整
    print("\n=== 可能的修正 ===")
    # 如果原始时间已经是正确的Unix时间戳，只需要直接转换
    raw_as_unix = (excel_time - EXCEL_BASE) * SECONDS_PER_DAY
    print(f"如果存储为UTC: {(excel_time - EXCEL_BASE) * SECONDS_PER_DAY}")
    print(f"  UTC时间: {datetime.utcfromtimestamp(raw_as_unix)}")
    print(f"  北京时间: {datetime.utcfromtimestamp(raw_as_unix + 28800)}")

if __name__ == "__main__":
    analyze_raw_record_structure()