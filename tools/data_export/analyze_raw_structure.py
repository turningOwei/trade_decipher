#!/usr/bin/env python3
"""
直接分析原始hex数据结构
通过对比原始数据和处理后数据验证字段位置
"""

import struct
from pathlib import Path

def read_hex_dump(filepath: str) -> bytes:
    """读取hex dump文件"""
    data = bytearray()
    with open(filepath, 'r', encoding='utf-8') as f:
        for line in f:
            if line.startswith(';') or not line.strip():
                continue
            if '|' in line:
                parts = line.split('|')
                if len(parts) >= 2:
                    hex_data = parts[1].strip().replace(' ', '')
                    try:
                        data.extend(bytes.fromhex(hex_data))
                    except:
                        continue
    return bytes(data)

def analyze_raw_vs_processed():
    """对比分析原始和处理后数据"""
    base_path = Path("e:/vsCodeWorkspace/trade_decipher/data/export/memory_dump")

    # 读取处理后数据
    proc_data = read_hex_dump(str(base_path / "candle_processed.hex"))
    print(f"处理后数据: {len(proc_data)} 字节")

    # 读取原始数据
    raw_data = read_hex_dump(str(base_path / "candle_raw.hex"))
    print(f"原始数据: {len(raw_data)} 字节")

    print("\n=== 处理后数据第一条记录 (41字节) ===")
    # 第一条记录
    rec1 = proc_data[0:41]
    print(f"原始hex: {rec1.hex()}")

    # 解析各字段
    excel_time = struct.unpack('<d', rec1[0:8])[0]
    open_p = struct.unpack('<f', rec1[8:12])[0]
    high_p = struct.unpack('<f', rec1[12:16])[0]
    low_p = struct.unpack('<f', rec1[16:20])[0]
    close_p = struct.unpack('<f', rec1[20:24])[0]

    # 尝试不同位置解析volume
    vol_24_28 = struct.unpack('<f', rec1[24:28])[0]
    vol_28_32 = struct.unpack('<f', rec1[28:32])[0]
    vol_32_36 = struct.unpack('<f', rec1[32:36])[0]
    vol_24_32 = struct.unpack('<d', rec1[24:32])[0]
    vol_32_40 = struct.unpack('<d', rec1[32:40])[0]

    flag = rec1[40]

    print(f"\n字段解析:")
    print(f"  datetime (Excel): {excel_time}")
    print(f"  open: {open_p}")
    print(f"  high: {high_p}")
    print(f"  low: {low_p}")
    print(f"  close: {close_p}")
    print(f"\nVolume候选位置:")
    print(f"  偏移24-28 (float): {vol_24_28}")
    print(f"  偏移28-32 (float): {vol_28_32}")
    print(f"  偏移32-36 (float): {vol_32_36}")
    print(f"  偏移24-32 (double): {vol_24_32}")
    print(f"  偏移32-40 (double): {vol_32_40}")
    print(f"\n  flag (偏移40): {flag}")

    print("\n=== 原始数据第一条记录 (45字节) ===")
    raw_rec1 = raw_data[0:45]
    print(f"原始hex: {raw_rec1.hex()}")

    # 分析原始记录结构
    print("\n各偏移解析:")
    for offset in [0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40]:
        if offset + 4 <= len(raw_rec1):
            val_int = struct.unpack('<I', raw_rec1[offset:offset+4])[0]
            val_float = struct.unpack('<f', raw_rec1[offset:offset+4])[0]
            print(f"  偏移{offset}: int={val_int}, float={val_float:.2f}")

    # 检查marker
    marker = raw_rec1[0]
    print(f"\n  Marker (首字节): 0x{marker:02X}")

    # 分析原始时间值 (可能是step counter)
    # 从反编译代码: raw_time + 28800 → Excel
    # 反向: raw_time = (excel - 25569) * 86400 - 28800

    print("\n=== 时间转换分析 ===")
    # 处理后Excel时间
    excel_val = excel_time
    unix_utc = (excel_val - 25569) * 86400

    from datetime import datetime, timezone, timedelta
    dt_utc = datetime.fromtimestamp(unix_utc)
    dt_beijing = dt_utc + timedelta(hours=8)

    print(f"处理后Excel值: {excel_val}")
    print(f"对应UTC时间: {dt_utc}")
    print(f"对应北京时间: {dt_beijing}")

    # 原始时间值推断
    raw_time_inferred = (excel_val - 25569) * 86400 - 28800
    print(f"\n推断原始时间戳 (raw_time = excel_unix - 28800): {raw_time_inferred}")

    # 查找原始数据中可能的原始时间值
    print("\n查找原始数据中匹配的时间值:")
    for i in range(0, 40, 4):
        val = struct.unpack('<I', raw_rec1[i:i+4])[0]
        if abs(val - raw_time_inferred) < 100000:  # 差值小于100秒
            print(f"  偏移{i}: {val} (差值 {abs(val - raw_time_inferred)})")

if __name__ == "__main__":
    analyze_raw_vs_processed()