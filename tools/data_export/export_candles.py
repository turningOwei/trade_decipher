#!/usr/bin/env python3
"""
isky.exe 蜡烛图数据导出工具
解析内存中的蜡烛数据并导出为CSV格式

数据结构:
- 处理后记录: 41字节 (stride 0x29)
- 原始记录: 45字节
"""

import struct
import csv
from datetime import datetime, timedelta
from pathlib import Path

# Excel日期基准 (1899-12-30, 但Excel有bug认为1900-01-01是1)
# 对于Unix时间转换: Excel_day = (unix_ts - 28800) / 86400 + 25569
EXCEL_BASE = 25569  # 1970-01-01对应的Excel天数
BEIJING_OFFSET = 28800  # UTC+8 偏移秒数

def excel_to_datetime(excel_days: float) -> datetime:
    """
    将Excel日期格式转换为Python datetime
    公式: unix_ts = (excel_days - 25569) * 86400 + 28800
    """
    unix_ts = (excel_days - EXCEL_BASE) * 86400 + BEIJING_OFFSET
    try:
        return datetime.fromtimestamp(unix_ts)
    except (OSError, ValueError):
        # 处理超出范围的日期
        return datetime.min

def parse_processed_record(data: bytes) -> dict:
    """
    解析41字节的处理后蜡烛记录
    结构:
      0-7:   datetime (double, Excel格式)
      8-11:  open (float)
      12-15: high (float)
      16-19: low (float)
      20-23: close (float)
      24-31: volume (double)
      32-40: padding/flag (9字节)
    """
    if len(data) < 41:
        return None

    # 解析字段
    excel_time = struct.unpack('<d', data[0:8])[0]
    open_price = struct.unpack('<f', data[8:12])[0]
    high_price = struct.unpack('<f', data[12:16])[0]
    low_price = struct.unpack('<f', data[16:20])[0]
    close_price = struct.unpack('<f', data[20:24])[0]
    volume = struct.unpack('<d', data[24:32])[0]
    flag = data[32] if len(data) > 32 else 0

    # 转换时间
    dt = excel_to_datetime(excel_time)

    return {
        'datetime_excel': excel_time,
        'datetime': dt.strftime('%Y-%m-%d %H:%M:%S') if dt != datetime.min else 'INVALID',
        'open': open_price,
        'high': high_price,
        'low': low_price,
        'close': close_price,
        'volume': volume,
        'flag': flag,
        'raw_hex': data.hex()
    }

def parse_raw_record(data: bytes) -> dict:
    """
    解析45字节的原始蜡烛记录
    结构 (根据分析):
      0:     marker (0xAC 或 0xAD)
      1-4:   unknown
      5-8:   step_counter (step × 0x05B05B06)
      9-12:  open (float)
      13-16: high (float)
      17-20: low (float)
      21-24: close (float)
      25-32: volume (double)
      33-44: padding
    """
    if len(data) < 45:
        return None

    marker = data[0]
    if marker not in (0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF):
        # 可能不是有效的记录开始
        pass

    # 尝试解析
    try:
        step_counter = struct.unpack('<I', data[5:9])[0]
        open_price = struct.unpack('<f', data[9:13])[0]
        high_price = struct.unpack('<f', data[13:17])[0]
        low_price = struct.unpack('<f', data[17:21])[0]
        close_price = struct.unpack('<f', data[21:25])[0]
        volume = struct.unpack('<d', data[25:33])[0]
    except:
        return None

    # 从step_counter推断时间
    # step_counter = step × 0x05B05B06 (95443718)
    step = step_counter // 95443718 if step_counter > 0 else 0

    return {
        'marker': marker,
        'step_counter': step_counter,
        'step': step,
        'open': open_price,
        'high': high_price,
        'low': low_price,
        'close': close_price,
        'volume': volume,
        'raw_hex': data.hex()
    }

def hex_to_bytes(hex_line: str) -> bytes:
    """
    从hex dump行提取字节
    格式: ADDRESS | HEXDATA | ASCII
    """
    # 移除地址部分
    if '|' in hex_line:
        parts = hex_line.split('|')
        if len(parts) >= 2:
            hex_data = parts[1].strip()
            # 移除空格
            hex_data = hex_data.replace(' ', '')
            return bytes.fromhex(hex_data)
    return bytes()

def read_hex_dump(filepath: str) -> bytes:
    """
    读取hex dump文件并返回原始字节
    """
    data = bytearray()

    with open(filepath, 'r', encoding='utf-8') as f:
        for line in f:
            # 跳过注释和空行
            if line.startswith(';') or line.strip() == '':
                continue

            bytes_data = hex_to_bytes(line.strip())
            data.extend(bytes_data)

    return bytes(data)

def export_candles_to_csv(records: list, output_path: str, record_type: str = 'processed'):
    """
    导出蜡烛数据到CSV
    """
    if not records:
        print(f"没有记录可导出")
        return

    fieldnames = list(records[0].keys())

    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

    print(f"导出 {len(records)} 条记录到: {output_path}")

def main():
    """主函数"""
    base_path = Path("e:/vsCodeWorkspace/trade_decipher/data/export/memory_dump")
    output_path = Path("e:/vsCodeWorkspace/trade_decipher/data/export/candles")

    # 创建输出目录
    output_path.mkdir(parents=True, exist_ok=True)

    print("=== 蜡烛图数据导出工具 ===")

    # 1. 解析处理后的数据 (41字节)
    print("\n解析处理后蜡烛数据 (41字节/条)...")
    processed_hex = base_path / "candle_processed.hex"

    if processed_hex.exists():
        data = read_hex_dump(str(processed_hex))
        print(f"读取 {len(data)} 字节")

        records = []
        stride = 41

        for i in range(0, len(data) - stride, stride):
            record = parse_processed_record(data[i:i+stride])
            if record and record['datetime'] != 'INVALID':
                records.append(record)

        # 导出到CSV
        csv_file = output_path / "candles_processed.csv"
        export_candles_to_csv(records, str(csv_file), 'processed')

        # 显示样本数据
        if records:
            print("\n样本数据 (前5条):")
            for i, r in enumerate(records[:5]):
                print(f"  [{i}] {r['datetime']} | O:{r['open']:.2f} H:{r['high']:.2f} L:{r['low']:.2f} C:{r['close']:.2f} V:{r['volume']:.0f}")

            print(f"\n时间范围:")
            dates = [r['datetime'] for r in records if r['datetime'] != 'INVALID']
            if dates:
                print(f"  开始: {min(dates)}")
                print(f"  结束: {max(dates)}")

    # 2. 解析原始数据 (45字节)
    print("\n解析原始蜡烛数据 (45字节/条)...")
    raw_hex = base_path / "candle_raw.hex"

    if raw_hex.exists():
        data = read_hex_dump(str(raw_hex))
        print(f"读取 {len(data)} 字节")

        records = []
        stride = 45

        for i in range(0, len(data) - stride, stride):
            record = parse_raw_record(data[i:i+stride])
            if record:
                records.append(record)

        # 导出到CSV
        csv_file = output_path / "candles_raw.csv"
        export_candles_to_csv(records, str(csv_file), 'raw')

        # 显示marker统计
        markers = {}
        for r in records:
            m = r['marker']
            markers[m] = markers.get(m, 0) + 1

        print("\nMarker统计:")
        for m, count in sorted(markers.items()):
            print(f"  0x{m:02X}: {count} 条")

    # 3. 尝试直接从进程内存读取更多数据
    print("\n=== 导出完成 ===")
    print(f"输出目录: {output_path}")

if __name__ == "__main__":
    main()