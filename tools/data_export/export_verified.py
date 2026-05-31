#!/usr/bin/env python3
"""
验证数据结构并正确导出
根据反编译代码分析:
41字节结构:
- 0-7: datetime (double)
- 8-11: open (float)
- 12-15: high (float)
- 16-19: low (float)
- 20-23: close (float)
- 24-31: 未知 (可能是其他价格数据)
- 32-39: volume (double)
- 40: flag (1字节)
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timezone, timedelta

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
SECONDS_PER_DAY = 86400

def excel_to_datetime(excel_days: float) -> datetime:
    """正确转换Excel时间"""
    unix_utc = (excel_days - EXCEL_BASE) * SECONDS_PER_DAY
    try:
        return datetime.fromtimestamp(unix_utc)
    except:
        return None

def parse_and_verify(data: bytes) -> dict:
    """解析并验证41字节记录"""
    if len(data) < 41:
        return None

    try:
        # datetime
        excel_time = struct.unpack('<d', data[0:8])[0]
        if excel_time < 25569 or excel_time > 100000:
            return None

        dt = excel_to_datetime(excel_time)
        if dt is None:
            return None

        # open, high, low, close
        open_p = struct.unpack('<f', data[8:12])[0]
        high_p = struct.unpack('<f', data[12:16])[0]
        low_p = struct.unpack('<f', data[16:20])[0]
        close_p = struct.unpack('<f', data[20:24])[0]

        # 价格合理性检查
        if open_p <= 0 or close_p <= 0 or open_p > 100000:
            return None
        if high_p < low_p or high_p <= 0:
            return None

        # volume (double at offset 32-39)
        volume = struct.unpack('<d', data[32:40])[0]

        # 检查volume合理性 (成交量应该>0且<某个上限)
        if volume < 0 or volume > 1e15:
            # 可能volume在偏移24-31
            volume2 = struct.unpack('<d', data[24:32])[0]
            if volume2 > 0 and volume2 < 1e15:
                volume = volume2
            else:
                # 也可能volume存储为整数
                vol_int = struct.unpack('<I', data[24:28])[0]
                if vol_int > 0:
                    volume = vol_int
                else:
                    volume = 0

        # flag
        flag = data[40]

        return {
            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
            'open': round(open_p, 2),
            'high': round(high_p, 2),
            'low': round(low_p, 2),
            'close': round(close_p, 2),
            'volume': int(volume) if volume > 0 and volume < 1e12 else 0,
            'flag': flag,
            'raw_debug': data.hex()[:60]  # 用于调试
        }
    except:
        return None

def export_verified():
    """导出验证后的数据"""
    if not HAS_PYMEM:
        print("需要pymem")
        return

    print("=== 验证数据结构并导出 ===")

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    base_addr = 0x0621BFD0
    chunk_size = 0x100000

    try:
        data = pm.read_bytes(base_addr, chunk_size)
    except:
        chunk_size = 0x10000
        data = pm.read_bytes(base_addr, chunk_size)

    all_records = []
    stride = 41

    for i in range(0, len(data) - stride, stride):
        record = parse_and_verify(data[i:i+stride])
        if record:
            all_records.append(record)

    # 去重
    seen = set()
    unique = []
    for r in all_records:
        key = (r['datetime'], r['open'], r['close'])
        if key not in seen:
            seen.add(key)
            unique.append(r)

    unique.sort(key=lambda x: x['datetime'])

    # 导出
    output_path = Path("e:/vsCodeWorkspace/trade_decipher/export")
    csv_file = output_path / "isky_candles_verified.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume', 'flag']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in unique:
            # 只写入指定字段
            row = {k: r[k] for k in fieldnames}
            writer.writerow(row)

    print(f"\n导出: {csv_file}")
    print(f"记录数: {len(unique)}")

    # 调试：显示第一条记录的原始数据
    print("\n调试信息:")
    if unique:
        r = unique[0]
        print(f"第一条记录:")
        print(f"  datetime: {r['datetime']}")
        print(f"  open: {r['open']}")
        print(f"  high: {r['high']}")
        print(f"  low: {r['low']}")
        print(f"  close: {r['close']}")
        print(f"  volume: {r['volume']}")
        print(f"  flag: {r['flag']}")

        # 时间分布
        hour_counts = {}
        for r in unique:
            hour = int(r['datetime'].split()[1].split(':')[0])
            hour_counts[hour] = hour_counts.get(hour, 0) + 1

        print("\n时间分布:")
        for hour in sorted(hour_counts.keys()):
            count = hour_counts[hour]
            print(f"  {hour:02d}:00: {count} 条")

        # 统计
        dates = [r['datetime'] for r in unique]
        print(f"\n时间范围: {min(dates)} ~ {max(dates)}")

    pm.close_process()

if __name__ == "__main__":
    export_verified()