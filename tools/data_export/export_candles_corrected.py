#!/usr/bin/env python3
"""
修正后的蜡烛图数据导出
时间转换公式修正:
- 存储的是UTC时间戳
- 正确公式: unix_ts = (excel - 25569) * 86400
- 北京时间 = datetime.fromtimestamp(unix_ts) (本地时区自动转换)
"""

import struct
import csv
import time
from pathlib import Path
from datetime import datetime, timezone, timedelta

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

# 正确的常量
EXCEL_BASE = 25569  # 1970-01-01 Excel天数
SECONDS_PER_DAY = 86400

def excel_to_datetime_correct(excel_days: float) -> datetime:
    """
    正确的Excel时间转换
    公式: unix_ts = (excel - 25569) * 86400  (UTC时间戳)
    北京时间 = UTC + 8小时
    """
    # 计算UTC时间戳
    unix_utc = (excel_days - EXCEL_BASE) * SECONDS_PER_DAY

    try:
        # 使用本地时区 (北京时间 UTC+8)
        dt_local = datetime.fromtimestamp(unix_utc)
        return dt_local
    except:
        return None

def parse_processed_record_correct(data: bytes) -> dict:
    """修正后的41字节记录解析"""
    if len(data) < 41:
        return None

    try:
        excel_time = struct.unpack('<d', data[0:8])[0]

        # 时间有效性检查
        if excel_time < 25569 or excel_time > 100000:
            return None

        # 使用正确的转换
        dt = excel_to_datetime_correct(excel_time)

        if dt is None:
            return None

        open_p = struct.unpack('<f', data[8:12])[0]
        high_p = struct.unpack('<f', data[12:16])[0]
        low_p = struct.unpack('<f', data[16:20])[0]
        close_p = struct.unpack('<f', data[20:24])[0]

        # 价格检查
        if open_p <= 0 or close_p <= 0 or open_p > 100000:
            return None
        if high_p < low_p:
            return None

        # volume
        vol = struct.unpack('<I', data[28:32])[0]

        return {
            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
            'open': round(open_p, 2),
            'high': round(high_p, 2),
            'low': round(low_p, 2),
            'close': round(close_p, 2),
            'volume': vol,
        }
    except:
        return None

def export_corrected_data():
    """导出修正后的数据"""
    if not HAS_PYMEM:
        print("需要pymem")
        return

    print("=== 修正后的蜡烛图导出 ===")

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    all_records = []

    # 扫描已知区域
    base_addr = 0x0621BFD0
    chunk_size = 0x100000  # 1MB

    try:
        data = pm.read_bytes(base_addr, chunk_size)
    except Exception as e:
        print(f"读取失败: {e}")
        chunk_size = 0x10000
        data = pm.read_bytes(base_addr, chunk_size)

    stride = 41
    for i in range(0, len(data) - stride, stride):
        record = parse_processed_record_correct(data[i:i+stride])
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

    # 按时间排序
    unique.sort(key=lambda x: x['datetime'])

    # 导出
    output_path = Path("e:/vsCodeWorkspace/trade_decipher/export")
    output_path.mkdir(parents=True, exist_ok=True)

    csv_file = output_path / "isky_candles_corrected.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(unique)

    print(f"\n导出完成: {csv_file}")
    print(f"记录数: {len(unique)}")

    # 统计时间分布
    hour_counts = {}
    for r in unique:
        hour = int(r['datetime'].split()[1].split(':')[0])
        hour_counts[hour] = hour_counts.get(hour, 0) + 1

    print("\n时间分布:")
    for hour in sorted(hour_counts.keys()):
        print(f"  {hour:02d}:00: {hour_counts[hour]} 条")

    # A股交易时间检查
    morning = sum(hour_counts.get(h, 0) for h in range(9, 12))
    afternoon = sum(hour_counts.get(h, 0) for h in range(13, 15))

    print(f"\nA股交易时段:")
    print(f"  上午 09-11: {morning} 条")
    print(f"  下午 13-14: {afternoon} 条")

    if unique:
        dates = [r['datetime'] for r in unique]
        print(f"\n时间范围:")
        print(f"  开始: {min(dates)}")
        print(f"  结束: {max(dates)}")

    pm.close_process()

if __name__ == "__main__":
    export_corrected_data()