#!/usr/bin/env python3
"""
最终修正版蜡烛图数据导出
基于反编译代码分析:
- datetime: 偏移0-7 (double, Excel格式)
- open: 偏移8-11 (float)
- high: 偏移12-15 (float)
- low: 偏移16-19 (float)
- close: 偏移20-23 (float)
- volume: 需要进一步分析，暂时从偏移24-28推断
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timedelta

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
SECONDS_PER_DAY = 86400

def excel_to_beijing(excel_days: float) -> datetime:
    """
    Excel时间转北京时间
    公式: unix_utc = (excel - 25569) * 86400
    北京时间 = UTC + 8小时
    """
    unix_utc = (excel_days - EXCEL_BASE) * SECONDS_PER_DAY
    try:
        dt_utc = datetime.utcfromtimestamp(unix_utc)
        dt_beijing = dt_utc + timedelta(hours=8)
        return dt_beijing
    except:
        return None

def parse_record(data: bytes) -> dict:
    """解析41字节记录"""
    if len(data) < 41:
        return None

    try:
        # datetime
        excel_time = struct.unpack('<d', data[0:8])[0]
        if excel_time < 25569 or excel_time > 100000:
            return None

        dt = excel_to_beijing(excel_time)
        if dt is None:
            return None

        # 价格字段
        open_p = struct.unpack('<f', data[8:12])[0]
        high_p = struct.unpack('<f', data[12:16])[0]
        low_p = struct.unpack('<f', data[16:20])[0]
        close_p = struct.unpack('<f', data[20:24])[0]

        # 价格检查
        if open_p <= 0 or close_p <= 0:
            return None
        if open_p > 100000 or close_p > 100000:
            return None
        if high_p < low_p:
            return None

        # volume - 暂时尝试偏移24-28作为整数
        # 从分析看，这个位置是float=29132，可能不是volume
        # volume可能需要从其他数据源获取
        vol_int = struct.unpack('<I', data[24:28])[0]
        if vol_int > 1e10:
            vol_int = 0

        return {
            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
            'open': round(open_p, 2),
            'high': round(high_p, 2),
            'low': round(low_p, 2),
            'close': round(close_p, 2),
            'volume': vol_int,
        }
    except:
        return None

def export_final():
    """最终导出"""
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    print("=== 最终蜡烛图数据导出 ===")

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 扫描内存
    all_records = []
    stride = 41

    # 扫描多个区域
    regions = [
        (0x0621BFD0, 0x100000),
        (0x084C8000, 0x100000),
    ]

    for base_addr, size in regions:
        try:
            data = pm.read_bytes(base_addr, size)
            print(f"扫描 0x{base_addr:08X}: {len(data)} 字节")

            for i in range(0, len(data) - stride, stride):
                record = parse_record(data[i:i+stride])
                if record:
                    all_records.append(record)
        except Exception as e:
            print(f"读取 0x{base_addr:08X} 失败: {e}")

    # 去重排序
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
    csv_file = output_path / "isky_candles_final.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(unique)

    print(f"\n=== 导出完成 ===")
    print(f"文件: {csv_file}")
    print(f"记录数: {len(unique)}")

    if unique:
        dates = [r['datetime'] for r in unique]
        print(f"时间范围: {min(dates)} ~ {max(dates)}")

        # 时间分布统计
        hour_counts = {}
        for d in dates:
            hour = int(d.split()[1].split(':')[0])
            hour_counts[hour] = hour_counts.get(hour, 0) + 1

        print("\n时间分布:")
        for h in sorted(hour_counts.keys()):
            print(f"  {h:02d}:00 - {hour_counts[h]} 条")

        # 价格统计
        closes = [r['close'] for r in unique]
        print(f"\n收盘价范围: {min(closes):.2f} ~ {max(closes):.2f}")

    pm.close_process()

if __name__ == "__main__":
    export_final()