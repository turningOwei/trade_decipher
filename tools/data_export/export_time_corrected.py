#!/usr/bin/env python3
"""
基于源码分析的最终蜡烛图数据导出 - 时间转换修正版

源码时间转换公式 (行21198-21199):
excel = (V + 28800) / 86400 + 25569

其中V是源数据的时间戳(UTC unix timestamp)
公式含义: 将UTC时间戳转为Excel格式时，已经加入了8小时偏移

正确的反向转换:
V = (excel - 25569) * 86400 - 28800  -> UTC时间戳
北京时间 = UTC + 8小时

当前错误的转换方式:
unix_utc = (excel - 25569) * 86400  (多加了28800)
然后 +8小时 -> 又多加了28800
总共多加了16小时！

修正:
北京时间 = (excel - 25569) * 86400  (直接就是北京时间戳)
不需要再加8小时！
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
BEIJING_OFFSET = 28800  # UTC+8 秒数

def excel_to_beijing_corrected(excel_days: float) -> datetime:
    """
    正确的Excel时间转北京时间

    源码公式: excel = (unix_utc + 28800) / 86400 + 25569
    反推: unix_utc = (excel - 25569) * 86400 - 28800

    但excel值已经包含了北京时间偏移，所以:
    beijing_timestamp = (excel - 25569) * 86400
    直接用fromtimestamp解析即可得到北京时间
    """
    # excel值已经包含北京时间偏移
    beijing_seconds = (excel_days - EXCEL_BASE) * SECONDS_PER_DAY

    try:
        # 直接解析为本地时间（北京时间）
        dt = datetime.fromtimestamp(beijing_seconds)
        return dt
    except:
        return None

def parse_record_corrected(data: bytes) -> dict:
    """正确解析41字节记录"""
    if len(data) < 41:
        return None

    try:
        # datetime (偏移0-7, double)
        excel_time = struct.unpack('<d', data[0:8])[0]
        if excel_time < EXCEL_BASE or excel_time > 100000:
            return None

        dt = excel_to_beijing_corrected(excel_time)
        if dt is None:
            return None

        # 价格字段
        open_p = struct.unpack('<f', data[8:12])[0]
        high_p = struct.unpack('<f', data[12:16])[0]
        low_p = struct.unpack('<f', data[16:20])[0]
        close_p = struct.unpack('<f', data[20:24])[0]

        # 价格检查
        if open_p <= 0 or close_p <= 0 or open_p > 100000:
            return None
        if high_p < low_p or high_p <= 0:
            return None

        # volume (偏移24-27, float)
        volume_float = struct.unpack('<f', data[24:28])[0]
        if volume_float <= 0 or volume_float > 1000000:
            volume = 0
        else:
            volume = int(volume_float)

        return {
            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
            'open': round(open_p, 2),
            'high': round(high_p, 2),
            'low': round(low_p, 2),
            'close': round(close_p, 2),
            'volume': volume,
        }
    except:
        return None

def export_corrected():
    """导出修正后的数据"""
    if not HAS_PYMEM:
        print("需要 pymem 库")
        return

    print("=== 时间转换修正版导出 ===")
    print()
    print("源码公式分析:")
    print("  excel = (unix_utc + 28800) / 86400 + 25569")
    print()
    print("时间含义:")
    print("  excel值已包含北京时间偏移(28800秒)")
    print("  正确解析: beijing_ts = (excel - 25569) * 86400")
    print("  直接显示为北京时间，无需额外+8小时")
    print()

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    all_records = []
    stride = 41

    regions = [
        (0x0621BFD0, 0x100000),
        (0x084C8000, 0x100000),
    ]

    for base_addr, size in regions:
        try:
            data = pm.read_bytes(base_addr, size)
            print(f"扫描 0x{base_addr:08X}: {len(data)} 字节")

            for i in range(0, len(data) - stride, stride):
                record = parse_record_corrected(data[i:i+stride])
                if record:
                    all_records.append(record)
        except Exception as e:
            print(f"读取失败: {e}")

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
    csv_file = output_path / "isky_candles_corrected_time.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in unique:
            writer.writerow(r)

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

        # 验证时间是否正确
        print("\n前5条数据:")
        for r in unique[:5]:
            print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

        print("\n时间验证:")
        print("  A股交易时间: 09:30-11:30, 13:00-15:00")
        print("  期货夜盘时间: 17:00-04:00")
        print("  当前数据时间分布是否符合预期?")

    pm.close_process()

if __name__ == "__main__":
    export_corrected()