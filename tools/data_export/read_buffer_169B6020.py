#!/usr/bin/env python3
"""
读取缓冲区 0x169B6020 的完整数据
这个缓冲区有近390条记录，可能是真正的1分钟数据
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timezone, timedelta

try:
    import pymem
except ImportError:
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 直接读取缓冲区 0x169B6020
buffer = 0x169B6020
print(f"读取缓冲区: 0x{buffer:08X}")

stride = 41
try:
    data = pm.read_bytes(buffer, 0x80000)

    records = []
    for j in range(0, len(data) - stride, stride):
        excel = struct.unpack('<d', data[j:j+8])[0]
        if excel < EXCEL_BASE or excel > 50000:
            continue

        dt = excel_to_beijing(excel)
        if dt is None:
            continue

        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')

        o = struct.unpack('<f', data[j+8:j+12])[0]
        h = struct.unpack('<f', data[j+12:j+16])[0]
        l = struct.unpack('<f', data[j+16:j+20])[0]
        c = struct.unpack('<f', data[j+20:j+24])[0]
        v = struct.unpack('<f', data[j+24:j+28])[0]

        if o > 0 and c > 0 and o < 10000 and h >= l:
            records.append({
                'datetime': dt_str,
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })

    # 检查时间间隔
    times = sorted([datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in records])
    intervals = {}
    for k in range(1, len(times)):
        diff = int((times[k] - times[k-1]).total_seconds() / 60)
        intervals[diff] = intervals.get(diff, 0) + 1

    print(f"\n总记录数: {len(records)}")
    print(f"时间间隔分布: {intervals}")

    # 按日期分组
    from collections import Counter
    by_date = Counter([r['datetime'].split()[0] for r in records])
    print(f"日期分布: {dict(sorted(by_date.items())[:10])}")

    # 筛选5月23日数据
    may23_records = [r for r in records if r['datetime'].startswith('2026-05-23')]
    print(f"\n5月23日数据: {len(may23_records)}条")

    if may23_records:
        may23_records.sort(key=lambda x: x['datetime'])
        print(f"时间范围: {may23_records[0]['datetime']} ~ {may23_records[-1]['datetime']}")

        # 验证时间间隔
        times23 = [datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in may23_records]
        intervals23 = {}
        for k in range(1, len(times23)):
            diff = int((times23[k] - times23[k-1]).total_seconds() / 60)
            intervals23[diff] = intervals23.get(diff, 0) + 1

        print(f"5月23日时间间隔分布: {intervals23}")

        # 导出
        output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
        csv_file = output_dir / "isky_1min_2026-05-23_from_169B6020.csv"

        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
            writer.writeheader()
            writer.writerows(may23_records)

        print(f"\n导出文件: {csv_file}")

        # 样例
        print(f"\n前20条:")
        for r in may23_records[:20]:
            print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

except Exception as e:
    print(f"读取失败: {e}")

pm.close_process()
print("\n完成!")