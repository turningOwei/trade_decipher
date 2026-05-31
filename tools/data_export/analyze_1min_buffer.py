#!/usr/bin/env python3
"""
详细分析缓冲区 0x066AAF60（1分钟数据缓冲区）
看看数据如何存储，是否有5月23日的数据
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter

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

# 直接读取缓冲区 0x066AAF60
buffer = 0x066AAF60
stride = 41

print(f"缓冲区: 0x{buffer:08X}")

# 读取完整缓冲区（可能更大）
try:
    data = pm.read_bytes(buffer, 0x100000)  # 1MB
    print(f"读取大小: {len(data)} bytes")

    # 找所有有效记录
    records = []
    by_date = Counter()

    for j in range(0, len(data) - stride, stride):
        excel = struct.unpack('<d', data[j:j+8])[0]
        if excel < EXCEL_BASE or excel > 50000:
            continue

        dt = excel_to_beijing(excel)
        if dt is None:
            continue

        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
        date_str = dt.strftime('%Y-%m-%d')
        by_date[date_str] += 1

        o = struct.unpack('<f', data[j+8:j+12])[0]
        h = struct.unpack('<f', data[j+12:j+16])[0]
        l = struct.unpack('<f', data[j+16:j+20])[0]
        c = struct.unpack('<f', data[j+20:j+24])[0]
        v = struct.unpack('<f', data[j+24:j+28])[0]

        if o > 0 and c > 0 and o < 10000 and h >= l:
            records.append({
                'offset': j,
                'datetime': dt_str,
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })

    print(f"\n有效记录数: {len(records)}")
    print(f"日期分布:")
    for date, count in sorted(by_date.items()):
        print(f"  {date}: {count}条")

    # 检查缓冲区的偏移结构
    print(f"\n缓冲区偏移分析:")
    if records:
        first_offset = records[0]['offset']
        last_offset = records[-1]['offset']
        print(f"  数据起始偏移: {first_offset}")
        print(f"  数据结束偏移: {last_offset}")
        print(f"  数据范围: {last_offset - first_offset} bytes")

        # 检查是否有"间隙"（可能表示数据被覆盖）
        offsets = [r['offset'] for r in records]
        gaps = []
        for k in range(1, len(offsets)):
            diff = offsets[k] - offsets[k-1]
            if diff != stride:
                gaps.append((offsets[k-1], offsets[k], diff))

        if gaps:
            print(f"  发现间隙: {gaps}")
        else:
            print(f"  数据连续，无间隙")

        # 5月24日数据详情
        may24_records = [r for r in records if r['datetime'].startswith('2026-05-24')]
        if may24_records:
            print(f"\n5月24日数据详情:")
            print(f"  记录数: {len(may24_records)}")
            print(f"  时间范围: {may24_records[0]['datetime']} ~ {may24_records[-1]['datetime']}")

            # 验证时间间隔
            times = [datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in may24_records]
            intervals = Counter()
            for k in range(1, len(times)):
                diff = int((times[k] - times[k-1]).total_seconds() / 60)
                intervals[diff] += 1
            print(f"  时间间隔分布: {dict(intervals)}")

        # 检查缓冲区头部是否有更早的数据
        print(f"\n检查缓冲区头部(可能的历史数据):")
        for j in range(0, min(first_offset, 2000), stride):
            excel = struct.unpack('<d', data[j:j+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue
            dt = excel_to_beijing(excel)
            if dt:
                print(f"  偏移 {j}: {dt.strftime('%Y-%m-%d %H:%M:%S')}")

except Exception as e:
    print(f"读取失败: {e}")

pm.close_process()
print("\n完成!")