#!/usr/bin/env python3
"""
分析MIN.DY2文件寻找5月23日1分钟数据
"""

import struct
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections import Counter

MIN_DY2_PATH = Path("E:/trade/DATA/DriverRTA/MIN.DY2")
EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

print(f"分析: {MIN_DY2_PATH}")
print(f"大小: {MIN_DY2_PATH.stat().st_size / 1024 / 1024:.1f} MB")

with open(MIN_DY2_PATH, 'rb') as f:
    header = f.read(32)

    version = struct.unpack('<I', header[0:4])[0]
    stock_count = struct.unpack('<I', header[12:16])[0]
    data_type = struct.unpack('<I', header[28:32])[0]

    print(f"版本: {version}, 股票数: {stock_count}, 类型: {data_type} (2=MIN)")

    # 读取股票索引
    stocks = []
    for i in range(stock_count):
        idx = f.read(28)
        if len(idx) < 28:
            break
        count = struct.unpack('<I', idx[0:4])[0]
        name = idx[12:16].decode('gbk', errors='ignore')
        stocks.append({'count': count, 'name': name})

    print(f"股票: {stocks[:5]}")

    # 扫描数据
    data = f.read()

print(f"数据区: {len(data)} bytes")

# 搜索May 23的1分钟数据
stride = 41
may23_records = []
all_dates = Counter()
intervals = Counter()

prev_dt = None
for offset in range(0, len(data) - stride, stride):
    excel = struct.unpack('<d', data[offset:offset+8])[0]
    if excel < EXCEL_BASE or excel > 50000:
        continue

    dt = excel_to_beijing(excel)
    if dt is None:
        continue

    date_str = dt.strftime('%Y-%m-%d')
    all_dates[date_str] += 1

    if prev_dt and dt > prev_dt:
        diff = int((dt - prev_dt).total_seconds() / 60)
        intervals[diff] += 1
    prev_dt = dt

    if date_str == '2026-05-23':
        o = struct.unpack('<f', data[offset+8:offset+12])[0]
        h = struct.unpack('<f', data[offset+12:offset+16])[0]
        l = struct.unpack('<f', data[offset+16:offset+20])[0]
        c = struct.unpack('<f', data[offset+20:offset+24])[0]
        v = struct.unpack('<f', data[offset+24:offset+28])[0]

        if o > 0 and c > 0 and o < 10000 and h >= l:
            may23_records.append({
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })

print(f"\n日期分布(最近10天):")
for d, c in sorted(all_dates.items())[-10:]:
    print(f"  {d}: {c}条")

print(f"\n主要间隔: {intervals.most_common(5)}")

print(f"\n5月23日记录: {len(may23_records)}条")
if may23_records:
    print(f"时间范围: {may23_records[0]['datetime']} ~ {may23_records[-1]['datetime']}")

    # 导出
    import csv
    output = Path("f:/vscodeWorkspace/trade_decipher/data/memory-data/isky_1min_2026-05-23_MIN.csv")

    with open(output, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(may23_records)

    print(f"导出: {output}")

print("\n完成!")