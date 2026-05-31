#!/usr/bin/env python3
"""
深度分析DETAIL.DY2文件结构
寻找可能的1分钟原始数据
"""

import struct
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections import Counter

DETAIL_DY2_PATH = Path("E:/trade/DATA/DriverRTA/DETAIL.DY2")
EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

print(f"分析: {DETAIL_DY2_PATH}")
print(f"大小: {DETAIL_DY2_PATH.stat().st_size / 1024 / 1024:.1f} MB")

with open(DETAIL_DY2_PATH, 'rb') as f:
    header = f.read(32)

    version = struct.unpack('<I', header[0:4])[0]
    stock_count = struct.unpack('<I', header[12:16])[0]
    data_type = struct.unpack('<I', header[28:32])[0]

    print(f"版本: {version}, 股票数: {stock_count}, 类型: {data_type} (8=DETAIL)")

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

    # 扫描整个文件找datetime
    data = f.read()

print(f"数据区: {len(data)} bytes")

# 搜索所有可能的Excel datetime
datetime_positions = []

for offset in range(0, len(data) - 24, 4):
    try:
        excel = struct.unpack('<d', data[offset:offset+8])[0]

        if excel > EXCEL_BASE and excel < 50000:
            dt = excel_to_beijing(excel)
            if dt:
                # 检查是否交易时段
                h = dt.hour
                is_trading = (h >= 9 and h <= 11) or (h >= 13 and h <= 15)

                if is_trading:
                    # 检查OHLC
                    o = struct.unpack('<f', data[offset+8:offset+12])[0]
                    c = struct.unpack('<f', data[offset+20:offset+24])[0]

                    if o > 0 and c > 0 and o < 10000:
                        datetime_positions.append({
                            'offset': offset,
                            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                            'open': o,
                            'close': c,
                        })
    except:
        pass

print(f"找到记录: {len(datetime_positions)}")

if datetime_positions:
    by_date = Counter(p['datetime'].split()[0] for p in datetime_positions)
    print(f"\n日期分布:")
    for date, count in sorted(by_date.items()):
        print(f"  {date}: {count}条")

    # 5月23日详情
    may23 = [p for p in datetime_positions if p['datetime'].startswith('2026-05-23')]
    if may23:
        print(f"\n5月23日: {len(may23)}条")
        print(f"时间范围: {may23[0]['datetime']} ~ {may23[-1]['datetime']}")

        # 检查间隔
        times = sorted([datetime.strptime(p['datetime'], '%Y-%m-%d %H:%M:%S') for p in may23])
        intervals = Counter()
        for k in range(1, min(100, len(times))):
            diff = int((times[k] - times[k-1]).total_seconds() / 60)
            intervals[diff] += 1

        print(f"时间间隔(前100条): {dict(intervals)}")

        # 如果间隔是1分钟，导出
        main_interval = intervals.most_common(1)[0][0] if intervals else 0
        if main_interval == 1:
            print(f"\n*** DETAIL.DY2包含1分钟数据! ***")

            import csv
            output = Path("f:/vscodeWorkspace/trade_decipher/data/memory-data/isky_detail_may23.csv")

            with open(output, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'close'])
                writer.writeheader()
                for p in may23:
                    writer.writerow({
                        'datetime': p['datetime'],
                        'open': round(p['open'], 2),
                        'close': round(p['close'], 2),
                    })

            print(f"导出: {output}")

print("\n完成!")