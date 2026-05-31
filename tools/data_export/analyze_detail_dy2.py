#!/usr/bin/env python3
"""
分析DETAIL.DY2文件 - 可能包含详细的1分钟数据
"""

import struct
from pathlib import Path
from datetime import datetime
from collections import Counter

DETAIL_DY2_PATH = Path("E:/trade/DATA/DriverRTA/DETAIL.DY2")

print(f"分析文件: {DETAIL_DY2_PATH}")
print(f"文件大小: {DETAIL_DY2_PATH.stat().st_size} bytes ({DETAIL_DY2_PATH.stat().st_size / 1024 / 1024:.1f} MB)")

with open(DETAIL_DY2_PATH, 'rb') as f:
    # 读取文件头
    header = f.read(32)

    version = struct.unpack('<I', header[0:4])[0]
    separator = header[4:8].decode('ascii', errors='ignore')
    buffer_size = struct.unpack('<I', header[8:12])[0]
    stock_count = struct.unpack('<I', header[12:16])[0]
    data_type = struct.unpack('<I', header[28:32])[0]

    print(f"版本: {version}, 分隔符: '{separator}'")
    print(f"股票数: {stock_count}, 数据类型: {data_type} (8=DETAIL)")

    # 扫描整个文件寻找datetime
    data = f.read()

print(f"数据大小: {len(data)} bytes")

# 搜索Excel datetime
EXCEL_MIN = 40000
EXCEL_MAX = 50000

datetime_positions = []

for offset in range(0, len(data) - 24, 4):
    try:
        excel = struct.unpack('<d', data[offset:offset+8])[0]

        if excel >= EXCEL_MIN and excel <= EXCEL_MAX:
            unix_utc = (excel - 25569) * 86400 - 28800
            try:
                dt = datetime.fromtimestamp(unix_utc)

                h = dt.hour
                m = dt.minute
                is_trading = (h >= 9 and h <= 11) or (h >= 13 and h <= 15)

                if is_trading:
                    if offset + 24 < len(data):
                        o = struct.unpack('<f', data[offset+8:offset+12])[0]
                        h_val = struct.unpack('<f', data[offset+12:offset+16])[0]
                        l_val = struct.unpack('<f', data[offset+16:offset+20])[0]
                        c_val = struct.unpack('<f', data[offset+20:offset+24])[0]

                        if o > 0 and c_val > 0 and o < 10000 and h_val >= l_val:
                            datetime_positions.append({
                                'offset': offset,
                                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                'open': o,
                                'high': h_val,
                                'low': l_val,
                                'close': c_val,
                            })
            except:
                pass
    except:
        pass

print(f"\n找到有效记录: {len(datetime_positions)}")

if datetime_positions:
    by_date = Counter(p['datetime'].split()[0] for p in datetime_positions)
    print(f"\n日期分布:")
    for date, count in sorted(by_date.items())[-20:]:  # 只显示最近20天
        print(f"  {date}: {count}条")

    # 5月23日
    may23 = [p for p in datetime_positions if p['datetime'].startswith('2026-05-23')]
    if may23:
        print(f"\n5月23日数据: {len(may23)}条")
        print(f"时间范围: {may23[0]['datetime']} ~ {may23[-1]['datetime']}")

        # 检查间隔
        times = sorted([datetime.strptime(p['datetime'], '%Y-%m-%d %H:%M:%S') for p in may23])
        intervals = Counter()
        for k in range(1, min(100, len(times))):
            diff = int((times[k] - times[k-1]).total_seconds() / 60)
            intervals[diff] += 1
        print(f"时间间隔分布(前100条): {dict(intervals)}")

print("\n完成!")