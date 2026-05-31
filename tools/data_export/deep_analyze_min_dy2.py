#!/usr/bin/env python3
"""
深度分析MIN.DY2文件结构
找出所有日期的数据
"""

import struct
from pathlib import Path
from datetime import datetime
from collections import Counter

MIN_DY2_PATH = Path("E:/trade/DATA/DriverRTA/MIN.DY2")

print(f"分析文件: {MIN_DY2_PATH}")
print(f"文件大小: {MIN_DY2_PATH.stat().st_size} bytes")

with open(MIN_DY2_PATH, 'rb') as f:
    # 读取完整文件
    data = f.read()

print(f"读取大小: {len(data)} bytes")

# 搜索Excel datetime值模式
EXCEL_MIN = 40000  # 大约2000年
EXCEL_MAX = 50000  # 大约2035年

stride = 41  # K线记录stride

# 扫描整个文件寻找有效datetime
datetime_positions = []

for offset in range(0, len(data) - 8, 4):
    try:
        # 尝试读取为double
        excel = struct.unpack('<d', data[offset:offset+8])[0]

        if excel >= EXCEL_MIN and excel <= EXCEL_MAX:
            # 可能是有效的Excel datetime
            unix_utc = (excel - 25569) * 86400 - 28800
            try:
                dt = datetime.utcfromtimestamp(unix_utc)
                dt_beijing = dt.replace(hour=dt.hour + 8) if dt.hour < 16 else dt

                # 检查是否是交易时段
                h = dt_beijing.hour
                m = dt_beijing.minute
                is_trading = (h >= 9 and h <= 11) or (h >= 13 and h <= 15)

                if is_trading:
                    # 检查后面是否有有效的OHLC数据
                    if offset + 24 < len(data):
                        o = struct.unpack('<f', data[offset+8:offset+12])[0]
                        h_val = struct.unpack('<f', data[offset+12:offset+16])[0]
                        l_val = struct.unpack('<f', data[offset+16:offset+20])[0]
                        c_val = struct.unpack('<f', data[offset+20:offset+24])[0]

                        if o > 0 and c_val > 0 and o < 10000 and h_val >= l_val:
                            datetime_positions.append({
                                'offset': offset,
                                'datetime': dt_beijing.strftime('%Y-%m-%d %H:%M:%S'),
                                'open': o,
                                'high': h_val,
                                'low': l_val,
                                'close': c_val,
                            })
            except:
                pass
    except:
        pass

print(f"\n找到有效datetime位置: {len(datetime_positions)}")

if datetime_positions:
    # 按日期统计
    by_date = Counter(p['datetime'].split()[0] for p in datetime_positions)
    print(f"\n日期分布:")
    for date, count in sorted(by_date.items()):
        print(f"  {date}: {count}条")

    # 找5月23日数据
    may23 = [p for p in datetime_positions if p['datetime'].startswith('2026-05-23')]
    if may23:
        print(f"\n5月23日数据: {len(may23)}条")
        print(f"时间范围: {may23[0]['datetime']} ~ {may23[-1]['datetime']}")

        # 检查时间间隔
        times = sorted([datetime.strptime(p['datetime'], '%Y-%m-%d %H:%M:%S') for p in may23])
        intervals = Counter()
        for k in range(1, len(times)):
            diff = int((times[k] - times[k-1]).total_seconds() / 60)
            intervals[diff] += 1
        print(f"时间间隔分布: {dict(intervals)}")
    else:
        print(f"\n未找到5月23日数据")
        print(f"可用日期: {list(by_date.keys())}")
else:
    print("未找到任何有效datetime数据")

print("\n完成!")