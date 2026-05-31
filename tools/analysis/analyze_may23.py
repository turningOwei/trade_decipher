#!/usr/bin/env python3
"""
分析5月23日K线数据 - 使用逆向工程分析方法

基于 tools/analysis/analyze_20260522.py 改造
"""

import csv
from datetime import datetime
from collections import defaultdict

def analyze_may23(csv_file):
    records = []
    
    with open(csv_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append({
                'time': row['datetime'],
                'open': float(row['open']),
                'high': float(row['high']),
                'low': float(row['low']),
                'close': float(row['close']),
                'volume': int(row['volume'])
            })

    if not records:
        print("未找到数据")
        return

    print(f"\n{'='*70}")
    print(f"2026-05-23 K线数据分析报告 (逆向工程导出数据)")
    print(f"{'='*70}")

    # ========== 1. 基本信息 ==========
    print(f"\n【基本信息】")
    print(f"总记录数: {len(records)} 条")
    print(f"时间范围: {records[0]['time']} ~ {records[-1]['time']}")

    # ========== 2. 时间间隔分析 (关键！) ==========
    print(f"\n【时间间隔分析】")
    intervals = defaultdict(int)
    interval_details = []
    
    for i in range(1, len(records)):
        t1 = datetime.strptime(records[i-1]['time'], '%Y-%m-%d %H:%M:%S')
        t2 = datetime.strptime(records[i]['time'], '%Y-%m-%d %H:%M:%S')
        diff = int((t2 - t1).total_seconds() / 60)
        intervals[diff] += 1
        interval_details.append((records[i-1]['time'], records[i]['time'], diff))
    
    print(f"时间间隔分布:")
    for diff, count in sorted(intervals.items()):
        print(f"  {diff}分钟: {count}次")
    
    # 判断周期类型
    if 5 in intervals and intervals[5] > len(records) * 0.5:
        print(f"\n⚠️ 结论: 这是 **5分钟K线数据**，不是1分钟！")
    elif 1 in intervals and intervals[1] > len(records) * 0.5:
        print(f"\n✓ 结论: 这是 **1分钟K线数据**")
    else:
        print(f"\n⚠️ 结论: 数据时间间隔不规律，可能是混合周期")

    # ========== 3. 时间段分布分析 ==========
    print(f"\n【时间段分布】")
    
    sessions = {
        '00:00 (日线汇总?)': [],
        '早盘前段 (09:31-10:30)': [],
        '早盘中段 (10:31-11:30)': [],
        '午盘时段 (13:31-15:00)': [],
        '尾盘时段 (15:01-16:00)': [],
        '夜盘时段 (18:00-20:30)': [],
    }
    
    for r in records:
        t = datetime.strptime(r['time'], '%Y-%m-%d %H:%M:%S')
        h = t.hour
        m = t.minute
        
        if h == 0 and m == 0:
            sessions['00:00 (日线汇总?)'].append(r)
        elif h == 9 or (h == 10 and m <= 30):
            sessions['早盘前段 (09:31-10:30)'].append(r)
        elif h == 10 or (h == 11 and m <= 30):
            sessions['早盘中段 (10:31-11:30)'].append(r)
        elif h == 13 or (h == 14 and m <= 59) or (h == 15 and m <= 0):
            sessions['午盘时段 (13:31-15:00)'].append(r)
        elif h == 15 and m > 0:
            sessions['尾盘时段 (15:01-16:00)'].append(r)
        elif h >= 18 and h <= 20:
            sessions['夜盘时段 (18:00-20:30)'].append(r)
    
    for session_name, session_records in sessions.items():
        if session_records:
            start_time = session_records[0]['time'][11:]
            end_time = session_records[-1]['time'][11:]
            print(f"{session_name}: {len(session_records)}条 ({start_time} ~ {end_time})")

    # ========== 4. 价格统计 ==========
    all_highs = [r['high'] for r in records]
    all_lows = [r['low'] for r in records]
    all_closes = [r['close'] for r in records]

    # 排除00:00的日线数据
    normal_records = [r for r in records if not (r['time'].endswith('00:00:00') and r['volume'] > 1000000)]
    
    if normal_records:
        day_high = max([r['high'] for r in normal_records])
        day_low = min([r['low'] for r in normal_records])
        open_price = normal_records[0]['open']
        close_price = normal_records[-1]['close']
        
        print(f"\n【价格统计】(排除日线汇总数据)")
        print(f"开盘价: {open_price:.2f}")
        print(f"收盘价: {close_price:.2f}")
        print(f"最高价: {day_high:.2f}")
        print(f"最低价: {day_low:.2f}")
        print(f"涨跌幅: {(close_price - open_price) / open_price * 100:.2f}%")
        print(f"振幅: {(day_high - day_low) / open_price * 100:.2f}%")

    # ========== 5. 成交量分析 ==========
    volumes = [r['volume'] for r in normal_records]
    
    print(f"\n【成交量统计】")
    print(f"总成交量: {sum(volumes):,}")
    print(f"平均成交量: {sum(volumes)/len(volumes):,.0f}")
    print(f"最大成交量: {max(volumes):,}")
    
    # 找成交量峰值时刻
    max_vol_idx = volumes.index(max(volumes))
    print(f"成交量峰值时刻: {normal_records[max_vol_idx]['time']}")

    # ========== 6. 趋势分析 ==========
    print(f"\n【趋势分析】")
    
    up_count = 0
    down_count = 0
    flat_count = 0
    max_consecutive_up = 0
    max_consecutive_down = 0
    current_up = 0
    current_down = 0
    
    for i in range(1, len(normal_records)):
        change = normal_records[i]['close'] - normal_records[i-1]['close']
        if change > 0:
            up_count += 1
            current_up += 1
            current_down = 0
            max_consecutive_up = max(max_consecutive_up, current_up)
        elif change < 0:
            down_count += 1
            current_down += 1
            current_up = 0
            max_consecutive_down = max(max_consecutive_down, current_down)
        else:
            flat_count += 1
            current_up = 0
            current_down = 0
    
    print(f"上涨K线: {up_count} 条")
    print(f"下跌K线: {down_count} 条")
    print(f"平盘K线: {flat_count} 条")
    print(f"最大连续上涨: {max_consecutive_up} 条")
    print(f"最大连续下跌: {max_consecutive_down} 条")

    # ========== 7. 关键转折点 ==========
    print(f"\n【关键转折点】")
    
    # 找最高价时刻
    highs_normal = [r['high'] for r in normal_records]
    max_high_idx = highs_normal.index(day_high)
    print(f"最高点: {normal_records[max_high_idx]['time']} @ {day_high:.0f}")
    
    # 找最低价时刻
    lows_normal = [r['low'] for r in normal_records]
    min_low_idx = lows_normal.index(day_low)
    print(f"最低点: {normal_records[min_low_idx]['time']} @ {day_low:.0f}")

    # ========== 8. 详细时间列表 ==========
    print(f"\n【完整时间列表】(按时段分组)")
    
    for session_name, session_records in sessions.items():
        if session_records:
            print(f"\n--- {session_name} ---")
            for r in session_records:
                change = r['close'] - r['open']
                direction = '↑' if change > 0 else '↓' if change < 0 else '—'
                t = r['time'][11:16]  # 只显示 HH:MM
                print(f"  {t} O:{r['open']:.0f} H:{r['high']:.0f} L:{r['low']:.0f} C:{r['close']:.0f} V:{r['volume']:,} {direction}")

    print(f"\n{'='*70}")
    print(f"分析完成")

if __name__ == '__main__':
    analyze_may23('/mnt/f/vscodeWorkspace/trade_decipher/data/memory-data/isky_1min_2026-05-23_YPTWS.csv')