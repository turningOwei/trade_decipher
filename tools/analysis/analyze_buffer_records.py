#!/usr/bin/env python3
"""
分析 buffer_records.csv 的时间间隔和数据质量
验证是否为真正的1分钟K线
"""

import csv
from datetime import datetime
from collections import defaultdict, Counter

def analyze_buffer_records(csv_file):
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
    
    print(f"\n{'='*70}")
    print(f"buffer_records.csv 数据分析")
    print(f"{'='*70}")
    
    # ========== 1. 基本信息 ==========
    print(f"\n【基本信息】")
    print(f"总记录数: {len(records)} 条")
    print(f"时间范围: {records[0]['time']} ~ {records[-1]['time']}")
    
    # ========== 2. 时间重复分析 ==========
    time_counts = Counter(r['time'] for r in records)
    duplicates = {t: c for t, c in time_counts.items() if c > 1}
    
    print(f"\n【时间重复分析】")
    print(f"唯一时间点: {len(time_counts)} 个")
    print(f"重复时间点: {len(duplicates)} 个")
    
    if duplicates:
        print(f"\n重复时间点详情 (前10个):")
        for t, c in sorted(duplicates.items())[:10]:
            print(f"  {t}: {c}条")
    
    # ========== 3. 时间间隔分析 (去重后) ==========
    print(f"\n【时间间隔分析】(基于唯一时间点)")
    
    unique_times = sorted(set(r['time'] for r in records))
    intervals = defaultdict(int)
    
    for i in range(1, len(unique_times)):
        t1 = datetime.strptime(unique_times[i-1], '%Y-%m-%d %H:%M:%S')
        t2 = datetime.strptime(unique_times[i], '%Y-%m-%d %H:%M:%S')
        diff = int((t2 - t1).total_seconds() / 60)
        if diff > 0:
            intervals[diff] += 1
    
    print(f"时间间隔分布:")
    for diff, count in sorted(intervals.items()):
        pct = count / (len(unique_times) - 1) * 100
        print(f"  {diff}分钟: {count}次 ({pct:.1f}%)")
    
    # 判断周期类型
    if 5 in intervals and intervals[5] > 10:
        print(f"\n⚠️ 结论: 这是 **5分钟/10分钟混合数据**，不是纯1分钟！")
    elif 1 in intervals and intervals[1] > len(unique_times) * 0.5:
        print(f"\n✓ 结论: 这是 **1分钟K线数据**")
    else:
        print(f"\n⚠️ 结论: 数据时间间隔不规律")
    
    # ========== 4. 按日期统计 ==========
    print(f"\n【按日期统计】")
    by_date = Counter(r['time'][:10] for r in records)
    
    for date, count in sorted(by_date.items()):
        unique_count = len(set(r['time'] for r in records if r['time'].startswith(date)))
        print(f"  {date}: {count}条记录, {unique_count}个唯一时间点")
    
    # ========== 5. 计算理想1分钟数据量 ==========
    print(f"\n【理想1分钟数据量计算】")
    print(f"假设交易时段:")
    print(f"  日盘: 09:30-11:30 (2小时) + 13:00-15:00 (2小时) = 240分钟")
    print(f"  夜盘: 19:00-20:30 (1.5小时) = 90分钟")
    print(f"  合计: 约 330-390 分钟/天")
    
    # 每天的理想数据量
    for date in sorted(by_date.keys()):
        day_records = [r for r in records if r['time'].startswith(date)]
        day_unique_times = sorted(set(r['time'] for r in day_records))
        
        # 计算覆盖的分钟数
        if len(day_unique_times) > 1:
            t_start = datetime.strptime(day_unique_times[0], '%Y-%m-%d %H:%M:%S')
            t_end = datetime.strptime(day_unique_times[-1], '%Y-%m-%d %H:%M:%S')
            coverage_minutes = (t_end - t_start).total_seconds() / 60 + 1
            
            print(f"\n  {date}:")
            print(f"    时间覆盖: {day_unique_times[0][11:]} ~ {day_unique_times[-1][11:]}")
            print(f"    覆盖分钟数: {int(coverage_minutes)} 分钟")
            print(f"    实际数据点: {len(day_unique_times)} 个")
            print(f"    覆盖率: {len(day_unique_times)/coverage_minutes*100:.1f}%")
    
    print(f"\n{'='*70}")

if __name__ == '__main__':
    analyze_buffer_records('/mnt/f/vscodeWorkspace/trade_decipher/data/memory-data/buffer_records.csv')