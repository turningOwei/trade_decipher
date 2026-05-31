#!/usr/bin/env python3
"""
分析蜡烛数据时间分布
检查是否有A股交易时间段的数据
"""

import csv
from datetime import datetime
from collections import defaultdict
from pathlib import Path

def analyze_time_distribution():
    """分析时间分布"""
    input_file = Path("e:/vsCodeWorkspace/trade_decipher/export/isky_candles.csv")

    hour_counts = defaultdict(int)
    all_times = []

    with open(input_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            dt_str = row['datetime']
            try:
                dt = datetime.strptime(dt_str, '%Y-%m-%d %H:%M:%S')
                hour = dt.hour
                hour_counts[hour] += 1
                all_times.append(dt)
            except:
                continue

    print("=== 时间分布分析 ===")
    print("\n按小时统计:")
    for hour in sorted(hour_counts.keys()):
        count = hour_counts[hour]
        print(f"  {hour:02d}:00-{hour:02d}:59: {count} 条")

    # A股交易时间检查
    morning_trading = sum(hour_counts[h] for h in range(9, 12))  # 09:30-11:30
    afternoon_trading = sum(hour_counts[h] for h in range(13, 15))  # 13:00-15:00

    print(f"\nA股交易时间段统计:")
    print(f"  上午 (09-11): {morning_trading} 条")
    print(f"  下午 (13-14): {afternoon_trading} 条")
    print(f"  交易时段合计: {morning_trading + afternoon_trading} 条")

    # 夜盘期货时间检查
    night_trading = sum(hour_counts[h] for h in range(21, 24)) + hour_counts[0] + hour_counts[1]
    print(f"\n夜盘时间段 (21:00-01:00): {night_trading} 条")

    # 时间范围
    if all_times:
        print(f"\n时间范围:")
        print(f"  最早: {min(all_times)}")
        print(f"  最晚: {max(all_times)}")

        # 检查具体日期
        dates = set(dt.date() for dt in all_times)
        print(f"  共 {len(dates)} 个日期")

        # 显示某一天的详细时间
        sample_date = min(dates)
        sample_times = [dt for dt in all_times if dt.date() == sample_date]
        print(f"\n{sample_date} 时间分布:")
        for dt in sorted(sample_times)[:20]:
            print(f"  {dt.strftime('%H:%M:%S')}")

    # 结论
    print("\n=== 分析结论 ===")
    if morning_trading + afternoon_trading > 0:
        print("数据包含A股交易时间段数据")
    elif night_trading > 0:
        print("数据可能是期货夜盘数据或模拟数据")
    else:
        print("数据时间不在正常交易时段，可能是测试/模拟数据")

if __name__ == "__main__":
    analyze_time_distribution()