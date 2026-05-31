#!/usr/bin/env python3
"""分析2026-05-22的K线数据"""

import csv
from datetime import datetime
from collections import defaultdict

def analyze_date(csv_file, target_date='2026-05-22'):
    records = []
    with open(csv_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row['datetime'].startswith(target_date):
                records.append({
                    'time': row['datetime'],
                    'open': float(row['open']),
                    'high': float(row['high']),
                    'low': float(row['low']),
                    'close': float(row['close']),
                    'volume': int(row['volume'])
                })

    if not records:
        print(f"未找到 {target_date} 的数据")
        return

    print(f"\n{'='*60}")
    print(f"2026-05-22 K线数据分析报告")
    print(f"{'='*60}")

    # 基本信息
    print(f"\n【基本信息】")
    print(f"记录数: {len(records)} 条")
    print(f"时间范围: {records[0]['time']} ~ {records[-1]['time']}")

    # 价格统计
    all_highs = [r['high'] for r in records]
    all_lows = [r['low'] for r in records]
    all_closes = [r['close'] for r in records]

    day_high = max(all_highs)
    day_low = min(all_lows)
    open_price = records[0]['open']
    close_price = records[-1]['close']

    print(f"\n【价格统计】")
    print(f"开盘价: {open_price:.2f}")
    print(f"收盘价: {close_price:.2f}")
    print(f"最高价: {day_high:.2f}")
    print(f"最低价: {day_low:.2f}")
    print(f"涨跌幅: {(close_price - open_price) / open_price * 100:.2f}%")
    print(f"振幅: {(day_high - day_low) / open_price * 100:.2f}%")

    # 成交量统计
    volumes = [r['volume'] for r in records]
    total_vol = sum(volumes)
    avg_vol = sum(volumes) / len(volumes)
    max_vol = max(volumes)
    min_vol = min(volumes)

    print(f"\n【成交量统计】")
    print(f"总成交量: {total_vol:,}")
    print(f"平均成交量: {avg_vol:,.0f}")
    print(f"最大成交量: {max_vol:,} ({records[volumes.index(max_vol)]['time']})")
    print(f"最小成交量: {min_vol:,} ({records[volumes.index(min_vol)]['time']})")

    # 分时段分析
    print(f"\n【分时段统计】")
    sessions = {
        '早盘前段 (09:31-10:30)': [],
        '早盘中段 (10:31-11:30)': [],
        '早盘后段 (11:31-11:30)': [],
        '午盘开盘 (13:31-14:00)': [],
        '午盘中段 (14:01-14:30)': [],
        '午盘后段 (14:31-15:00)': [],
        '尾盘时段 (15:01-15:40)': []
    }

    for r in records:
        t = datetime.strptime(r['time'], '%Y-%m-%d %H:%M:%S')
        h = t.hour
        m = t.minute

        if h == 9 or (h == 10 and m <= 30):
            sessions['早盘前段 (09:31-10:30)'].append(r)
        elif h == 10 and m > 30:
            sessions['早盘中段 (10:31-11:30)'].append(r)
        elif h == 11:
            sessions['早盘后段 (11:31-11:30)'].append(r)
        elif h == 13:
            sessions['午盘开盘 (13:31-14:00)'].append(r)
        elif h == 14 and m <= 30:
            sessions['午盘中段 (14:01-14:30)'].append(r)
        elif h == 14 and m > 30:
            sessions['午盘后段 (14:31-15:00)'].append(r)
        elif h == 15:
            sessions['尾盘时段 (15:01-15:40)'].append(r)

    for session_name, session_records in sessions.items():
        if not session_records:
            continue
        s_vols = [r['volume'] for r in session_records]
        s_high = max([r['high'] for r in session_records])
        s_low = min([r['low'] for r in session_records])
        s_start = session_records[0]['close']
        s_end = session_records[-1]['close']
        s_change = (s_end - s_start) / s_start * 100

        print(f"\n{session_name}")
        print(f"  K线数: {len(session_records)}")
        print(f"  成交量: {sum(s_vols):,} (avg: {sum(s_vols)/len(s_vols):,.0f})")
        print(f"  区间最高: {s_high:.2f}, 区间最低: {s_low:.2f}")
        print(f"  区间涨跌: {s_change:+.2f}%")

    # 关键转折点
    print(f"\n【关键转折点】")

    # 找出最高价时刻
    max_high_idx = all_highs.index(day_high)
    print(f"最高点: {records[max_high_idx]['time']} @ {day_high:.2f}")

    # 找出最低价时刻
    min_low_idx = all_lows.index(day_low)
    print(f"最低点: {records[min_low_idx]['time']} @ {day_low:.2f}")

    # 成交量峰值
    max_vol_idx = volumes.index(max_vol)
    print(f"成交量峰值: {records[max_vol_idx]['time']} @ {max_vol:,}")

    # 趋势分析
    print(f"\n【趋势分析】")

    # 计算连续上涨/下跌次数
    up_count = 0
    down_count = 0
    max_consecutive_up = 0
    max_consecutive_down = 0
    current_up = 0
    current_down = 0

    for i in range(1, len(records)):
        if records[i]['close'] > records[i-1]['close']:
            current_up += 1
            current_down = 0
            up_count += 1
            max_consecutive_up = max(max_consecutive_up, current_up)
        elif records[i]['close'] < records[i-1]['close']:
            current_down += 1
            current_up = 0
            down_count += 1
            max_consecutive_down = max(max_consecutive_down, current_down)
        else:
            current_up = 0
            current_down = 0

    print(f"上涨K线: {up_count} 条")
    print(f"下跌K线: {down_count} 条")
    print(f"平盘K线: {len(records) - 1 - up_count - down_count} 条")
    print(f"最大连续上涨: {max_consecutive_up} 条")
    print(f"最大连续下跌: {max_consecutive_down} 条")

    # 价格分布
    print(f"\n【价格区间分布】")
    price_ranges = defaultdict(int)
    for price in all_closes:
        bucket = int(price / 10) * 10
        price_ranges[bucket] += 1

    for bucket in sorted(price_ranges.keys()):
        count = price_ranges[bucket]
        pct = count / len(records) * 100
        bar = '█' * int(pct / 2)
        print(f"  {bucket:4d}-{bucket+10:4d}: {count:3d} ({pct:5.1f}%) {bar}")

    # 输出最后10条数据
    print(f"\n【尾盘最后10分钟】")
    for r in records[-10:]:
        change = r['close'] - r['open']
        direction = '↑' if change > 0 else '↓' if change < 0 else '—'
        print(f"  {r['time'][11:]} O:{r['open']:.0f} H:{r['high']:.0f} L:{r['low']:.0f} C:{r['close']:.0f} V:{r['volume']:,} {direction}")

    print(f"\n{'='*60}")

if __name__ == '__main__':
    analyze_date('e:/vsCodeWorkspace/trade_decipher/export/isky_1min_candles.csv')