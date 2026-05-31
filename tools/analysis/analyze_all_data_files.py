#!/usr/bin/env python3
"""
分析所有已有的K线数据文件，验证数据质量
"""

import csv
from collections import Counter, defaultdict
from datetime import datetime

def analyze_csv(filepath, filename):
    """分析单个CSV文件"""
    
    records = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    records.append({
                        'time': row['datetime'],
                        'open': float(row['open']),
                        'high': float(row['high']),
                        'low': float(row['low']),
                        'close': float(row['close']),
                        'volume': int(row['volume'])
                    })
                except:
                    pass
    except Exception as e:
        return None, str(e)
    
    if not records:
        return None, "无数据"
    
    # 分析
    analysis = {
        'filename': filename,
        'total': len(records),
        'time_range': f"{records[0]['time']} ~ {records[-1]['time']}",
        'price_range': f"{min(r['close'] for r in records):.2f} ~ {max(r['close'] for r in records):.2f}",
        'issues': []
    }
    
    # 检查数据质量
    invalid_high = sum(1 for r in records if r['high'] < 100)
    invalid_low = sum(1 for r in records if r['low'] <= 0)
    invalid_close = sum(1 for r in records if r['close'] > 5000 or r['close'] < 100)
    
    if invalid_high > 0:
        analysis['issues'].append(f"high值异常({invalid_high}条<100)")
    if invalid_low > 0:
        analysis['issues'].append(f"low值异常({invalid_low}条<=0)")
    if invalid_close > 0:
        analysis['issues'].append(f"close值异常({invalid_close}条)")
    
    # 时间间隔分析
    intervals = defaultdict(int)
    unique_times = sorted(set(r['time'] for r in records))
    for i in range(1, len(unique_times)):
        t1 = datetime.strptime(unique_times[i-1], '%Y-%m-%d %H:%M:%S')
        t2 = datetime.strptime(unique_times[i], '%Y-%m-%d %H:%M:%S')
        diff = int((t2 - t1).total_seconds() / 60)
        if diff > 0:
            intervals[diff] += 1
    
    if intervals:
        dominant = max(intervals.items(), key=lambda x: x[1])
        analysis['interval'] = f"主间隔={dominant[0]}分钟({dominant[1]}次)"
        
        if dominant[0] == 1:
            analysis['type'] = "1分钟K线"
        elif dominant[0] == 5:
            analysis['type'] = "5分钟K线"
        else:
            analysis['type'] = "非标准周期"
    else:
        analysis['interval'] = "无法判断"
        analysis['type'] = "未知"
    
    # 按日期统计
    by_date = Counter(r['time'][:10] for r in records)
    analysis['by_date'] = dict(sorted(by_date.items()))
    
    return analysis, None

def main():
    import os
    base_path = "/mnt/f/vscodeWorkspace/trade_decipher/data/memory-data"
    
    print("="*70)
    print("所有K线数据文件分析")
    print("="*70)
    
    files = [
        'current_1min_kline.csv',
        'isky_1min_all_dates.csv',
        'isky_1min_2026-05-24.csv',
        'buffer_records.csv',
        'isky_5min_2026-05-23_YPTWS.csv',
    ]
    
    results = []
    
    for fname in files:
        fpath = os.path.join(base_path, fname)
        if os.path.exists(fpath):
            analysis, error = analyze_csv(fpath, fname)
            if analysis:
                results.append(analysis)
            else:
                print(f"\n{fname}: {error}")
        else:
            print(f"\n{fname}: 文件不存在")
    
    # 输出结果
    for r in results:
        print(f"\n{'─'*70}")
        print(f"【{r['filename']}】")
        print(f"  总记录: {r['total']} 条")
        print(f"  类型: {r['type']}")
        print(f"  时间范围: {r['time_range']}")
        print(f"  价格范围: {r['price_range']}")
        print(f"  时间间隔: {r['interval']}")
        
        if r['issues']:
            print(f"  ⚠️ 问题: {', '.join(r['issues'])}")
        else:
            print(f"  ✓ 数据质量正常")
        
        if r['by_date']:
            print(f"  按日期:")
            for date, count in r['by_date'].items():
                ideal = 390 if r['type'] == "1分钟K线" else 78 if r['type'] == "5分钟K线" else "?"
                if ideal != "?" and count >= int(ideal) * 0.9:
                    status = "✓"
                else:
                    status = "⚠️"
                print(f"    {date}: {count}条 (理想值={ideal}) {status}")
    
    print(f"\n{'='*70}")
    print("总结")
    print("="*70)
    
    # 找出正确的文件
    good_files = [r for r in results if not r['issues'] and r['type'] in ['1分钟K线', '5分钟K线']]
    
    if good_files:
        print(f"\n可用的高质量数据文件:")
        for r in good_files:
            print(f"  - {r['filename']} ({r['type']}, {r['total']}条)")
    else:
        print(f"\n⚠️ 当前没有高质量的K线数据文件!")
        print(f"\n需要重新导出数据，使用正确的脚本:")
        print(f"  - scan_by_decompile.py (period==1 过滤)")
        print(f"  - verify_1min_count.py (验证脚本)")
    
    print(f"\n完成!")

if __name__ == '__main__':
    main()