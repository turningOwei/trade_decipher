#!/usr/bin/env python3
"""
过滤和整理蜡烛图数据
去除无效记录，保留有效历史数据
"""

import csv
from pathlib import Path
from datetime import datetime

def is_valid_candle(row: dict) -> bool:
    """验证是否为有效蜡烛记录"""
    try:
        # 检查价格有效性
        open_p = float(row['open'])
        high_p = float(row['high'])
        low_p = float(row['low'])
        close_p = float(row['close'])

        # 价格必须为正数且在合理范围
        if open_p <= 0 or close_p <= 0:
            return False

        # 价格范围检查 (股票价格 0.01 - 100000)
        if open_p > 100000 or close_p > 100000:
            return False

        # high >= low
        if high_p < low_p:
            return False

        # 检查日期有效性
        dt = row['datetime']
        if dt == 'N/A' or not dt:
            return False

        # 检查是否为有效日期格式
        try:
            datetime.strptime(dt, '%Y-%m-%d %H:%M:%S')
        except:
            return False

        # high和low不能为0（除非是特殊情况）
        if high_p == 0 and low_p == 0:
            return False

        return True

    except:
        return False

def filter_and_export():
    """过滤并导出有效数据"""
    input_file = Path("e:/vsCodeWorkspace/trade_decipher/data/export/candles/candles_full_export.csv")
    output_file = Path("e:/vsCodeWorkspace/trade_decipher/data/export/candles/candles_valid.csv")

    valid_records = []
    invalid_count = 0

    with open(input_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if is_valid_candle(row):
                valid_records.append(row)
            else:
                invalid_count += 1

    # 按时间排序
    valid_records.sort(key=lambda x: x['datetime'])

    # 导出
    with open(output_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume', 'address']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(valid_records)

    print(f"=== 数据过滤完成 ===")
    print(f"有效记录: {len(valid_records)}")
    print(f"无效记录: {invalid_count}")
    print(f"输出文件: {output_file}")

    # 统计
    if valid_records:
        dates = [r['datetime'] for r in valid_records]
        print(f"\n时间范围:")
        print(f"  开始: {min(dates)}")
        print(f"  结束: {max(dates)}")

        # 按日期分组统计
        daily_counts = {}
        for d in dates:
            day = d.split()[0]
            daily_counts[day] = daily_counts.get(day, 0) + 1

        print(f"  共 {len(daily_counts)} 个交易日")

        # 价格统计
        closes = [float(r['close']) for r in valid_records]
        highs = [float(r['high']) for r in valid_records]
        lows = [float(r['low']) for r in valid_records]

        print(f"\n价格统计:")
        print(f"  最高价: {max(highs):.2f}")
        print(f"  最低价: {min(lows):.2f}")
        print(f"  收盘价范围: {min(closes):.2f} ~ {max(closes):.2f}")

        # 成交量统计
        volumes = [int(r['volume']) for r in valid_records if int(r['volume']) > 0]
        if volumes:
            print(f"\n成交量统计:")
            print(f"  最大: {max(volumes)}")
            print(f"  最小: {min(volumes)}")
            print(f"  平均: {sum(volumes)//len(volumes)}")

    return valid_records

def export_by_symbol(records: list):
    """按股票代码分组导出（如果有多个股票）"""
    # 当前数据看起来是单一股票的模拟数据
    pass

def main():
    filter_and_export()

if __name__ == "__main__":
    main()