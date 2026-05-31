#!/usr/bin/env python3
"""
解析MIN.DY2文件 - 分析完整数据结构
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections import Counter

MIN_DY2_PATH = Path("E:/trade/DATA/DriverRTA/MIN.DY2")
OUTPUT_DIR = Path("f:/vscodeWorkspace/trade_decipher/data/memory-data")

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

# 获取文件修改时间
import os
file_mtime = os.path.getmtime(MIN_DY2_PATH)
file_date = datetime.fromtimestamp(file_mtime).strftime('%Y-%m-%d')
print(f"文件: {MIN_DY2_PATH}")
print(f"修改时间: {file_date}")

with open(MIN_DY2_PATH, 'rb') as f:
    # 读取文件头（32字节）
    header = f.read(32)

    version = struct.unpack('<I', header[0:4])[0]
    stock_count = struct.unpack('<I', header[12:16])[0]
    data_type = struct.unpack('<I', header[28:32])[0]

    print(f"版本: {version}, 股票数: {stock_count}, 数据类型: {data_type}")

    # 读取股票索引
    stocks = []
    for i in range(stock_count):
        index_data = f.read(28)
        if len(index_data) < 28:
            break
        record_count = struct.unpack('<I', index_data[0:4])[0]
        name_bytes = index_data[12:16]
        name = name_bytes.decode('gbk', errors='ignore').rstrip('\x00')
        stocks.append({'index': i, 'record_count': record_count, 'name': name})

    print(f"股票索引: {stocks[:5]}")

    # 跳到数据区 (0x560200)
    data_start = 0x560200
    f.seek(data_start)
    data = f.read()

    print(f"数据区大小: {len(data)} bytes")

    # 解析记录（45字节stride）
    stride = 45
    records = []

    for j in range(0, len(data) - stride, stride):
        counter = struct.unpack('<I', data[j:j+4])[0]
        marker = data[j+4]

        # 步骤索引
        step = counter // 95443718

        # 读取OHLCV
        try:
            o = struct.unpack('<f', data[j+8:j+12])[0]
            h = struct.unpack('<f', data[j+12:j+16])[0]
            l = struct.unpack('<f', data[j+16:j+20])[0]
            c = struct.unpack('<f', data[j+20:j+24])[0]
            v = struct.unpack('<f', data[j+24:j+28])[0]

            if o > 0 and c > 0 and o < 10000 and h >= l:
                # 时间计算
                if step < 120:
                    hour = 9
                    minute = 30 + step
                else:
                    hour = 13
                    minute = step - 120

                if minute >= 60:
                    hour += minute // 60
                    minute = minute % 60

                stock_marker = 'AC' if marker == 0xAC else 'AD'

                # 使用文件日期作为基准
                dt_str = f"{file_date} {hour:02d}:{minute:02d}:00"

                records.append({
                    'step': step,
                    'marker': stock_marker,
                    'datetime': dt_str,
                    'open': round(o, 2),
                    'high': round(h, 2),
                    'low': round(l, 2),
                    'close': round(c, 2),
                    'volume': int(v) if v > 0 else 0,
                })
        except:
            pass

    print(f"\n总记录: {len(records)}")
    print(f"按股票标记: {Counter(r['marker'] for r in records)}")

    # 按步骤统计
    step_counts = Counter(r['step'] for r in records)
    print(f"步骤范围: {min(step_counts.keys())} ~ {max(step_counts.keys())}")
    print(f"步骤分布(前10): {dict(sorted(step_counts.items())[:10])}")

    # 导出数据
    if records:
        # 按标记分开
        for marker in ['AC', 'AD']:
            marker_records = [r for r in records if r['marker'] == marker]
            if marker_records:
                csv_file = OUTPUT_DIR / f"min_dy2_{marker}.csv"

                # 只写OHLCV字段
                with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                    writer.writeheader()
                    for r in marker_records:
                        writer.writerow({
                            'datetime': r['datetime'],
                            'open': r['open'],
                            'high': r['high'],
                            'low': r['low'],
                            'close': r['close'],
                            'volume': r['volume'],
                        })

                print(f"\n{marker}导出: {csv_file}")
                print(f"  记录数: {len(marker_records)}")
                print(f"  时间范围: {marker_records[0]['datetime']} ~ {marker_records[-1]['datetime']}")

                # 检查间隔
                times = sorted([datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in marker_records])
                intervals = Counter()
                for k in range(1, len(times)):
                    diff = int((times[k] - times[k-1]).total_seconds() / 60)
                    intervals[diff] += 1
                print(f"  时间间隔分布: {dict(intervals)}")

                print(f"\n  前5条:")
                for r in marker_records[:5]:
                    print(f"    {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

print("\n完成!")