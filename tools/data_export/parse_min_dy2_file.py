#!/usr/bin/env python3
"""
直接解析MIN.DY2文件获取5月23日的1分钟K线数据
文件格式来自load.md分析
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
TARGET_DATE = "2026-05-23"

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

print(f"解析文件: {MIN_DY2_PATH}")

with open(MIN_DY2_PATH, 'rb') as f:
    # 读取文件头（32字节）
    header = f.read(32)
    print(f"文件头: {header[:16].hex()}")

    version = struct.unpack('<I', header[0:4])[0]
    separator = header[4:8].decode('ascii', errors='ignore')
    buffer_size = struct.unpack('<I', header[8:12])[0]
    stock_count = struct.unpack('<I', header[12:16])[0]
    record_size = struct.unpack('<I', header[16:20])[0]
    record_bytes = struct.unpack('<I', header[20:24])[0]
    data_size = struct.unpack('<I', header[24:28])[0]
    data_type = struct.unpack('<I', header[28:32])[0]

    print(f"版本: {version}")
    print(f"分隔符: '{separator}'")
    print(f"缓冲区大小: {buffer_size}")
    print(f"股票数量: {stock_count}")
    print(f"记录大小: {record_size}")
    print(f"记录字节数: {record_bytes}")
    print(f"数据区大小: {data_size}")
    print(f"数据类型: {data_type} (2=MIN)")

    # 读取股票索引（每条28字节）
    print(f"\n读取股票索引...")
    stocks = []
    for i in range(stock_count):
        index_data = f.read(28)
        if len(index_data) < 28:
            break

        # 结构: [记录数:4][?:8][名称:4][?:12]
        record_count = struct.unpack('<I', index_data[0:4])[0]
        name_bytes = index_data[12:16]
        try:
            name = name_bytes.decode('gbk', errors='ignore').rstrip('\x00')
        except:
            name = 'unknown'

        stocks.append({
            'index': i,
            'record_count': record_count,
            'name': name,
        })

    print(f"股票索引:")
    for s in stocks[:10]:
        print(f"  [{s['index']}] 记录数={s['record_count']}, 名称='{s['name']}'")

    # 跳过零填充区域（到0x560200）
    current_pos = f.tell()
    data_start = 0x560200
    if current_pos < data_start:
        f.seek(data_start)
        print(f"\n跳过零填充区域: {current_pos} -> {data_start}")

    # 读取数据区
    # 每条记录45字节: 4-byte counter + 41-byte data
    stride = 45
    print(f"\n读取数据区，起始偏移: 0x{data_start:X}")

    all_records = []
    by_stock = Counter()
    by_date = Counter()

    # 读取整个数据区
    data = f.read()

    print(f"数据区大小: {len(data)} bytes")

    for j in range(0, len(data) - stride, stride):
        # 读取步骤计数器
        counter = struct.unpack('<I', data[j:j+4])[0]

        # 读取标记字节
        marker = data[j+4]

        # 计算步骤索引
        step = counter // 95443718

        # 读取K线数据（从标记字节后开始）
        # 结构: [marker:1][?:3][OHLCV:20][其他:16]
        try:
            # OHLC数据在 +5 到 +21 位置（相对记录起始）
            o = struct.unpack('<f', data[j+8:j+12])[0]
            h = struct.unpack('<f', data[j+12:j+16])[0]
            l = struct.unpack('<f', data[j+16:j+20])[0]
            c = struct.unpack('<f', data[j+20:j+24])[0]
            v = struct.unpack('<f', data[j+24:j+28])[0]

            if o > 0 and c > 0 and o < 10000 and h >= l:
                # 时间计算：步骤->分钟
                # 步骤0-119: 09:30-11:29
                # 步骤120-239: 13:00-14:59
                if step < 120:
                    hour = 9
                    minute = 30 + step
                else:
                    hour = 13
                    minute = (step - 120)

                if minute >= 60:
                    hour += minute // 60
                    minute = minute % 60

                # 日期来自文件修改时间（假设是当天）
                # 但我们需要找到具体日期 - 检查trailer字段
                trailer = struct.unpack('<I', data[j+40:j+44])[0]

                # 暂时用marker区分股票
                stock_marker = 'AC' if marker == 0xAC else 'AD'

                dt_str = f"{TARGET_DATE} {hour:02d}:{minute:02d}:00"

                all_records.append({
                    'counter': counter,
                    'step': step,
                    'marker': stock_marker,
                    'datetime': dt_str,
                    'open': round(o, 2),
                    'high': round(h, 2),
                    'low': round(l, 2),
                    'close': round(c, 2),
                    'volume': int(v) if v > 0 else 0,
                    'trailer': trailer,
                })

                by_stock[stock_marker] += 1
                by_date[TARGET_DATE] += 1

        except:
            pass

print(f"\n记录统计:")
print(f"总记录: {len(all_records)}")
print(f"按股票: {dict(by_stock)}")

if all_records:
    # 按时间和股票排序
    all_records.sort(key=lambda x: (x['marker'], x['datetime']))

    # 分别导出AC和AD
    for marker in ['AC', 'AD']:
        marker_records = [r for r in all_records if r['marker'] == marker]
        if marker_records:
            csv_file = OUTPUT_DIR / f"isky_min_dy2_{TARGET_DATE}_{marker}.csv"
            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume', 'step', 'counter'])
                writer.writeheader()
                writer.writerows(marker_records)

            print(f"\n{marker}记录导出:")
            print(f"  文件: {csv_file}")
            print(f"  记录数: {len(marker_records)}")
            print(f"  时间范围: {marker_records[0]['datetime']} ~ {marker_records[-1]['datetime']}")
            print(f"  步骤范围: {marker_records[0]['step']} ~ {marker_records[-1]['step']}")

            print(f"\n  前10条:")
            for r in marker_records[:10]:
                print(f"    {r['datetime']} step={r['step']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

print("\n完成!")