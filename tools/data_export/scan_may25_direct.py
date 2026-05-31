#!/usr/bin/env python3
"""
直接扫描内存查找5月25日的1分钟K线数据
不依赖已知指针链，而是搜索Excel datetime值
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections import Counter

try:
    import pymem
except ImportError:
    print("需要安装 pymem: pip install pymem")
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

# 5月25日的Excel datetime范围
MAY25_START = (datetime(2026, 5, 25, 0, 0, 0) - datetime(1970, 1, 1)).total_seconds() / 86400 + EXCEL_BASE
MAY25_END = (datetime(2026, 5, 25, 23, 59, 59) - datetime(1970, 1, 1)).total_seconds() / 86400 + EXCEL_BASE

print(f"May 25 Excel range: {MAY25_START:.6f} ~ {MAY25_END:.6f}")

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 获取进程内存区域
print("\n扫描进程内存区域...")
regions = []

try:
    # 使用 pymem 的内存区域列表
    for region in pm.list_modules():
        print(f"  Module: {region.name} @ 0x{region.lpBaseOfDll:08X}")
except:
    pass

# 直接搜索整个用户内存空间
# Windows 用户空间: 0x00010000 - 0x7FFEFFFF
search_ranges = [
    (0x00400000, 0x10000000),  # 主程序区域
    (0x01000000, 0x10000000),  # 可能的数据区域
    (0x06000000, 0x20000000),  # 之前发现数据的区域
]

found_buffers = []

print("\n搜索5月25日datetime值...")
for start, end in search_ranges:
    if start >= end:
        continue

    chunk_size = 0x100000  # 1MB chunks
    addr = start

    while addr < end and addr < 0x7fffffff:
        try:
            # 读取一小块内存
            size = min(chunk_size, end - addr)
            data = pm.read_bytes(addr, size)

            # 搜索Excel datetime值
            for offset in range(0, len(data) - 41, 4):
                try:
                    excel = struct.unpack('<d', data[offset:offset+8])[0]

                    # 检查是否在5月25日范围内
                    if excel >= MAY25_START and excel <= MAY25_END:
                        dt = excel_to_beijing(excel)
                        if dt and dt.hour >= 9 and dt.hour <= 15:
                            # 找到了5月25日的交易时间数据
                            # 检查是否是有效的K线结构
                            if offset + 41 <= len(data):
                                o = struct.unpack('<f', data[offset+8:offset+12])[0]
                                h = struct.unpack('<f', data[offset+12:offset+16])[0]
                                l = struct.unpack('<f', data[offset+16:offset+20])[0]
                                c = struct.unpack('<f', data[offset+20:offset+24])[0]

                                if o > 0 and c > 0 and o < 10000 and h >= l:
                                    buffer_addr = addr + offset
                                    found_buffers.append({
                                        'addr': buffer_addr,
                                        'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                        'open': round(o, 2),
                                        'high': round(h, 2),
                                        'low': round(l, 2),
                                        'close': round(c, 2),
                                    })
                except:
                    pass

        except:
            pass

        addr += chunk_size

print(f"\n找到5月25日数据点: {len(found_buffers)}")

if found_buffers:
    # 按地址分组，识别缓冲区
    buffer_groups = {}
    for item in found_buffers:
        # 对齐到41字节边界
        aligned_addr = item['addr'] // 41 * 41
        if aligned_addr not in buffer_groups:
            buffer_groups[aligned_addr] = []
        buffer_groups[aligned_addr].append(item)

    print(f"\n识别到的缓冲区:")
    for buf_addr, items in sorted(buffer_groups.items())[:10]:
        print(f"  0x{buf_addr:08X}: {len(items)} records")
        if len(items) >= 3:
            # 检查时间间隔
            times = sorted([datetime.strptime(i['datetime'], '%Y-%m-%d %H:%M:%S') for i in items])
            intervals = []
            for j in range(1, min(5, len(times))):
                diff = int((times[j] - times[j-1]).total_seconds() / 60)
                if diff > 0:
                    intervals.append(diff)
            if intervals:
                avg_interval = sum(intervals) / len(intervals)
                print(f"    时间间隔: {avg_interval} 分钟")

    # 导出数据
    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / "isky_1min_2026-05-25_found.csv"

    # 去重
    unique = []
    seen = set()
    for item in sorted(found_buffers, key=lambda x: x['datetime']):
        if item['datetime'] not in seen:
            seen.add(item['datetime'])
            unique.append(item)

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close'])
        writer.writeheader()
        for item in unique:
            writer.writerow({
                'datetime': item['datetime'],
                'open': item['open'],
                'high': item['high'],
                'low': item['low'],
                'close': item['close'],
            })

    print(f"\n导出到: {csv_file}")
    print(f"记录数: {len(unique)}")

    if unique:
        print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

pm.close_process()
print("\n完成!")