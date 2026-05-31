#!/usr/bin/env python3
"""
直接读取period=1缓冲区的完整数据
查找5月23日的1分钟K线数据
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter

try:
    import pymem
except ImportError:
    exit(1)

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

def read_ptr(pm, addr):
    return struct.unpack('<I', pm.read_bytes(addr, 4))[0]

def read_int(pm, addr):
    return struct.unpack('<i', pm.read_bytes(addr, 4))[0]

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")
print(f"目标日期: {TARGET_DATE}")

all_may23_records = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    print(f"\n品种[{i}] @ 0x{variety:08X}")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    head = read_ptr(pm, iVar1 + 0xc)
    if head == 0:
        continue

    # 遍历链表找period=1的缓冲区
    visited = set()
    node = head

    while node != 0 and node not in visited and len(visited) < 50:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            if buffer != 0 and buffer < 0x7fffffff and period == 1:
                print(f"  找到period=1缓冲区: 0x{buffer:08X}, count={count}")

                # 读取完整缓冲区 (512KB)
                stride = 41
                try:
                    data = pm.read_bytes(buffer, 0x80000)

                    records = []
                    by_date = Counter()

                    for j in range(0, len(data) - stride, stride):
                        excel = struct.unpack('<d', data[j:j+8])[0]
                        if excel < EXCEL_BASE or excel > 50000:
                            continue

                        dt = excel_to_beijing(excel)
                        if dt is None:
                            continue

                        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                        date_str = dt.strftime('%Y-%m-%d')
                        by_date[date_str] += 1

                        # 只收集目标日期的数据
                        if not dt_str.startswith(TARGET_DATE):
                            continue

                        o = struct.unpack('<f', data[j+8:j+12])[0]
                        h = struct.unpack('<f', data[j+12:j+16])[0]
                        l = struct.unpack('<f', data[j+16:j+20])[0]
                        c = struct.unpack('<f', data[j+20:j+24])[0]
                        v = struct.unpack('<f', data[j+24:j+28])[0]

                        if o > 0 and c > 0 and o < 10000 and h >= l:
                            records.append({
                                'datetime': dt_str,
                                'open': round(o, 2),
                                'high': round(h, 2),
                                'low': round(l, 2),
                                'close': round(c, 2),
                                'volume': int(v) if v > 0 else 0,
                            })

                    print(f"  缓冲区日期分布: {dict(sorted(by_date.items()))}")

                    if records:
                        print(f"  {TARGET_DATE}数据: {len(records)}条")
                        all_may23_records.extend(records)

                        # 检查时间间隔
                        times = sorted([datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in records])
                        intervals = []
                        for k in range(1, min(20, len(times))):
                            diff = int((times[k] - times[k-1]).total_seconds() / 60)
                            if diff > 0:
                                intervals.append(diff)

                        if intervals:
                            avg_interval = sum(intervals) / len(intervals)
                            print(f"  平均时间间隔: {avg_interval}分钟")

                except Exception as e:
                    print(f"  读取失败: {e}")

        node = next_node

pm.close_process()

# 汇总
if all_may23_records:
    all_may23_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = []
    for r in all_may23_records:
        if r['datetime'] not in seen:
            seen.add(r['datetime'])
            unique.append(r)

    print(f"\n{'='*60}")
    print(f"{TARGET_DATE} 数据汇总")
    print(f"{'='*60}")
    print(f"总记录数: {len(unique)}")
    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    closes = [r['close'] for r in unique]
    volumes = [r['volume'] for r in unique]
    print(f"收盘价范围: {min(closes):.2f} ~ {max(closes):.2f}")
    print(f"成交量范围: {min(volumes)} ~ {max(volumes)}")

    # 导出
    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"\n导出文件: {csv_file}")

    # 样例数据
    print(f"\n前10条数据:")
    for r in unique[:10]:
        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")
else:
    print(f"\n未找到{TARGET_DATE}的1分钟K线数据!")
    print("内存中可能只有最近1-2天的数据")