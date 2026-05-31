#!/usr/bin/env python3
"""
完整扫描品种[1]（天王参玉品 YPTWS）的所有缓冲区
找出所有包含5月数据的缓冲区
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

# 品种[1] YPTWS
variety_list = read_ptr(pm, read_ptr(pm, 0x00c90b34) + 0x94)
variety = read_ptr(pm, variety_list + 1 * 4)

print(f"品种[1] YPTWS @ 0x{variety:08X}")

ptr_1fc = read_ptr(pm, variety + 0x1fc)
print(f"K线管理器: 0x{ptr_1fc:08X}")

# 检查管理器的结构
print("\n管理器结构:")
for offset in range(0, 0x30, 4):
    val = read_ptr(pm, ptr_1fc + offset)
    if val != 0:
        print(f"  +0x{offset:02X}: 0x{val:08X}")

iVar1 = read_ptr(pm, ptr_1fc + 8)
print(f"\niVar1: 0x{iVar1:08X}")

if iVar1 != 0:
    # 检查iVar1结构
    print("iVar1结构:")
    for offset in range(0, 0x20, 4):
        val = read_ptr(pm, iVar1 + offset)
        print(f"  +0x{offset:02X}: 0x{val:08X}")

    head = read_ptr(pm, iVar1 + 0xc)
    print(f"\n链表头: 0x{head:08X}")

    # 遍历完整链表
    visited = set()
    node = head
    buffer_list = []

    while node != 0 and node not in visited and len(visited) < 200:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            if buffer != 0 and buffer < 0x7fffffff:
                buffer_list.append({
                    'node': node,
                    'meta': meta,
                    'period': period,
                    'count': count,
                    'buffer': buffer,
                })

        node = next_node

    print(f"\n发现 {len(buffer_list)} 个缓冲区节点")

    # 分析每个缓冲区
    stride = 41
    may23_1min_records = []

    for b in buffer_list:
        buffer = b['buffer']
        period = b['period']
        count = b['count']

        print(f"\n{'='*60}")
        print(f"缓冲区 0x{buffer:08X} period={period} count={count}")

        try:
            data = pm.read_bytes(buffer, 0x80000)

            records = []
            by_date = Counter()
            intervals = Counter()
            prev_dt = None

            for j in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[j:j+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                by_date[dt.strftime('%Y-%m-%d')] += 1

                if prev_dt and dt > prev_dt:
                    diff = int((dt - prev_dt).total_seconds() / 60)
                    intervals[diff] += 1

                o = struct.unpack('<f', data[j+8:j+12])[0]
                h = struct.unpack('<f', data[j+12:j+16])[0]
                l = struct.unpack('<f', data[j+16:j+20])[0]
                c = struct.unpack('<f', data[j+20:j+24])[0]
                v = struct.unpack('<f', data[j+24:j+28])[0]

                if o > 0 and c > 0 and o < 10000 and h >= l:
                    dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                    records.append({
                        'datetime': dt_str,
                        'open': round(o, 2),
                        'high': round(h, 2),
                        'low': round(l, 2),
                        'close': round(c, 2),
                        'volume': int(v) if v > 0 else 0,
                    })

                    # 收集5月23日且间隔=1分钟的数据
                    if dt_str.startswith('2026-05-23'):
                        may23_1min_records.append(records[-1])

                prev_dt = dt

            main_interval = intervals.most_common(1)[0][0] if intervals else 0

            print(f"  有效记录: {len(records)}")
            print(f"  主要时间间隔: {main_interval}分钟")
            print(f"  日期分布(前5): {dict(sorted(by_date.items())[:5])}")

            # 检查5月数据
            may_dates = [d for d in by_date.keys() if d.startswith('2026-05')]
            if may_dates:
                print(f"  5月数据日期: {may_dates}")
                for d in may_dates:
                    print(f"    {d}: {by_date[d]}条")

        except Exception as e:
            print(f"  读取失败: {e}")

pm.close_process()

# 汇总
if may23_1min_records:
    may23_1min_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in may23_1min_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print("5月23日数据汇总")
    print(f"{'='*60}")
    print(f"总记录数: {len(unique)}")

    if unique:
        print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

        # 验证间隔
        times = [datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in unique]
        intervals = Counter()
        for i in range(1, len(times)):
            diff = int((times[i] - times[i-1]).total_seconds() / 60)
            intervals[diff] += 1
        print(f"时间间隔分布: {dict(intervals)}")

        # 导出
        output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
        csv_file = output_dir / "isky_1min_2026-05-23_YPTWS_all.csv"

        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
            writer.writeheader()
            writer.writerows(unique)

        print(f"\n导出文件: {csv_file}")

        print(f"\n前20条:")
        for r in unique[:20]:
            print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")
else:
    print("\n未找到5月23日的数据")

print("\n完成!")