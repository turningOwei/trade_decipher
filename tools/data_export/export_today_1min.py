#!/usr/bin/env python3
"""
导出今天(2026-05-25)的1分钟K线数据到数据库
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter

try:
    import pymem
except ImportError:
    print("需要安装pymem: pip install pymem")
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800
TARGET_DATE = "2026-05-25"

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

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

all_today_data = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    print(f"\n品种[{i}] '{name}'")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    head = read_ptr(pm, iVar1 + 0xc)
    if head == 0:
        continue

    # 遍历链表找1分钟数据节点(Node[1]通常是当前1分钟数据)
    visited = set()
    node = head
    node_count = 0

    while node != 0 and node not in visited and len(visited) < 50:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        node_count += 1

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            # 只处理第一个节点(Node[1]),这是当前1分钟数据
            if node_count == 1 and buffer != 0 and buffer < 0x7fffffff:
                stride = 41
                try:
                    # 读取缓冲区
                    data = pm.read_bytes(buffer, 0x80000)

                    records = []
                    intervals = Counter()
                    prev_dt = None

                    for j in range(0, len(data) - stride, stride):
                        excel = struct.unpack('<d', data[j:j+8])[0]
                        if excel < EXCEL_BASE or excel > 50000:
                            continue

                        dt = excel_to_beijing(excel)
                        if dt is None:
                            continue

                        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                        date_str = dt.strftime('%Y-%m-%d')

                        if prev_dt and dt > prev_dt:
                            diff = int((dt - prev_dt).total_seconds() / 60)
                            intervals[diff] += 1
                        prev_dt = dt

                        # 只导出今天的数据
                        if date_str != TARGET_DATE:
                            continue

                        o = struct.unpack('<f', data[j+8:j+12])[0]
                        h = struct.unpack('<f', data[j+12:j+16])[0]
                        l = struct.unpack('<f', data[j+16:j+20])[0]
                        c = struct.unpack('<f', data[j+20:j+24])[0]
                        v = struct.unpack('<f', data[j+24:j+28])[0]

                        if o > 0 and c > 0 and o < 10000 and h >= l:
                            records.append({
                                'variety': name,
                                'datetime': dt_str,
                                'open': round(o, 2),
                                'high': round(h, 2),
                                'low': round(l, 2),
                                'close': round(c, 2),
                                'volume': int(v) if v > 0 else 0,
                            })

                    if records:
                        main_interval = intervals.most_common(1)[0][0] if intervals else 0
                        print(f"  Node[1] buffer=0x{buffer:08X}: {TARGET_DATE}={len(records)}条, interval={main_interval}min")
                        all_today_data.extend(records)
                    else:
                        print(f"  Node[1] buffer=0x{buffer:08X}: 无{TARGET_DATE}数据")

                except Exception as e:
                    print(f"  Node[1] buffer读取失败: {e}")

        node = next_node

pm.close_process()

# 汇总并导出
if all_today_data:
    all_today_data.sort(key=lambda x: (x['variety'], x['datetime']))
    seen = set()
    unique = [r for r in all_today_data if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"{TARGET_DATE} 1分钟K线数据汇总")
    print(f"{'='*60}")
    print(f"总记录: {len(unique)}")

    # 按品种统计
    by_variety = Counter(r['variety'] for r in unique)
    print(f"品种分布: {dict(by_variety)}")

    # 导出到CSV
    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"

    for variety_name in by_variety:
        variety_data = [r for r in unique if r['variety'] == variety_name]

        if variety_data:
            csv_file = output_dir / f"isky_1min_{TARGET_DATE}_{variety_name}.csv"

            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                writer.writeheader()
                for r in variety_data:
                    writer.writerow({
                        'datetime': r['datetime'],
                        'open': r['open'],
                        'high': r['high'],
                        'low': r['low'],
                        'close': r['close'],
                        'volume': r['volume'],
                    })

            print(f"\n导出 {variety_name}: {csv_file}")
            print(f"  时间范围: {variety_data[0]['datetime']} ~ {variety_data[-1]['datetime']}")

            # 显示前10条
            print(f"  前10条:")
            for r in variety_data[:10]:
                print(f"    {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

else:
    print(f"\n未找到{TARGET_DATE}的1分钟数据")

print("\n完成!")