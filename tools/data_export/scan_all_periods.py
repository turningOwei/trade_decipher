#!/usr/bin/env python3
"""
完整遍历+0x1FC链表，找出所有周期的数据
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

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore')

    print(f"\n{'='*60}")
    print(f"品种[{i}] '{name.strip()}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    # iVar1结构: +0x0=?, +0x4=节点数?, +0x10=尾节点?, +0x14=?, +0xC=链表头
    iVar1_fields = {}
    for offset in [0x0, 0x4, 0x10, 0x14]:
        iVar1_fields[offset] = read_ptr(pm, iVar1 + offset)

    print(f"iVar1 @ 0x{iVar1:08X}")
    print(f"  +0x00: 0x{iVar1_fields[0x0]:08X}")
    print(f"  +0x04: 0x{iVar1_fields[0x4]:08X} ({iVar1_fields[0x4]} nodes?)")
    print(f"  +0x10: 0x{iVar1_fields[0x10]:08X} (tail?)")
    print(f"  +0x14: 0x{iVar1_fields[0x14]:08X}")

    # 链表头
    head = read_ptr(pm, iVar1 + 0xc)
    if head == 0:
        continue

    print(f"  链表头 @ +0xC: 0x{head:08X}")

    # 遍历完整链表
    visited = set()
    node = head
    node_count = 0
    period_map = {}

    while node != 0 and node not in visited and len(visited) < 100:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        node_count += 1

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            if period not in period_map:
                period_map[period] = []

            period_map[period].append({
                'node': node,
                'meta': meta,
                'count': count,
                'buffer': buffer,
            })

            # 读取缓冲区数据统计
            if buffer != 0 and buffer < 0x7fffffff:
                stride = 41
                try:
                    data = pm.read_bytes(buffer, 0x80000)
                    by_date = Counter()

                    for j in range(0, len(data) - stride, stride):
                        excel = struct.unpack('<d', data[j:j+8])[0]
                        if excel > EXCEL_BASE and excel < 50000:
                            dt = excel_to_beijing(excel)
                            if dt:
                                by_date[dt.strftime('%Y-%m-%d')] += 1

                    if count < 0:
                        # count=-1时计算实际数量
                        actual_count = sum(by_date.values())
                        period_map[period][-1]['actual_count'] = actual_count

                    print(f"  Node[{node_count}] period={period} count={count} buffer=0x{buffer:08X}")
                    print(f"    日期: {dict(sorted(by_date.items())[-5:])}")
                except Exception as e:
                    print(f"  Node[{node_count}] period={period} count={count} buffer读取失败")

        node = next_node

    print(f"\n  链表遍历完成: {node_count}个节点")
    print(f"  周期分布: {dict((p, len(v)) for p, v in period_map.items())}")

    # 检查1分钟周期是否有5月23数据
    if 1 in period_map:
        print(f"\n  1分钟数据节点: {len(period_map[1])}个")
        for node_info in period_map[1]:
            buffer = node_info['buffer']
            if buffer == 0 or buffer > 0x7fffffff:
                continue

            stride = 41
            try:
                data = pm.read_bytes(buffer, 0x100000)
                may23_records = []

                for j in range(0, len(data) - stride, stride):
                    excel = struct.unpack('<d', data[j:j+8])[0]
                    if excel < EXCEL_BASE or excel > 50000:
                        continue

                    dt = excel_to_beijing(excel)
                    if dt is None:
                        continue

                    dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                    if not dt_str.startswith('2026-05-23'):
                        continue

                    o = struct.unpack('<f', data[j+8:j+12])[0]
                    h = struct.unpack('<f', data[j+12:j+16])[0]
                    l = struct.unpack('<f', data[j+16:j+20])[0]
                    c = struct.unpack('<f', data[j+20:j+24])[0]
                    v = struct.unpack('<f', data[j+24:j+28])[0]

                    if o > 0 and c > 0 and o < 10000 and h >= l:
                        may23_records.append({
                            'datetime': dt_str,
                            'open': round(o, 2),
                            'high': round(h, 2),
                            'low': round(l, 2),
                            'close': round(c, 2),
                            'volume': int(v) if v > 0 else 0,
                        })

                if may23_records:
                    print(f"    *** buffer=0x{buffer:08X}: 5月23日 {len(may23_records)}条 ***")

                    # 导出
                    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
                    csv_file = output_dir / f"isky_1min_2026-05-23_{name.strip()}.csv"

                    may23_records.sort(key=lambda x: x['datetime'])
                    seen = set()
                    unique = [r for r in may23_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

                    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                        writer.writeheader()
                        writer.writerows(unique)

                    print(f"    导出: {csv_file}")
                    print(f"    时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

            except Exception as e:
                print(f"    buffer读取失败: {e}")

pm.close_process()
print("\n完成!")