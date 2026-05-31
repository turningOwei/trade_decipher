#!/usr/bin/env python3
"""
重新检查 +0x1FC 链表结构
按反编译源码理解数据结构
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

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

all_may23_data = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore')

    print(f"\n品种[{i}] '{name}' @ 0x{variety:08X}")

    # +0x1FC K线数据管理器
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    print(f"  +0x1FC → 0x{ptr_1fc:08X}")

    # 检查管理器结构（参考反编译源码）
    # iVar1 在 +0x8
    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    print(f"    iVar1 @ +0x8 → 0x{iVar1:08X}")

    # 链表头在 iVar1 + 0xC
    head = read_ptr(pm, iVar1 + 0xc)
    if head == 0:
        continue

    print(f"    链表头 @ iVar1+0xC → 0x{head:08X}")

    # 遍历链表
    visited = set()
    node = head
    node_count = 0

    while node != 0 and node not in visited and len(visited) < 200:
        visited.add(node)
        next_node = read_ptr(pm, node)

        # meta 在 node + 8
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            # period 在 meta + 0x14
            period = pm.read_bytes(meta + 0x14, 1)[0]

            # count 在 meta + 0x18
            count = read_int(pm, meta + 0x18)

            # buffer 在 meta + 0x24
            buffer = read_ptr(pm, meta + 0x24)

            node_count += 1

            if buffer != 0 and buffer < 0x7fffffff:
                # 检查缓冲区内容
                stride = 41

                try:
                    data = pm.read_bytes(buffer, 0x80000)

                    # 统计日期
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

                        prev_dt = dt

                    main_interval = intervals.most_common(1)[0][0] if intervals else 0

                    if node_count <= 10:  # 只显示前10个节点
                        print(f"    Node[{node_count}] meta=0x{meta:08X} period={period} buffer=0x{buffer:08X}")
                        print(f"      count={count}, 主要间隔={main_interval}分钟")
                        print(f"      日期: {dict(sorted(by_date.items())[-5:])}")

                    # 检查5月23日数据
                    may23_count = by_date.get(TARGET_DATE, 0)
                    if may23_count > 0 and main_interval == 1:
                        print(f"      *** 发现5月23日1分钟数据: {may23_count}条 ***")

                        # 导出
                        records = []
                        for j in range(0, len(data) - stride, stride):
                            excel = struct.unpack('<d', data[j:j+8])[0]
                            if excel < EXCEL_BASE or excel > 50000:
                                continue

                            dt = excel_to_beijing(excel)
                            if dt is None:
                                continue

                            dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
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

                        if records:
                            all_may23_data.extend(records)

                except Exception as e:
                    if node_count <= 10:
                        print(f"    Node[{node_count}] meta=0x{meta:08X} 读取失败: {e}")

        node = next_node

pm.close_process()

# 汇总结果
if all_may23_data:
    all_may23_data.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in all_may23_data if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"5月23日数据汇总")
    print(f"{'='*60}")
    print(f"总记录: {len(unique)}")

    if unique:
        print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

        # 导出
        output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
        csv_file = output_dir / f"isky_1min_{TARGET_DATE}_final.csv"

        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
            writer.writeheader()
            writer.writerows(unique)

        print(f"导出文件: {csv_file}")

        # 样例
        print(f"\n前20条:")
        for r in unique[:20]:
            print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

else:
    print(f"\n未找到5月23日的1分钟数据")

print("\n完成!")