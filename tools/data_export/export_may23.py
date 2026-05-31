#!/usr/bin/env python3
"""
导出所有5月23日1分钟数据
从YPTWS品种的多个缓冲区组合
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
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip()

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

    # 遍历链表找所有period=1的节点
    visited = set()
    node = head
    node_count = 0

    while node != 0 and node not in visited and len(visited) < 100:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        node_count += 1

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            if period == 1 and buffer != 0 and buffer < 0x7fffffff:
                # 计算实际缓冲区大小
                # 如果count > 0，大小是 count * 41
                # 如果count < 0，读取固定大小
                if count > 0:
                    buf_size = count * 41 + 100
                else:
                    buf_size = 0x80000

                try:
                    # 分块读取避免问题
                    chunk_size = min(buf_size, 0x80000)
                    data = pm.read_bytes(buffer, chunk_size)

                    stride = 41
                    records = []

                    for j in range(0, len(data) - stride, stride):
                        try:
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
                                    'variety': name,
                                    'datetime': dt_str,
                                    'open': round(o, 2),
                                    'high': round(h, 2),
                                    'low': round(l, 2),
                                    'close': round(c, 2),
                                    'volume': int(v) if v > 0 else 0,
                                    'buffer': f"0x{buffer:08X}",
                                })
                        except:
                            continue

                    if records:
                        print(f"  Node[{node_count}] buffer=0x{buffer:08X} count={count}: May23={len(records)}条")
                        all_may23_data.extend(records)

                except Exception as e:
                    print(f"  Node[{node_count}] buffer=0x{buffer:08X} 读取失败: {e}")

        node = next_node

pm.close_process()

# 汇总并导出
if all_may23_data:
    all_may23_data.sort(key=lambda x: (x['variety'], x['datetime']))
    seen = set()
    unique = [r for r in all_may23_data if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"5月23日1分钟数据汇总")
    print(f"{'='*60}")
    print(f"总记录: {len(unique)}")

    # 按品种统计
    by_variety = Counter(r['variety'] for r in unique)
    print(f"品种分布: {dict(by_variety)}")

    if unique:
        # YPTWS数据
        yptws = [r for r in unique if r['variety'] == 'YPTWS']
        zxlrp = [r for r in unique if r['variety'] == 'ZXLRP']

        print(f"\nYPTWS: {len(yptws)}条")
        if yptws:
            print(f"  时间范围: {yptws[0]['datetime']} ~ {yptws[-1]['datetime']}")

        print(f"\nZXLRP: {len(zxlrp)}条")
        if zxlrp:
            print(f"  时间范围: {zxlrp[0]['datetime']} ~ {zxlrp[-1]['datetime']}")

        # 导出YPTWS (天王参玉品)
        if yptws:
            output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
            csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS.csv"

            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                writer.writeheader()
                for r in yptws:
                    writer.writerow({
                        'datetime': r['datetime'],
                        'open': r['open'],
                        'high': r['high'],
                        'low': r['low'],
                        'close': r['close'],
                        'volume': r['volume'],
                    })

            print(f"\n导出YPTWS: {csv_file}")

            # 显示前20条
            print(f"前20条数据:")
            for r in yptws[:20]:
                print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

        # 导出ZXLRP
        if zxlrp:
            output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
            csv_file = output_dir / f"isky_1min_{TARGET_DATE}_ZXLRP.csv"

            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                writer.writeheader()
                for r in zxlrp:
                    writer.writerow({
                        'datetime': r['datetime'],
                        'open': r['open'],
                        'high': r['high'],
                        'low': r['low'],
                        'close': r['close'],
                        'volume': r['volume'],
                    })

            print(f"\n导出ZXLRP: {csv_file}")

else:
    print(f"\n未找到5月23日1分钟数据")

print("\n完成!")