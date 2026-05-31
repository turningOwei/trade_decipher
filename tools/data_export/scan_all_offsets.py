#!/usr/bin/env python3
"""
全面扫描品种对象的所有偏移，寻找UI显示的历史数据存储位置
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter
import csv
from pathlib import Path

try:
    import pymem
except ImportError:
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800
TARGET_DATE = "2026-05-27"

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def read_ptr(pm, addr):
    try:
        return struct.unpack('<I', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_int(pm, addr):
    try:
        return struct.unpack('<i', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_bytes_safe(pm, addr, size, chunk_size=0x10000):
    data = bytearray()
    for offset in range(0, size, chunk_size):
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            data.extend(chunk)
        except:
            break
    return bytes(data)

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

all_may27_data = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 扫描品种对象的所有偏移 (0x00 - 0x500)
    print("\n扫描品种对象全部偏移寻找K线数据:")

    found_buffers = []

    for offset in range(0, 0x500, 4):
        try:
            val = read_ptr(pm, variety + offset)
            if val == 0 or val > 0x7fffffff or val == variety:
                continue

            # 尝试读取这个地址，看看是否是K线数据缓冲区
            stride = 41
            try:
                test_data = pm.read_bytes(val, stride * 5)

                # 检查是否是有效的K线数据格式
                valid_count = 0
                for j in range(0, len(test_data), stride):
                    try:
                        excel = struct.unpack('<d', test_data[j:j+8])[0]
                        if excel > EXCEL_BASE and excel < 50000:
                            dt = excel_to_beijing(excel)
                            if dt and dt.strftime('%Y-%m-%d') == TARGET_DATE:
                                valid_count += 1
                    except:
                        pass

                if valid_count >= 2:
                    print(f"  +0x{offset:03X} → 0x{val:08X}: 发现{valid_count}条{TARGET_DATE}数据")
                    found_buffers.append((offset, val))

            except:
                pass
        except:
            pass

    # 对找到的缓冲区进行完整读取
    print(f"\n读取找到的缓冲区:")

    for offset, buffer_addr in found_buffers:
        print(f"\n  缓冲区 @ +0x{offset:03X} → 0x{buffer_addr:08X}")

        # 尝试读取更大范围
        data = read_bytes_safe(pm, buffer_addr, 0x100000)  # 1MB

        stride = 41
        by_date = Counter()
        intervals = Counter()
        prev_dt = None
        records = []

        for j in range(0, len(data) - stride, stride):
            try:
                excel = struct.unpack('<d', data[j:j+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                date_str = dt.strftime('%Y-%m-%d')
                by_date[date_str] += 1

                if prev_dt and dt > prev_dt:
                    diff = int((dt - prev_dt).total_seconds() / 60)
                    intervals[diff] += 1
                prev_dt = dt

                if date_str == TARGET_DATE:
                    o = struct.unpack('<f', data[j+8:j+12])[0]
                    h = struct.unpack('<f', data[j+12:j+16])[0]
                    l = struct.unpack('<f', data[j+16:j+20])[0]
                    c = struct.unpack('<f', data[j+20:j+24])[0]
                    v = struct.unpack('<f', data[j+24:j+28])[0]

                    if o > 0 and c > 0 and o < 100000 and h >= l:
                        records.append({
                            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                            'open': round(o, 2),
                            'high': round(h, 2),
                            'low': round(l, 2),
                            'close': round(c, 2),
                            'volume': int(v) if v > 0 else 0,
                        })
            except:
                pass

        main_interval = intervals.most_common(1)[0][0] if intervals else 0

        print(f"    数据总条数: {sum(by_date.values())}")
        print(f"    日期分布: {dict(sorted(by_date.items())[-5:])}")
        print(f"    数据间隔: {main_interval}分钟")
        print(f"    {TARGET_DATE}: {len(records)}条")

        if len(records) >= 300 and main_interval == 1:
            print(f"    *** 找到完整1分钟数据! ***")
            all_may27_data.extend(records)

    # 扫描+0x1FC链表的所有节点，包括我们之前忽略的节点
    print(f"\n再次扫描+0x1FC链表:")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc != 0:
        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 != 0:
            head = read_ptr(pm, iVar1 + 0xc)

            # 扫描所有可能的链表头位置
            for head_offset in [0xc, 0x10, 0x14, 0x18]:
                test_head = read_ptr(pm, iVar1 + head_offset)
                if test_head == 0:
                    continue

                print(f"\n  尝试链表头 @ iVar1+0x{head_offset:02X} = 0x{test_head:08X}")

                visited = set()
                node = test_head
                node_count = 0

                while node != 0 and node not in visited and len(visited) < 30:
                    visited.add(node)
                    next_node = read_ptr(pm, node)
                    meta = read_ptr(pm, node + 8)
                    node_count += 1

                    if meta != 0:
                        count_val = read_int(pm, meta + 0x18)
                        buffer = read_ptr(pm, meta + 0x24)

                        if buffer != 0 and buffer < 0x7fffffff:
                            data = read_bytes_safe(pm, buffer, 0x80000)

                            stride = 41
                            by_date = Counter()
                            intervals = Counter()
                            prev_dt = None
                            records = []

                            for j in range(0, len(data) - stride, stride):
                                try:
                                    excel = struct.unpack('<d', data[j:j+8])[0]
                                    if excel < EXCEL_BASE or excel > 50000:
                                        continue

                                    dt = excel_to_beijing(excel)
                                    if dt is None:
                                        continue

                                    date_str = dt.strftime('%Y-%m-%d')
                                    by_date[date_str] += 1

                                    if prev_dt and dt > prev_dt:
                                        diff = int((dt - prev_dt).total_seconds() / 60)
                                        intervals[diff] += 1
                                    prev_dt = dt

                                    if date_str == TARGET_DATE:
                                        o = struct.unpack('<f', data[j+8:j+12])[0]
                                        h = struct.unpack('<f', data[j+12:j+16])[0]
                                        l = struct.unpack('<f', data[j+16:j+20])[0]
                                        c = struct.unpack('<f', data[j+20:j+24])[0]
                                        v = struct.unpack('<f', data[j+24:j+28])[0]

                                        if o > 0 and c > 0 and o < 100000 and h >= l:
                                            records.append({
                                                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                                'open': round(o, 2),
                                                'high': round(h, 2),
                                                'low': round(l, 2),
                                                'close': round(c, 2),
                                                'volume': int(v) if v > 0 else 0,
                                            })
                                except:
                                    pass

                            main_interval = intervals.most_common(1)[0][0] if intervals else 0

                            print(f"    Node[{node_count}] count={count_val} interval={main_interval}min")
                            print(f"      {TARGET_DATE}: {len(records)}条")

                            if len(records) >= 300 and main_interval == 1:
                                print(f"      *** 找到完整1分钟数据! ***")
                                all_may27_data.extend(records)

                    node = next_node

pm.close_process()

# 汇总结果
if all_may27_data:
    all_may27_data.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in all_may27_data if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"汇总: {len(unique)}条 {TARGET_DATE} 1分钟数据")
    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_full.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"导出: {csv_file}")
else:
    print(f"\n未找到 {TARGET_DATE} 的完整1分钟数据")

print("\n完成!")