#!/usr/bin/env python3
"""
使用两种不同的41字节格式扫描内存:
格式A: Excel datetime (double 8字节) + OHLC (float)
格式B: instrument (6字节) + timestamp (int 4字节) + OHLC (int/100)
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

def timestamp_to_beijing(ts):
    try:
        dt_utc = datetime.fromtimestamp(ts, tz=timezone.utc)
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

# 格式A解析 (Excel datetime + floats)
def parse_format_a(data, offset, target_date):
    try:
        excel = struct.unpack('<d', data[offset:offset+8])[0]
        if excel < EXCEL_BASE or excel > 50000:
            return None, 0

        dt = excel_to_beijing(excel)
        if dt is None:
            return None, 0

        date_str = dt.strftime('%Y-%m-%d')

        o = struct.unpack('<f', data[offset+8:offset+12])[0]
        h = struct.unpack('<f', data[offset+12:offset+16])[0]
        l = struct.unpack('<f', data[offset+16:offset+20])[0]
        c = struct.unpack('<f', data[offset+20:offset+24])[0]
        v = struct.unpack('<f', data[offset+24:offset+28])[0]

        if o > 0 and c > 0 and o < 100000 and h >= l:
            return {
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            } if date_str == target_date else None, 1
    except:
        pass
    return None, 0

# 格式B解析 (instrument + timestamp + int prices)
def parse_format_b(data, offset, target_date):
    try:
        instrument = data[offset:offset+6].decode('gbk', errors='ignore').strip('\x00')
        ts = struct.unpack('<I', data[offset+6:offset+10])[0]

        if ts < 1000000000 or ts > 2000000000:  # 检查是否是合理的Unix时间戳
            return None, 0

        dt = timestamp_to_beijing(ts)
        if dt is None:
            return None, 0

        date_str = dt.strftime('%Y-%m-%d')

        o = struct.unpack('<i', data[offset+10:offset+14])[0] / 100.0
        h = struct.unpack('<i', data[offset+14:offset+18])[0] / 100.0
        l = struct.unpack('<i', data[offset+18:offset+22])[0] / 100.0
        c = struct.unpack('<i', data[offset+22:offset+26])[0] / 100.0
        v = struct.unpack('<Q', data[offset+26:offset+34])[0]

        if o > 0 and c > 0 and o < 100000 and h >= l:
            return {
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v),
            } if date_str == target_date else None, 1
    except:
        pass
    return None, 0

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")
print(f"目标日期: {TARGET_DATE}")

all_records = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 扫描+0x1FC链表
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    # 扫描所有可能的链表头偏移
    for head_offset in [0xc, 0x10, 0x14, 0x18, 0x20, 0x24, 0x28]:
        test_head = read_ptr(pm, iVar1 + head_offset)
        if test_head == 0 or test_head > 0x7fffffff:
            continue

        print(f"\n  链表头 @ iVar1+0x{head_offset:02X} = 0x{test_head:08X}")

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

                    # 尝试两种格式
                    format_a_records = []
                    format_b_records = []
                    intervals_a = Counter()
                    intervals_b = Counter()
                    prev_dt_a = None
                    prev_dt_b = None

                    for j in range(0, len(data) - stride, stride):
                        # 格式A
                        rec_a, valid_a = parse_format_a(data, j, TARGET_DATE)
                        if valid_a:
                            intervals_a[1] += 1  # 简化，假设有效记录都是连续的
                        if rec_a:
                            format_a_records.append(rec_a)
                            dt = datetime.strptime(rec_a['datetime'], '%Y-%m-%d %H:%M:%S')
                            if prev_dt_a and dt > prev_dt_a:
                                diff = int((dt - prev_dt_a).total_seconds() / 60)
                                intervals_a[diff] += 1
                            prev_dt_a = dt

                        # 格式B
                        rec_b, valid_b = parse_format_b(data, j, TARGET_DATE)
                        if valid_b:
                            intervals_b[1] += 1
                        if rec_b:
                            format_b_records.append(rec_b)
                            dt = datetime.strptime(rec_b['datetime'], '%Y-%m-%d %H:%M:%S')
                            if prev_dt_b and dt > prev_dt_b:
                                diff = int((dt - prev_dt_b).total_seconds() / 60)
                                intervals_b[diff] += 1
                            prev_dt_b = dt

                    main_interval_a = intervals_a.most_common(1)[0][0] if intervals_a else 0
                    main_interval_b = intervals_b.most_common(1)[0][0] if intervals_b else 0

                    print(f"    Node[{node_count}] count={count_val}")
                    print(f"      格式A (Excel+float): {len(format_a_records)}条, interval={main_interval_a}min")
                    print(f"      格式B (timestamp+int): {len(format_b_records)}条, interval={main_interval_b}min")

                    # 收集有效数据
                    if len(format_a_records) >= 300 and main_interval_a == 1:
                        print(f"      *** 格式A找到完整1分钟数据! ***")
                        all_records.extend(format_a_records)

                    if len(format_b_records) >= 300 and main_interval_b == 1:
                        print(f"      *** 格式B找到完整1分钟数据! ***")
                        all_records.extend(format_b_records)

            node = next_node

pm.close_process()

# 汇总
if all_records:
    all_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"汇总: {len(unique)}条 {TARGET_DATE} 1分钟数据")
    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_dual_format.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"导出: {csv_file}")
else:
    print(f"\n未找到 {TARGET_DATE} 的完整1分钟数据")

print("\n完成!")