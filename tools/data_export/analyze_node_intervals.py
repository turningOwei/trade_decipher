#!/usr/bin/env python3
"""
详细分析每个Node的数据格式和间隔
确认是否有1分钟历史数据存储在其他位置
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter
import csv
from pathlib import Path

try:
    import pymem
except ImportError:
    print("需要安装 pymem: pip install pymem")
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

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' 详细分析")
    print(f"{'='*60}")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    iVar1 = read_ptr(pm, ptr_1fc + 8)
    head = read_ptr(pm, iVar1 + 0xc)

    # 遍历所有节点
    visited = set()
    node = head
    node_count = 0

    while node != 0 and node not in visited and len(visited) < 20:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)
        node_count += 1

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            print(f"\nNode[{node_count}] @ 0x{node:08X}")
            print(f"  meta: 0x{meta:08X}")
            print(f"  period字段 (meta+0x14): {period}")
            print(f"  count字段 (meta+0x18): {count}")

            if buffer != 0 and buffer < 0x7fffffff:
                stride = 41
                data = read_bytes_safe(pm, buffer, 0x80000)

                if len(data) >= stride:
                    # 分析数据格式
                    by_date = Counter()
                    intervals = Counter()
                    all_times = []
                    prev_dt = None

                    for j in range(0, len(data) - stride, stride):
                        try:
                            excel = struct.unpack('<d', data[j:j+8])[0]
                            if excel < EXCEL_BASE or excel > 50000:
                                continue

                            dt = excel_to_beijing(excel)
                            if dt is None:
                                continue

                            date_str = dt.strftime('%Y-%m-%d')
                            time_str = dt.strftime('%H:%M:%S')
                            by_date[date_str] += 1
                            all_times.append(time_str)

                            if prev_dt and dt > prev_dt:
                                diff = int((dt - prev_dt).total_seconds() / 60)
                                intervals[diff] += 1
                            prev_dt = dt
                        except:
                            pass

                    main_interval = intervals.most_common(1)[0][0] if intervals else 0
                    total_records = sum(by_date.values())

                    print(f"  buffer: 0x{buffer:08X}")
                    print(f"  数据总条数: {total_records}")
                    print(f"  实际数据间隔: {main_interval}分钟")
                    print(f"  日期分布: {dict(sorted(by_date.items())[-5:])}")

                    # 分析数据格式 - 检查是否有其他格式
                    print(f"  前5条时间:")
                    for t in all_times[:5]:
                        print(f"    {t}")

                    # 关键分析: period字段值与实际间隔的关系
                    print(f"\n  === 关键分析 ===")
                    print(f"  meta+0x14(period字段): {period}")
                    print(f"  meta+0x18(count字段): {count}")
                    print(f"  实际数据间隔: {main_interval}分钟")

                    if count == main_interval:
                        print(f"  *** count字段 == 实际间隔 ***")
                    elif count == -1:
                        print(f"  *** count=-1 表示实时缓冲区 ***")
                    else:
                        print(f"  *** count字段 != 实际间隔, 可能是其他含义 ***")

        node = next_node

    # 扫描+0x1F8偏移 (另一个可能的数据缓冲区)
    print(f"\n{'='*40}")
    print(f"检查 +0x1F8 偏移")
    print(f"{'='*40}")

    ptr_1f8 = read_ptr(pm, variety + 0x1f8)
    if ptr_1f8 != 0:
        print(f"  +0x1F8: 0x{ptr_1f8:08X}")

        # 尝试读取数据
        try:
            test = pm.read_bytes(ptr_1f8, 41)
            excel = struct.unpack('<d', test[0:8])[0]
            if excel > EXCEL_BASE and excel < 50000:
                dt = excel_to_beijing(excel)
                if dt:
                    print(f"  第一条数据时间: {dt.strftime('%Y-%m-%d %H:%M:%S')}")
        except:
            pass

pm.close_process()
print("\n完成!")