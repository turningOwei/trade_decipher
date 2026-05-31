#!/usr/bin/env python3
"""
详细检查每个buffer的内容
"""

import struct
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
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip()

    print(f"\n{'='*60}")
    print(f"品种[{i}] '{name}'")
    print(f"{'='*60}")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        print("  +0x1FC = 0")
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        print("  iVar1 = 0")
        continue

    # iVar1字段
    print(f"  iVar1 @ 0x{iVar1:08X}")
    for offset in [0x0, 0x4, 0x10, 0x14]:
        val = read_ptr(pm, iVar1 + offset)
        print(f"    +0x{offset:02X}: 0x{val:08X}")

    head = read_ptr(pm, iVar1 + 0xc)
    print(f"    +0x0C (head): 0x{head:08X}")

    if head == 0:
        continue

    # 遍历链表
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

            print(f"\n  Node[{node_count}] @ 0x{node:08X}")
            print(f"    meta @ 0x{meta:08X}")
            print(f"    period = {period}")
            print(f"    count = {count}")
            print(f"    buffer = 0x{buffer:08X}")

            if buffer != 0 and buffer < 0x7fffffff:
                # 读取前5条记录
                stride = 41
                try:
                    first_5 = pm.read_bytes(buffer, stride * 5)

                    for k in range(5):
                        offset = k * stride
                        try:
                            excel = struct.unpack('<d', first_5[offset:offset+8])[0]
                            if excel > EXCEL_BASE and excel < 50000:
                                dt = excel_to_beijing(excel)
                                if dt:
                                    o = struct.unpack('<f', first_5[offset+8:offset+12])[0]
                                    c = struct.unpack('<f', first_5[offset+20:offset+24])[0]
                                    print(f"      rec[{k}]: {dt.strftime('%Y-%m-%d %H:%M:%S')} O={o:.2f} C={c:.2f}")
                            else:
                                print(f"      rec[{k}]: excel={excel:.2f} (无效)")
                        except Exception as e:
                            print(f"      rec[{k}]: 解析失败 {e}")

                    # 统计日期分布
                    try:
                        full_data = pm.read_bytes(buffer, 0x80000)
                        by_date = Counter()
                        by_interval = Counter()

                        prev_dt = None
                        for j in range(0, len(full_data) - stride, stride):
                            excel = struct.unpack('<d', full_data[j:j+8])[0]
                            if excel > EXCEL_BASE and excel < 50000:
                                dt = excel_to_beijing(excel)
                                if dt:
                                    date_str = dt.strftime('%Y-%m-%d')
                                    by_date[date_str] += 1

                                    if prev_dt and dt > prev_dt:
                                        diff = int((dt - prev_dt).total_seconds() / 60)
                                        by_interval[diff] += 1
                                    prev_dt = dt

                        print(f"    日期分布(最近10天):")
                        for d, c in sorted(by_date.items())[-10:]:
                            print(f"      {d}: {c}条")

                        if by_interval:
                            main_interval = by_interval.most_common(1)[0][0]
                            print(f"    主要间隔: {main_interval}分钟")
                            print(f"    间隔分布: {dict(by_interval.most_common(5))}")

                        # 5月23日详情
                        may23_count = by_date.get('2026-05-23', 0)
                        if may23_count > 0:
                            print(f"    *** 5月23日: {may23_count}条 ***")

                    except Exception as e:
                        print(f"    完整数据读取失败: {e}")

                except Exception as e:
                    print(f"    buffer读取失败: {e}")

        node = next_node

pm.close_process()
print("\n完成!")