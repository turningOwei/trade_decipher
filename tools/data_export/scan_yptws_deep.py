#!/usr/bin/env python3
"""
深度扫描YPTWS品种的所有数据缓冲区
查找2026-05-25的1分钟数据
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

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 检查品种对象的所有偏移，找数据存储
    print("\n扫描品种对象偏移 0x100-0x300:")
    for offset in range(0x100, 0x300, 4):
        try:
            ptr = read_ptr(pm, variety + offset)
            if ptr != 0 and ptr < 0x7fffffff:
                # 检查是否是数据缓冲区
                stride = 41
                try:
                    data = pm.read_bytes(ptr, stride * 5)
                    excel = struct.unpack('<d', data[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            print(f"  +0x{offset:03X} → 0x{ptr:08X}: 首条={dt.strftime('%Y-%m-%d %H:%M:%S')}")
                except:
                    pass
        except:
            pass

    # 检查+0x1FC链表
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    head = read_ptr(pm, iVar1 + 0xc)
    if head == 0:
        continue

    print(f"\n+0x1FC链表:")
    print(f"  ptr_1fc @ 0x{ptr_1fc:08X}")
    print(f"  iVar1 @ 0x{iVar1:08X}")
    print(f"  链表头 @ 0x{head:08X}")

    # 遍历所有节点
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
            print(f"    meta @ 0x{meta:08X}, period={period}, count={count}")
            print(f"    buffer @ 0x{buffer:08X}")

            if buffer != 0 and buffer < 0x7fffffff:
                stride = 41
                try:
                    # 读取完整缓冲区
                    data = pm.read_bytes(buffer, 0x80000)
                    by_date = Counter()
                    intervals = Counter()
                    may25_records = []

                    prev_dt = None
                    for j in range(0, len(data) - stride, stride):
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

                            if o > 0 and c > 0 and o < 10000:
                                may25_records.append({
                                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                    'open': round(o, 2),
                                    'high': round(h, 2),
                                    'low': round(l, 2),
                                    'close': round(c, 2),
                                    'volume': int(v) if v > 0 else 0,
                                })

                    main_interval = intervals.most_common(1)[0][0] if intervals else 0
                    print(f"    日期分布: {dict(sorted(by_date.items())[-5:])}")
                    print(f"    主要间隔: {main_interval}分钟")

                    if may25_records:
                        print(f"    *** {TARGET_DATE}数据: {len(may25_records)}条 ***")
                        print(f"    时间范围: {may25_records[0]['datetime']} ~ {may25_records[-1]['datetime']}")
                        print(f"    前5条样例:")
                        for r in may25_records[:5]:
                            print(f"      {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

                except Exception as e:
                    print(f"    buffer读取失败: {e}")

        node = next_node

    # 检查iVar1的其他字段
    print(f"\niVar1字段详情:")
    for offset in range(0, 0x20, 4):
        try:
            val = read_ptr(pm, iVar1 + offset)
            print(f"  +0x{offset:02X}: 0x{val:08X}")
        except:
            pass

pm.close_process()
print("\n完成!")