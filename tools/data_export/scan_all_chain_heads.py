#!/usr/bin/env python3
"""
详细检查iVar1对象的所有链表头
特别关注iVar1+0x30到iVar1+0x44的链表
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

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n品种 '{name}'")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    iVar1 = read_ptr(pm, ptr_1fc + 8)

    print(f"iVar1: 0x{iVar1:08X}")

    # 扫描iVar1的所有偏移寻找链表头
    print(f"\niVar1对象所有有效指针:")
    chain_heads = []

    for offset in range(0, 0x50, 4):
        val = read_ptr(pm, iVar1 + offset)
        if val != 0 and val < 0x80000000:
            # 检查是否是有效的链表节点
            try:
                # 尝试读取node+8的meta，如果成功且合理则是链表节点
                test_meta = read_ptr(pm, val + 8)
                if test_meta != 0 and test_meta < 0x80000000 and test_meta != 0xFFFFFFFF:
                    chain_heads.append((offset, val))
                    print(f"  iVar1+0x{offset:02X} = 0x{val:08X} (有效链表头)")
                elif test_meta == 0:
                    # 可能是空节点
                    chain_heads.append((offset, val))
                    print(f"  iVar1+0x{offset:02X} = 0x{val:08X} (可能是空节点)")
            except:
                pass

    print(f"\n找到 {len(chain_heads)} 个链表头")

    # 遍历每个链表
    for head_offset, head in chain_heads:
        print(f"\n{'='*50}")
        print(f"链表头 @ iVar1+0x{head_offset:02X} = 0x{head:08X}")
        print(f"{'='*50}")

        visited = set()
        node = head
        node_count = 0

        while node != 0 and node not in visited and len(visited) < 30:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)
            node_count += 1

            if meta == 0 or meta >= 0x80000000:
                print(f"  Node[{node_count}] @ 0x{node:08X}: meta无效")
                node = next_node
                continue

            # 读取meta的关键字段
            try:
                period = pm.read_bytes(meta + 0x14, 1)[0]
                count_val = read_int(pm, meta + 0x18)
                buffer = read_ptr(pm, meta + 0x24)

                print(f"\n  Node[{node_count}] @ 0x{node:08X}")
                print(f"    meta: 0x{meta:08X}")
                print(f"    period (meta+0x14): {period}")
                print(f"    count (meta+0x18): {count_val}")
                print(f"    buffer (meta+0x24): 0x{buffer:08X}")

                if buffer != 0 and buffer < 0x80000000:
                    # 检查缓冲区内容
                    data = read_bytes_safe(pm, buffer, 0x80000)
                    stride = 41

                    by_date = Counter()
                    intervals = Counter()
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
                            by_date[date_str] += 1

                            if prev_dt and dt > prev_dt:
                                diff = int((dt - prev_dt).total_seconds() / 60)
                                intervals[diff] += 1
                            prev_dt = dt
                        except:
                            pass

                    main_interval = intervals.most_common(1)[0] if intervals else (0, 0)
                    total = sum(by_date.values())

                    print(f"    数据统计:")
                    print(f"      总记录: {total}")
                    print(f"      主要间隔: {main_interval[0]}分钟")

                    # 显示近期日期
                    recent_dates = sorted(by_date.keys())[-5:]
                    for date in recent_dates:
                        cnt = by_date[date]
                        print(f"      {date}: {cnt}条")

                    # 特别标记1分钟数据
                    if main_interval[0] == 1:
                        print(f"    >>> 这是1分钟数据! <<<")

            except Exception as e:
                print(f"    读取meta失败: {e}")

            node = next_node

pm.close_process()
print("\n完成!")