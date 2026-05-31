#!/usr/bin/env python3
"""
详细检查Node链表的完整结构
寻找所有可能的K线数据存储区域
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

print(f"品种数量: {variety_count}")

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*70}")
    print(f"品种 '{name}' @ 0x{variety:08X}")
    print(f"{'='*70}")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    print(f"\n+0x1FC 指针: 0x{ptr_1fc:08X}")

    if ptr_1fc == 0:
        continue

    # 详细扫描ptr_1fc对象
    print(f"\nptr_1fc对象结构 (扫描0x00-0x100):")
    for offset in range(0, 0x100, 4):
        try:
            val = read_ptr(pm, ptr_1fc + offset)
            if val != 0:
                print(f"  +0x{offset:02X}: 0x{val:08X}")
        except:
            pass

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    print(f"\niVar1 (ptr_1fc+0x08): 0x{iVar1:08X}")

    if iVar1 == 0:
        continue

    # 详细扫描iVar1对象
    print(f"\niVar1对象结构 (扫描0x00-0x50):")
    for offset in range(0, 0x50, 4):
        try:
            val = read_ptr(pm, iVar1 + offset)
            if val != 0:
                print(f"  +0x{offset:02X}: 0x{val:08X}")
        except:
            pass

    # 检查所有可能的链表头偏移
    print(f"\n检查可能的链表头位置:")
    head_offsets = []
    for offset in range(0, 0x50, 4):
        val = read_ptr(pm, iVar1 + offset)
        if val != 0 and val < 0x7fffffff:
            # 尝试检查是否是链表节点
            try:
                next_val = read_ptr(pm, val)
                meta_val = read_ptr(pm, val + 8)
                if next_val != 0 or meta_val != 0:
                    head_offsets.append((offset, val))
                    print(f"  iVar1+0x{offset:02X} = 0x{val:08X} (可能是链表头)")
            except:
                pass

    # 遍历每个可能的链表头
    for head_offset, head in head_offsets:
        print(f"\n{'='*50}")
        print(f"遍历链表头 @ iVar1+0x{head_offset:02X} = 0x{head:08X}")
        print(f"{'='*50}")

        visited = set()
        node = head
        node_count = 0

        while node != 0 and node not in visited and len(visited) < 30:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)
            node_count += 1

            print(f"\nNode[{node_count}] @ 0x{node:08X}")
            print(f"  next_node: 0x{next_node:08X}")
            print(f"  meta: 0x{meta:08X}")

            # 详细扫描node结构
            print(f"  Node结构:")
            for n_offset in [0, 4, 8, 12, 16]:
                try:
                    n_val = read_ptr(pm, node + n_offset)
                    print(f"    node+0x{n_offset:02X}: 0x{n_val:08X}")
                except:
                    pass

            if meta != 0:
                # 详细扫描meta结构
                print(f"  Meta结构 (关键偏移):")
                for m_offset in range(0, 0x40, 4):
                    try:
                        m_val = read_int(pm, meta + m_offset)
                        if m_offset == 0x14:
                            m_val = pm.read_bytes(meta + m_offset, 1)[0]
                        print(f"    meta+0x{m_offset:02X}: {m_val} (0x{m_val:08X})")
                    except:
                        pass

                count_val = read_int(pm, meta + 0x18)
                buffer = read_ptr(pm, meta + 0x24)

                print(f"\n  关键字段解读:")
                print(f"    meta+0x14 (period): {pm.read_bytes(meta + 0x14, 1)[0]}")
                print(f"    meta+0x18 (count): {count_val}")
                print(f"    meta+0x24 (buffer): 0x{buffer:08X}")

                if buffer != 0 and buffer < 0x7fffffff:
                    # 检查缓冲区内容
                    data = read_bytes_safe(pm, buffer, 0x80000)
                    stride = 41

                    by_date = Counter()
                    intervals = Counter()
                    prev_dt = None
                    target_dates = ['2026-05-26', '2026-05-27', '2026-05-28']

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

                    print(f"\n  缓冲区数据分析:")
                    print(f"    总记录数: {sum(by_date.values())}")
                    print(f"    主要数据间隔: {main_interval[0]}分钟")
                    print(f"    近期日期分布:")
                    for date in sorted(by_date.keys())[-10:]:
                        print(f"      {date}: {by_date[date]}条")

                    # 检查是否有目标日期的1分钟数据
                    for target in target_dates:
                        if target in by_date:
                            cnt = by_date[target]
                            if cnt >= 300 and main_interval[0] == 1:
                                print(f"    *** {target}: {cnt}条 1分钟数据! ***")
                            elif cnt >= 50:
                                print(f"    {target}: {cnt}条 ({main_interval[0]}分钟)")

            node = next_node

pm.close_process()
print("\n完成!")