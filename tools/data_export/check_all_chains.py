#!/usr/bin/env python3
"""
检查品种对象的所有链表指针
寻找当前会话和历史数据的分离存储结构
"""

import struct
from datetime import datetime, timezone, timedelta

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

def read_double(pm, addr):
    return struct.unpack('<d', pm.read_bytes(addr, 8))[0]

def read_float(pm, addr):
    return struct.unpack('<f', pm.read_bytes(addr, 4))[0]

def traverse_chain(pm, head, max_nodes=100):
    """遍历链表并提取缓冲区信息"""
    visited = set()
    node = head
    buffers = []

    while node != 0 and node not in visited and len(visited) < max_nodes:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            if buffer != 0 and buffer < 0x7fffffff:
                try:
                    first_dt = None
                    last_dt = None
                    stride = 41

                    # 读取第一条数据
                    first_excel = read_double(pm, buffer)
                    if first_excel > EXCEL_BASE and first_excel < 50000:
                        first_dt = excel_to_beijing(first_excel)

                    # 估算最后一条数据位置
                    if count > 0 and count < 10000:
                        try:
                            last_excel = read_double(pm, buffer + (count - 1) * stride)
                            if last_excel > EXCEL_BASE and last_excel < 50000:
                                last_dt = excel_to_beijing(last_excel)
                        except:
                            pass

                    buffers.append({
                        'period': period,
                        'count': count,
                        'buffer': buffer,
                        'first_dt': first_dt,
                        'last_dt': last_dt,
                    })
                except:
                    buffers.append({'period': period, 'count': count, 'buffer': buffer})

        node = next_node

    return buffers

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

# 检查所有可能的链表指针偏移
POINTER_OFFSETS = [
    0x1fc,  # 已知的K线管理器
    0x200,  # 可能的下一个
    0x1f0,  # 可能的另一个
    0x204,  # 可能的其他
]

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    print(f"\n{'='*60}")
    print(f"品种[{i}] @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 当前时间戳
    timestamp = read_int(pm, variety + 0x14c)
    dt = datetime.fromtimestamp(timestamp, tz=timezone.utc) + timedelta(hours=8)
    print(f"当前时间戳 (+0x14C): {dt.strftime('%Y-%m-%d %H:%M:%S')}")

    # 实时行情
    open_price = read_float(pm, variety + 0xa8)
    high_price = read_float(pm, variety + 0xa0)
    low_price = read_float(pm, variety + 0x9c)
    close_price = read_float(pm, variety + 0xa4)
    volume = read_float(pm, variety + 0xdc)
    print(f"实时行情: O={open_price:.2f} H={high_price:.2f} L={low_price:.2f} C={close_price:.2f} V={volume:.0f}")

    # 检查所有可能的链表偏移
    for offset in POINTER_OFFSETS:
        ptr = read_ptr(pm, variety + offset)
        if ptr != 0 and ptr < 0x7fffffff:
            print(f"\n+0x{offset:03X} → 0x{ptr:08X}")

            # 检查这个指针的结构
            iVar1 = read_ptr(pm, ptr + 8)
            if iVar1 != 0:
                head = read_ptr(pm, iVar1 + 0xc)
                if head != 0:
                    buffers = traverse_chain(pm, head)
                    if buffers:
                        print(f"  发现 {len(buffers)} 个缓冲区:")
                        for b in buffers:
                            period_name = {0: '其他', 1: '1分钟', 2: '5分钟', 5: '日K'}.get(b['period'], f'P{b["period"]}')
                            first_str = b['first_dt'].strftime('%Y-%m-%d %H:%M') if b['first_dt'] else '未知'
                            last_str = b['last_dt'].strftime('%H:%M') if b['last_dt'] else '未知'
                            print(f"    period={b['period']} ({period_name}): buffer=0x{b['buffer']:08X}, count={b['count']}")
                            if b['first_dt']:
                                print(f"      时间范围: {first_str} ~ {last_str}")

pm.close_process()
print("\n完成!")