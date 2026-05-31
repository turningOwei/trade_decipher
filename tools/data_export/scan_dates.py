#!/usr/bin/env python3
"""
扫描isky.exe内存中所有K线数据的日期分布
"""

import struct
from datetime import datetime, timedelta, timezone
from collections import defaultdict

try:
    import pymem
except ImportError:
    print("需要 pymem 库")
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel_days):
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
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

def read_byte(pm, addr):
    try:
        return pm.read_bytes(addr, 1)[0]
    except:
        return 0

def scan_buffer_dates(pm, buffer_addr, max_size=0x80000):
    """扫描缓冲区，统计日期分布"""
    stride = 41
    date_counts = defaultdict(int)
    sample_records = []

    try:
        data = pm.read_bytes(buffer_addr, max_size)

        for i in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[i:i+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue

            dt = excel_to_beijing(excel)
            if dt is None:
                continue

            date_str = dt.strftime('%Y-%m-%d')
            date_counts[date_str] += 1

            # 保存每个日期的一个样本
            if date_counts[date_str] == 1:
                o = struct.unpack('<f', data[i+8:i+12])[0]
                h = struct.unpack('<f', data[i+12:i+16])[0]
                l = struct.unpack('<f', data[i+16:i+20])[0]
                c = struct.unpack('<f', data[i+20:i+24])[0]
                v = struct.unpack('<f', data[i+24:i+28])[0]

                if o > 0 and c > 0 and o < 10000 and h >= l:
                    sample_records.append({
                        'date': date_str,
                        'time': dt.strftime('%H:%M:%S'),
                        'close': round(c, 2),
                    })
    except:
        pass

    return date_counts, sample_records

def main():
    print("=== 扫描isky.exe内存日期分布 ===\n")

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    print(f"主对象: 0x{main_obj:08X}")

    if main_obj == 0:
        pm.close_process()
        return

    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"品种数量: {variety_count}")

    all_dates = defaultdict(int)
    all_samples = []
    buffer_info = []

    for i in range(min(variety_count, 10)):
        variety = read_ptr(pm, variety_list + i * 4)
        if variety == 0:
            continue

        ptr_1fc = read_ptr(pm, variety + 0x1fc)
        if ptr_1fc == 0:
            continue

        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 == 0:
            continue

        head = read_ptr(pm, iVar1 + 0xc)
        if head == 0:
            continue

        print(f"\n品种[{i}] 0x{variety:08X}:")

        # 遍历链表
        visited = set()
        node = head
        buf_count = 0

        while node != 0 and node not in visited and len(visited) < 50:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)

            if meta != 0:
                period = read_byte(pm, meta + 0x14)
                buffer = read_ptr(pm, meta + 0x24)

                if buffer != 0 and buffer < 0x7fffffff:
                    dates, samples = scan_buffer_dates(pm, buffer)
                    if dates:
                        buf_count += 1
                        total = sum(dates.values())
                        print(f"  缓冲区[{buf_count}] 0x{buffer:08X} period={period}: {total} 条记录")

                        for date, count in sorted(dates.items()):
                            all_dates[date] += count

                        all_samples.extend(samples)
                        buffer_info.append({
                            'buffer': buffer,
                            'period': period,
                            'dates': dates,
                            'total': total,
                        })

            node = next_node

    pm.close_process()

    # 显示日期分布
    print(f"\n=== 内存中所有日期分布 ===")
    print(f"总日期数: {len(all_dates)}")
    print(f"总记录数: {sum(all_dates.values())}")

    print("\n日期统计 (按日期排序):")
    for date, count in sorted(all_dates.items()):
        print(f"  {date}: {count} 条")

    # 检查是否有5月23日
    target = "2026-05-23"
    if target in all_dates:
        print(f"\n✓ 找到 {target}: {all_dates[target]} 条记录")
    else:
        print(f"\n✗ 未找到 {target} 数据")
        print(f"  最近的日期: {max(all_dates.keys()) if all_dates else '无'}")

    # 显示各日期的样本价格
    print(f"\n各日期样本收盘价:")
    for sample in sorted(all_samples, key=lambda x: x['date']):
        print(f"  {sample['date']} {sample['time']}: C={sample['close']}")

if __name__ == "__main__":
    main()