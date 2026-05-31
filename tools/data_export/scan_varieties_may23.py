#!/usr/bin/env python3
"""
扫描所有品种，查找天王参5月23日1分钟K线数据
"""

import struct
from datetime import datetime, timedelta, timezone
from collections import defaultdict

try:
    import pymem
except ImportError:
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800
TARGET_DATE = "2026-05-23"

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

def read_string(pm, addr, max_len=64):
    """尝试读取品种名称字符串"""
    try:
        data = pm.read_bytes(addr, max_len)
        # 查找可打印字符
        result = []
        for b in data:
            if 32 <= b <= 127:
                result.append(chr(b))
            elif b == 0:
                break
        return ''.join(result) if result else ""
    except:
        return ""

def scan_buffer_dates(pm, buffer_addr, max_size=0x80000):
    stride = 41
    date_counts = defaultdict(int)

    try:
        data = pm.read_bytes(buffer_addr, max_size)
        for i in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[i:i+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue
            dt = excel_to_beijing(excel)
            if dt:
                date_str = dt.strftime('%Y-%m-%d')
                if TARGET_DATE in date_str:
                    date_counts[date_str] += 1
    except:
        pass

    return date_counts

def main():
    print("=== Scan all varieties for May 23 data ===\n")

    pm = pymem.Pymem("isky.exe")
    print(f"PID: {pm.process_id}")

    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    print(f"Main object: 0x{main_obj:08X}")

    if main_obj == 0:
        pm.close_process()
        return

    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"Variety count: {variety_count}")
    print(f"Variety list: 0x{variety_list:08X}\n")

    results = []

    for i in range(variety_count):
        variety = read_ptr(pm, variety_list + i * 4)
        if variety == 0:
            continue

        # Try to read variety name from different offsets
        name_offsets = [0x0, 0x4, 0x8, 0xC, 0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x38, 0x3C]
        names_found = []

        for offset in name_offsets:
            name = read_string(pm, variety + offset)
            if name and len(name) > 2:
                names_found.append(f"{offset:#x}:{name}")

        ptr_1fc = read_ptr(pm, variety + 0x1fc)
        if ptr_1fc == 0:
            continue

        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 == 0:
            continue

        head = read_ptr(pm, iVar1 + 0xc)
        if head == 0:
            continue

        may23_count = 0
        buffers_found = []

        visited = set()
        node = head
        buf_idx = 0

        while node != 0 and node not in visited and len(visited) < 100:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)

            if meta != 0:
                period = read_byte(pm, meta + 0x14)
                buffer = read_ptr(pm, meta + 0x24)

                if buffer != 0 and buffer < 0x7fffffff:
                    dates = scan_buffer_dates(pm, buffer)
                    count = dates.get(TARGET_DATE, 0)
                    if count > 0:
                        may23_count += count
                        buffers_found.append(f"buf[{buf_idx}] 0x{buffer:08X} period={period}: {count} records")
                    buf_idx += 1

            node = next_node

        results.append({
            'index': i,
            'variety_addr': variety,
            'names': names_found,
            'may23_count': may23_count,
            'buffers': buffers_found,
        })

    pm.close_process()

    # Print results
    print("=== Variety Scan Results ===\n")

    for r in results:
        print(f"Variety[{r['index']}] @ 0x{r['variety_addr']:08X}")
        if r['names']:
            print(f"  Names: {r['names']}")
        else:
            print(f"  Names: [unknown - try different offsets]")
        print(f"  May23 records: {r['may23_count']}")
        for buf in r['buffers']:
            print(f"    {buf}")
        print()

    # Summary
    total = sum(r['may23_count'] for r in results)
    print(f"=== Summary ===")
    print(f"Total May23 records: {total}")
    print(f"Varieties with May23 data: {len([r for r in results if r['may23_count'] > 0])}")

if __name__ == "__main__":
    main()