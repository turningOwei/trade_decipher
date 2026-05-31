#!/usr/bin/env python3
"""
查看特定日期的详细时间段
"""

import struct
from datetime import datetime, timedelta, timezone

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

def get_date_times(pm, buffer_addr, max_size=0x80000):
    """获取特定日期的所有时间点"""
    stride = 41
    times = []

    try:
        data = pm.read_bytes(buffer_addr, max_size)

        for i in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[i:i+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue

            dt = excel_to_beijing(excel)
            if dt is None:
                continue

            dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
            if dt_str.startswith(TARGET_DATE):
                o = struct.unpack('<f', data[i+8:i+12])[0]
                h = struct.unpack('<f', data[i+12:i+16])[0]
                l = struct.unpack('<f', data[i+16:i+20])[0]
                c = struct.unpack('<f', data[i+20:i+24])[0]
                v = struct.unpack('<f', data[i+24:i+28])[0]

                if o > 0 and c > 0 and o < 10000 and h >= l:
                    times.append({
                        'time': dt.strftime('%H:%M:%S'),
                        'datetime': dt_str,
                        'open': round(o, 2),
                        'high': round(h, 2),
                        'low': round(l, 2),
                        'close': round(c, 2),
                        'volume': int(v) if v > 0 else 0,
                    })
    except:
        pass

    return times

def main():
    pm = pymem.Pymem("isky.exe")
    print(f"PID: {pm.process_id}")

    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)

    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)

    all_times = []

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

        # Traverse chain
        visited = set()
        node = head

        while node != 0 and node not in visited and len(visited) < 50:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)

            if meta != 0:
                buffer = read_ptr(pm, meta + 0x24)
                if buffer != 0 and buffer < 0x7fffffff:
                    times = get_date_times(pm, buffer)
                    if times:
                        all_times.extend(times)

            node = next_node

    pm.close_process()

    # Sort and dedupe
    all_times.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = []
    for t in all_times:
        if t['datetime'] not in seen:
            seen.add(t['datetime'])
            unique.append(t)

    if unique:
        print(f"\n=== {TARGET_DATE} 时间段分析 ===")
        print(f"总记录数: {len(unique)}")
        print(f"开始时间: {unique[0]['time']}")
        print(f"结束时间: {unique[-1]['time']}")

        # 分析时间段
        times_only = [t['time'] for t in unique]
        hours = set(t.split(':')[0] for t in times_only)

        print(f"交易时段: {sorted(hours)} 小时")

        # 显示数据样本
        print(f"\n前10条:")
        for t in unique[:10]:
            print(f"  {t['datetime']} O:{t['open']} H:{t['high']} L:{t['low']} C:{t['close']} V:{t['volume']}")

        print(f"\n后10条:")
        for t in unique[-10:]:
            print(f"  {t['datetime']} O:{t['open']} H:{t['high']} L:{t['low']} C:{t['close']} V:{t['volume']}")
    else:
        print(f"No data found for {TARGET_DATE}")

if __name__ == "__main__":
    main()