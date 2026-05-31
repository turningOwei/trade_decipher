#!/usr/bin/env python3
"""
深度扫描品种对象的所有偏移，寻找实时数据缓冲区
"""

import struct
from datetime import datetime, timedelta, timezone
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

def read_double(pm, addr):
    try:
        return struct.unpack('<d', pm.read_bytes(addr, 8))[0]
    except:
        return 0

def read_float(pm, addr):
    try:
        return struct.unpack('<f', pm.read_bytes(addr, 4))[0]
    except:
        return 0

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 读取主对象
dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
print(f"主对象: 0x{main_obj:08X}")

variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)
print(f"品种数量: {variety_count}")

# 遍历每个品种对象的所有偏移
for i in range(min(variety_count, 5)):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    print(f"\n{'='*60}")
    print(f"品种[{i}] @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 扫描品种对象的所有可能的指针偏移 (0x00 - 0x400)
    pointers_found = []

    for offset in range(0, 0x400, 4):
        ptr = read_ptr(pm, variety + offset)
        if ptr != 0 and ptr < 0x7fffffff and ptr != variety:
            # 检查这个指针指向的内容
            try:
                first_bytes = pm.read_bytes(ptr, 16)

                # 检查是否可能是数据缓冲区
                # K线数据第一个字段是datetime (double)
                excel = read_double(pm, ptr)
                if excel > EXCEL_BASE and excel < 50000:
                    dt = excel_to_beijing(excel)
                    if dt:
                        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')

                        # 检查OHLC
                        o = read_float(pm, ptr + 8)
                        h = read_float(pm, ptr + 12)
                        l = read_float(pm, ptr + 16)
                        c = read_float(pm, ptr + 20)

                        if o > 0 and c > 0 and o < 10000 and h >= l:
                            pointers_found.append({
                                'offset': offset,
                                'addr': ptr,
                                'datetime': dt_str,
                                'open': o,
                                'close': c,
                            })

            except:
                pass

    # 按datetime分组
    by_date = Counter()
    for p in pointers_found:
        date = p['datetime'].split()[0]
        by_date[date] += 1

    print(f"\n发现的数据缓冲区指针:")
    for date, count in sorted(by_date.items()):
        print(f"  {date}: {count} 个")

    # 详细显示前几个
    print(f"\n详细数据 (前20个):")
    for p in pointers_found[:20]:
        print(f"  +0x{p['offset']:03X} → 0x{p['addr']:08X}: {p['datetime']} O={p['open']:.2f} C={p['close']:.2f}")

    # 特别检查 K线管理器 (0x1fc)
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc != 0:
        print(f"\n+0x1FC K线管理器: 0x{ptr_1fc:08X}")

        # 扫描管理器的所有偏移
        for mgr_offset in range(0, 0x100, 4):
            mgr_ptr = read_ptr(pm, ptr_1fc + mgr_offset)
            if mgr_ptr != 0 and mgr_ptr < 0x7fffffff:
                try:
                    excel = read_double(pm, mgr_ptr)
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            o = read_float(pm, mgr_ptr + 8)
                            c = read_float(pm, mgr_ptr + 20)
                            if o > 0 and c > 0 and o < 10000:
                                print(f"    +0x{mgr_offset:02X} → 0x{mgr_ptr:08X}: {dt.strftime('%Y-%m-%d %H:%M:%S')} O={o:.2f}")
                except:
                    pass

pm.close_process()
print("\n完成!")