#!/usr/bin/env python3
"""
全内存扫描 - 不限制日期，找出所有41字节格式K线数据
"""

import struct
import ctypes
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel_days):
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def main():
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 枚举内存区域
    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", ctypes.c_uint32),
            ("RegionSize", ctypes.c_uint64),
            ("State", ctypes.c_uint32),
            ("Protect", ctypes.c_uint32),
            ("Type", ctypes.c_uint32),
        ]

    MEM_COMMIT = 0x1000
    PAGE_READWRITE = 0x04
    PAGE_EXECUTE_READWRITE = 0x40

    kernel32 = ctypes.windll.kernel32
    process_handle = pm.process_handle

    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    regions = []

    while True:
        result = kernel32.VirtualQueryEx(process_handle, address, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result <= 0:
            break

        if mbi.State == MEM_COMMIT and (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)):
            if 0x1000 < mbi.RegionSize <= 0x2000000:
                regions.append((mbi.BaseAddress, mbi.RegionSize))

        address = mbi.BaseAddress + mbi.RegionSize
        if address >= 0x7FFF0000:
            break

    print(f"找到 {len(regions)} 个可读写内存区域")

    # 扫描所有41字节格式记录
    stride = 41
    all_records = []

    print("\n扫描41字节格式 (不限制日期)...")
    for idx, (base, size) in enumerate(regions):
        try:
            data = pm.read_bytes(base, size)

            for i in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[i:i+8])[0]
                # 只要求合理的Excel日期范围
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                o = struct.unpack('<f', data[i+8:i+12])[0]
                c = struct.unpack('<f', data[i+20:i+24])[0]

                # 基本价格过滤
                if o <= 0 or c <= 0 or o > 10000:
                    continue

                all_records.append({
                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                    'date': dt.strftime('%Y-%m-%d'),
                    'open': round(o, 2),
                    'addr': base + i,
                })
        except:
            pass

    print(f"找到 {len(all_records)} 条有效41字节记录")

    if all_records:
        # 按日期分组统计
        by_date = {}
        for r in all_records:
            d = r['date']
            by_date[d] = by_date.get(d, 0) + 1

        print(f"\n按日期分布:")
        for date, count in sorted(by_date.items()):
            print(f"  {date}: {count} 条")

        # 显示最近的几条数据
        all_records.sort(key=lambda x: x['datetime'])
        print(f"\n最新10条记录:")
        for r in all_records[-10:]:
            print(f"  {r['datetime']} O:{r['open']} @ 0x{r['addr']:08X}")

        print(f"\n最旧10条记录:")
        for r in all_records[:10]:
            print(f"  {r['datetime']} O:{r['open']} @ 0x{r['addr']:08X}")

    pm.close_process()

if __name__ == "__main__":
    main()
