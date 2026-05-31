#!/usr/bin/env python3
"""
全内存扫描所有41字节记录，不过滤，只要求Excel日期有效
"""

import struct
import ctypes
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections import defaultdict, Counter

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

    stride = 41
    all_records = []

    print("\n扫描41字节格式 (只要求Excel日期在合理范围)...")
    for idx, (base, size) in enumerate(regions):
        try:
            data = pm.read_bytes(base, size)

            for i in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[i:i+8])[0]
                if excel < 40000 or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                if dt.year != 2026:
                    continue

                o = struct.unpack('<f', data[i+8:i+12])[0]
                h = struct.unpack('<f', data[i+12:i+16])[0]
                l = struct.unpack('<f', data[i+16:i+20])[0]
                c = struct.unpack('<f', data[i+20:i+24])[0]
                v = struct.unpack('<f', data[i+24:i+28])[0]

                all_records.append({
                    'date': dt.strftime('%Y-%m-%d'),
                    'time': dt.strftime('%H:%M:%S'),
                    'open': o,
                    'high': h,
                    'low': l,
                    'close': c,
                    'volume': v,
                    'addr': base + i,
                    'valid': o > 0 and c > 0 and o < 10000 and h >= l,
                })
        except:
            pass

    pm.close_process()

    print(f"找到 {len(all_records)} 条2026年记录")

    # 按日期分组统计
    by_date = defaultdict(list)
    for r in all_records:
        by_date[r['date']].append(r)

    print(f"\n=== 按日期统计 ===")
    for date in sorted(by_date.keys()):
        records = by_date[date]
        total = len(records)
        valid_count = sum(1 for r in records if r['valid'])
        print(f"  {date}: {total} 条 (有效: {valid_count}, 无效: {total-valid_count})")

    # 按地址区域分组，看数据分布
    print(f"\n=== 按内存地址分组 ===")
    by_region = defaultdict(list)
    for r in all_records:
        addr = r['addr']
        # 按64KB区域分组
        region = (addr >> 16) << 16
        by_region[region].append(r)

    for region in sorted(by_region.keys()):
        records = by_region[region]
        if len(records) >= 3:
            dates = Counter(r['date'] for r in records)
            print(f"  0x{region:08X}: {len(records)} 条, 日期分布: {dict(sorted(dates.items()))}")

if __name__ == "__main__":
    main()
