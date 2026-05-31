#!/usr/bin/env python3
"""
全内存扫描所有41字节格式记录，按日期分组统计
重点：只保留有多个记录的真实日期，过滤噪声
"""

import struct
import ctypes
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections import Counter, defaultdict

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

    # 枚举内存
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

    print("\n扫描41字节格式...")
    for idx, (base, size) in enumerate(regions):
        try:
            data = pm.read_bytes(base, size)

            for i in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[i:i+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                # 只保留 2026 年的数据
                if dt.year != 2026:
                    continue

                o = struct.unpack('<f', data[i+8:i+12])[0]
                h = struct.unpack('<f', data[i+12:i+16])[0]
                l = struct.unpack('<f', data[i+16:i+20])[0]
                c = struct.unpack('<f', data[i+20:i+24])[0]
                v = struct.unpack('<f', data[i+24:i+28])[0]

                if o <= 0 or c <= 0 or o > 10000:
                    continue
                if h < l:
                    continue
                if o == h == l == c and v <= 0:
                    continue

                all_records.append({
                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                    'date': dt.strftime('%Y-%m-%d'),
                    'open': round(o, 2),
                    'high': round(h, 2),
                    'low': round(l, 2),
                    'close': round(c, 2),
                    'volume': int(v) if v > 0 else 0,
                    'addr': base + i,
                })
        except:
            pass

    pm.close_process()

    # 按日期分组
    by_date = defaultdict(list)
    for r in all_records:
        by_date[r['date']].append(r)

    # 过滤：只保留 >= 5条记录的日期（过滤噪声）
    print(f"\n=== 2026年有效日期（>=5条记录）===")
    real_dates = {}
    for date in sorted(by_date.keys()):
        count = len(by_date[date])
        if count >= 5:
            real_dates[date] = by_date[date]
            print(f"  {date}: {count} 条")

    # 全部日期（包含噪声）
    if by_date:
        print(f"\n=== 所有2026年日期（含噪声）===")
        for date in sorted(by_date.keys()):
            count = len(by_date[date])
            label = " [有效]" if count >= 5 else " [噪声]"
            print(f"  {date}: {count} 条{label}")

    # 分析每个有效日期的时间范围
    for date in sorted(real_dates.keys()):
        records = real_dates[date]
        records.sort(key=lambda x: x['datetime'])
        print(f"\n--- {date} 详细分析 ---")
        print(f"  记录数: {len(records)}")
        print(f"  时间范围: {records[0]['datetime']} ~ {records[-1]['datetime']}")

        # 按小时统计
        by_hour = Counter()
        for r in records:
            hour = r['datetime'][11:13]
            by_hour[hour] += 1
        print(f"  按小时分布:", end="")
        for hour in sorted(by_hour.keys()):
            print(f" {hour}:00={by_hour[hour]}条", end="")
        print()

        # 显示首尾3条
        print(f"  最早3条:")
        for r in records[:3]:
            print(f"    {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")
        print(f"  最新3条:")
        for r in records[-3:]:
            print(f"    {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

    # 保存所有有效数据到CSV
    output_dir = Path("data/memory-data")
    output_dir.mkdir(parents=True, exist_ok=True)

    all_valid = []
    for date in sorted(real_dates.keys()):
        all_valid.extend(real_dates[date])
    all_valid.sort(key=lambda x: x['datetime'])

    if all_valid:
        csv_file = output_dir / "isky_1min_all_dates.csv"
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in all_valid:
                writer.writerow({k: r[k] for k in fieldnames})
        print(f"\nCSV已保存: {csv_file} ({len(all_valid)} 条)")

if __name__ == "__main__":
    main()
