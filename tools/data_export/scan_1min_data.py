#!/usr/bin/env python3
"""
扫描1分钟K线数据
根据源码分析，1分钟数据格式应该与5分钟相同(41字节)
但存储位置可能不同
"""

import struct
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

def scan_1min_data():
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 扫描更多内存区域寻找1分钟数据
    # 1分钟数据可能存储在不同的堆区域

    all_records = []
    stride = 41

    # 尝试从进程内存枚举获取更多区域
    import ctypes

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

    kernel32 = ctypes.windll.kernel32
    process_handle = pm.process_handle

    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    regions = []

    while True:
        result = kernel32.VirtualQueryEx(process_handle, address, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result <= 0:
            break

        if mbi.State == MEM_COMMIT and (mbi.Protect & PAGE_READWRITE):
            if mbi.RegionSize <= 0x200000:  # 最大2MB
                regions.append((mbi.BaseAddress, mbi.RegionSize))

        address = mbi.BaseAddress + mbi.RegionSize
        if address >= 0x7FFF0000:
            break

    print(f"找到 {len(regions)} 个可读写内存区域")

    # 扫描每个区域
    target_time_start = datetime(2026, 4, 30, 20, 0, 0)
    target_time_end = datetime(2026, 4, 30, 21, 0, 0)

    for base, size in regions:
        try:
            data = pm.read_bytes(base, size)

            for i in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[i:i+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                # 检查是否是04/30 20:xx时间段
                if dt.date() == target_time_start.date() and dt.hour == 20:
                    o = struct.unpack('<f', data[i+8:i+12])[0]
                    h = struct.unpack('<f', data[i+12:i+16])[0]
                    l = struct.unpack('<f', data[i+16:i+20])[0]
                    c = struct.unpack('<f', data[i+20:i+24])[0]

                    if 1800 < o < 1820 and 1800 < c < 1820:
                        v = struct.unpack('<f', data[i+24:i+28])[0]
                        all_records.append({
                            'addr': base + i,
                            'time': dt.strftime('%Y-%m-%d %H:%M:%S'),
                            'open': round(o),
                            'high': round(h),
                            'low': round(l),
                            'close': round(c),
                            'volume': int(v) if v > 0 else 0,
                        })
        except:
            continue

    pm.close_process()

    # 按时间排序
    all_records.sort(key=lambda x: x['time'])

    print(f"\n找到04/30 20:xx时段价格1800-1820数据: {len(all_records)} 条")

    if all_records:
        print("\n=== 与肉眼观察数据对比 ===")
        print()
        print("肉眼观察的1分钟K线:")
        print("  04/30 20:30: 1810 1808 1806 1804")
        print("  04/30 20:29: 1808 1806 1804 1802")
        print("  04/30 20:28: 1808 1806 1804 1802")
        print("  04/30 20:27: 1810 1808 1806 1804")
        print("  04/30 20:26: 1812 1810 1808 1806")
        print()
        print("导出数据 04/30 20:26-20:35:")
        for r in all_records:
            m = int(r['time'].split(':')[1])
            if 26 <= m <= 35:
                print(f"  {r['time']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

        # 检查时间间隔
        print()
        print("时间间隔分析:")
        for i in range(1, min(10, len(all_records))):
            t1 = datetime.strptime(all_records[i-1]['time'], '%Y-%m-%d %H:%M:%S')
            t2 = datetime.strptime(all_records[i]['time'], '%Y-%m-%d %H:%M:%S')
            diff = (t2 - t1).total_seconds() / 60
            print(f"  {all_records[i-1]['time']} -> {all_records[i]['time']}: {diff}分钟")

if __name__ == "__main__":
    scan_1min_data()