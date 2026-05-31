#!/usr/bin/env python3
"""
扫描进程内存中所有包含5月27日K线数据的区域
使用不同格式解析（41字节stride和传统格式）
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter
import csv
from pathlib import Path

try:
    import pymem
except ImportError:
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800
TARGET_DATE = "2026-05-27"

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def timestamp_to_beijing(ts):
    try:
        dt_utc = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 获取进程内存区域信息
import pymem.process
import pymem.memory

process = pymem.process.module_from_name(pm.process_handle, "isky.exe")

print(f"\n主模块基地址: 0x{process.lpBaseOfDll:08X}")
print(f"主模块大小: {process.SizeOfImage} bytes")

# 获取所有内存区域
mem_regions = []

# 使用VirtualQueryEx枚举内存区域
import ctypes
from ctypes import wintypes

kernel32 = ctypes.windll.kernel32

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", wintypes.LPVOID),
        ("AllocationBase", wintypes.LPVOID),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]

MEM_COMMIT = 0x1000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x40
PAGE_READONLY = 0x02

addr = 0x00400000  # Start from typical process base
while addr < 0x7FFF0000:
    mbi = MEMORY_BASIC_INFORMATION()
    result = kernel32.VirtualQueryEx(pm.process_handle, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
    if result == 0:
        addr += 0x1000
        continue

    base = mbi.BaseAddress or addr
    size = mbi.RegionSize or 0x1000

    if mbi.State == MEM_COMMIT and (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_READONLY)):
        mem_regions.append((base, size, mbi.Protect))

    addr = base + size

print(f"\n找到 {len(mem_regions)} 个可读内存区域")

# 扫描每个内存区域
stride = 41  # Excel时间格式
stride2 = 44  # 可能的另一种格式

all_records = []
found_buffers = []

print(f"\n扫描内存寻找 {TARGET_DATE} 的K线数据...")

for base_addr, region_size, protect in mem_regions:
    if region_size > 0x1000000:  # 限制扫描范围，跳过超大区域
        continue

    try:
        # 分块读取
        chunk_size = 0x10000
        data = bytearray()

        for offset in range(0, min(region_size, 0x500000), chunk_size):
            try:
                chunk = pm.read_bytes(base_addr + offset, chunk_size)
                data.extend(chunk)
            except:
                break

        data = bytes(data)

        if len(data) < stride:
            continue

        # 检查是否包含目标日期的数据
        target_count = 0
        intervals = Counter()
        prev_dt = None

        for j in range(0, len(data) - stride, stride):
            try:
                excel = struct.unpack('<d', data[j:j+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                if dt.strftime('%Y-%m-%d') == TARGET_DATE:
                    target_count += 1

                    if prev_dt and dt > prev_dt:
                        diff = int((dt - prev_dt).total_seconds() / 60)
                        intervals[diff] += 1
                    prev_dt = dt

            except:
                pass

        if target_count >= 10:  # 发现至少10条目标数据
            main_interval = intervals.most_common(1)[0] if intervals else (0, 0)
            print(f"\n发现数据区域 @ 0x{base_addr:08X}")
            print(f"  大小: {region_size} bytes")
            print(f"  {TARGET_DATE}: {target_count}条")
            print(f"  主要间隔: {main_interval[0]}分钟 (count={main_interval[1]})")

            found_buffers.append((base_addr, region_size, target_count, main_interval[0]))

            # 如果是1分钟数据，读取完整记录
            if main_interval[0] == 1 and target_count >= 300:
                print(f"  *** 找到完整1分钟数据! ***")

                records = []
                for j in range(0, len(data) - stride, stride):
                    try:
                        excel = struct.unpack('<d', data[j:j+8])[0]
                        if excel < EXCEL_BASE or excel > 50000:
                            continue

                        dt = excel_to_beijing(excel)
                        if dt is None:
                            continue

                        if dt.strftime('%Y-%m-%d') == TARGET_DATE:
                            o = struct.unpack('<f', data[j+8:j+12])[0]
                            h = struct.unpack('<f', data[j+12:j+16])[0]
                            l = struct.unpack('<f', data[j+16:j+20])[0]
                            c = struct.unpack('<f', data[j+20:j+24])[0]
                            v = struct.unpack('<f', data[j+24:j+28])[0]

                            if o > 0 and c > 0 and o < 100000 and h >= l:
                                records.append({
                                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                    'open': round(o, 2),
                                    'high': round(h, 2),
                                    'low': round(l, 2),
                                    'close': round(c, 2),
                                    'volume': int(v) if v > 0 else 0,
                                })
                    except:
                        pass

                all_records.extend(records)

    except Exception as e:
        pass

pm.close_process()

# 汇总结果
print(f"\n{'='*60}")
print(f"扫描结果汇总")
print(f"{'='*60}")
print(f"发现的数据区域: {len(found_buffers)}个")

for base, size, count, interval in sorted(found_buffers, key=lambda x: x[2], reverse=True):
    print(f"  0x{base:08X}: {count}条, {interval}分钟")

if all_records:
    all_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n完整1分钟数据: {len(unique)}条")
    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_memory_scan.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"导出: {csv_file}")
else:
    print(f"\n未找到 {TARGET_DATE} 的完整1分钟数据")

print("\n完成!")