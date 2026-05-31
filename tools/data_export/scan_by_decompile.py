#!/usr/bin/env python3
"""
按反编译逻辑扫描内存 - 分块读取.DY2区域 + 指针链完整遍历
只找1分钟K线数据
"""

import struct
import ctypes
import csv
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

def unix_to_beijing(unix_ts):
    try:
        dt_utc = datetime.fromtimestamp(unix_ts, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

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

def safe_read(pm, addr, size, chunk_size=0x10000):
    """分块读取内存，避免Error 299"""
    result = b''
    offset = 0
    while offset < size:
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            result += chunk
            offset += len(chunk)
            if len(chunk) < chunk_size:
                break
        except:
            break
    return result

def main():
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # ========== 1. 枚举内存 ==========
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

    # ========== 2. 找.DY2文件头 ==========
    dy2_header = struct.pack('<II', 2, 0x5F5F5F5F)
    print(f"\n=== 搜索.DY2文件头 ===")
    dy2_files = []
    for base, size in regions:
        try:
            data = pm.read_bytes(base, size)
            pos = 0
            while pos < len(data) - 32:
                idx = data.find(dy2_header, pos)
                if idx == -1:
                    break
                stock_count = struct.unpack('<I', data[idx+12:idx+16])[0]
                rec_size = struct.unpack('<I', data[idx+16:idx+20])[0]
                data_size = struct.unpack('<I', data[idx+24:idx+28])[0]
                data_type = struct.unpack('<I', data[idx+28:idx+32])[0]
                if 0 < stock_count < 200 and 0 < rec_size < 5000 and 0 < data_type < 20:
                    type_name = {1: 'DAY', 2: 'MIN', 5: '5MIN'}.get(data_type, str(data_type))
                    dy2_files.append({
                        'addr': base + idx,
                        'size': size,
                        'stocks': stock_count,
                        'rec_size': rec_size,
                        'data_size': data_size,
                        'data_type': data_type,
                        'type_name': type_name,
                    })
                    print(f"  0x{base+idx:08X}: {type_name} stocks={stock_count} data_size={data_size}")
                pos = idx + 32
        except:
            pass

    # ========== 3. 扫描.DY2区域中MIN类型(1分钟)的45字节原始格式 ==========
    ac_marker = bytes.fromhex('ac7be640')
    ad_marker = bytes.fromhex('ad7be640')

    all_min_records = []
    for dy2 in dy2_files:
        if dy2['data_type'] != 2:  # 只扫MIN类型
            continue
        addr = dy2['addr']
        print(f"\n扫描MIN.DY2区域 0x{addr:08X}...")

        # 先读前64KB找AC/AD标记
        try:
            data = safe_read(pm, addr, 0x10000)
            count_ac = 0
            count_ad = 0
            for i in range(len(data) - 8):
                marker = data[i+4:i+8]
                if marker == ac_marker:
                    count_ac += 1
                elif marker == ad_marker:
                    count_ad += 1
            print(f"  前64KB: AC={count_ac}, AD={count_ad}")
        except Exception as e:
            print(f"  读取失败: {e}")

        # 尝试扫描不同偏移的45字节记录
        for offset_try in [0x20, 0x560200, 0x49C]:
            try:
                chunk = safe_read(pm, addr + offset_try, 0x20000)
                for i in range(len(chunk) - 45):
                    marker = chunk[i+4:i+8]
                    if marker != ac_marker and marker != ad_marker:
                        continue

                    counter = struct.unpack('<I', chunk[i:i+4])[0]
                    step = counter // 95443718
                    if step < 0 or step > 300:
                        continue

                    o = struct.unpack('<f', chunk[i+8:i+12])[0]
                    if o <= 0 or o > 10000:
                        continue

                    c = struct.unpack('<f', chunk[i+20:i+24])[0]
                    if c <= 0:
                        continue

                    if step < 120:
                        mins = 570 + step
                    else:
                        mins = 780 + (step - 120)

                    all_min_records.append({
                        'source': f'.DY2@0x{offset_try:X}',
                        'step': step,
                        'time': f"{mins//60:02d}:{mins%60:02d}",
                        'open': round(o, 2),
                        'close': round(c, 2),
                        'marker': 'AC' if marker == ac_marker else 'AD',
                    })
            except:
                pass

    # ========== 4. 指针链扫描所有period=1的buffer ==========
    print(f"\n=== 指针链扫描 ===")

    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    if main_obj == 0:
        print("  无法找到主对象")
        pm.close_process()
        return

    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"  品种数量: {variety_count}")

    all_buffer_records = []
    for i in range(min(variety_count, 20)):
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

        visited = set()
        node = head
        while node != 0 and node not in visited and len(visited) < 50:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)

            if meta != 0:
                period = read_byte(pm, meta + 0x14)
                count = read_int(pm, meta + 0x18)
                buffer = read_ptr(pm, meta + 0x24)

                if period == 1 and buffer != 0 and buffer < 0x7fffffff:
                    count_display = count if count >= 0 else "(-1)"
                    print(f"  品种[{i}] 节点0x{node:08X}: period={period}, count={count_display}, buffer=0x{buffer:08X}")

                    if count > 0:
                        records = read_buffer(pm, buffer, count)
                        if records:
                            dates = Counter(r['date'] for r in records)
                            print(f"    -> {len(records)} 条, 日期: {dict(sorted(dates.items()))}")
                            all_buffer_records.extend(records)

            node = next_node

    pm.close_process()

    # ========== 汇总 ==========
    print(f"\n{'='*60}")
    print(f"=== 汇总 ===")

    if all_min_records:
        print(f"\n.DY2原始记录: {len(all_min_records)} 条")
        by_source = Counter(r['source'] for r in all_min_records)
        for s, c in sorted(by_source.items()):
            print(f"  {s}: {c} 条")

    if all_buffer_records:
        print(f"\n环形buffer记录: {len(all_buffer_records)} 条")
        by_date = Counter(r['date'] for r in all_buffer_records)
        for d, c in sorted(by_date.items()):
            print(f"  {d}: {c} 条")

        # 保存
        output_dir = Path("data/memory-data")
        output_dir.mkdir(parents=True, exist_ok=True)
        csv_file = output_dir / "buffer_records.csv"
        all_buffer_records.sort(key=lambda x: x['datetime'])
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in all_buffer_records:
                writer.writerow({k: r[k] for k in fieldnames})
        print(f"  已保存: {csv_file}")

def read_buffer(pm, buffer_addr, count):
    stride = 41
    max_size = min(count * stride, 0x80000)
    records = []

    try:
        data = pm.read_bytes(buffer_addr, max_size)
        for i in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[i:i+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue

            dt = excel_to_beijing(excel)
            if dt is None or dt.year != 2026:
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

            records.append({
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'date': dt.strftime('%Y-%m-%d'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })
    except:
        pass

    return records

if __name__ == "__main__":
    main()
