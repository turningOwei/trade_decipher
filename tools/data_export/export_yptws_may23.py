#!/usr/bin/env python3
"""
完整导出天王参(YPTWS)品种5月23日1分钟K线数据
天王参品种映射 (ivar.dat):
- SNZXLRP = 天王参臻选 (Variety[0])
- SNYPTWS = 天王参玉品 (Variety[1])
"""

import struct
import csv
from pathlib import Path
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

def read_kline_full(pm, buffer_addr):
    """完整读取K线缓冲区，使用分块读取"""
    stride = 41
    records = []
    chunk_size = 0x10000  # 64KB chunks

    # 读取更大的范围来获取完整数据
    max_total = 0x100000  # 1MB total

    offset = 0
    all_data = b''

    while offset < max_total:
        try:
            chunk = pm.read_bytes(buffer_addr + offset, chunk_size)
            all_data += chunk
            offset += chunk_size
        except:
            break

    for i in range(0, len(all_data) - stride, stride):
        excel = struct.unpack('<d', all_data[i:i+8])[0]
        if excel < EXCEL_BASE or excel > 50000:
            continue

        dt = excel_to_beijing(excel)
        if dt is None:
            continue

        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
        if not dt_str.startswith(TARGET_DATE):
            continue

        o = struct.unpack('<f', all_data[i+8:i+12])[0]
        h = struct.unpack('<f', all_data[i+12:i+16])[0]
        l = struct.unpack('<f', all_data[i+16:i+20])[0]
        c = struct.unpack('<f', all_data[i+20:i+24])[0]
        v = struct.unpack('<f', all_data[i+24:i+28])[0]

        if o > 0 and c > 0 and o < 10000 and h >= l:
            # 过滤占位数据
            if o == h and h == l and l == c and v <= 0:
                continue
            records.append({
                'datetime': dt_str,
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })

    return records

def main():
    print("=== Export YPTWS (TianWangCan YuPin) May 23 1min data ===\n")

    pm = pymem.Pymem("isky.exe")
    print(f"PID: {pm.process_id}")

    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    print(f"Main object: 0x{main_obj:08X}")

    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"Variety count: {variety_count}")

    all_records = []
    buffer_stats = []

    # Variety[1] = YPTWS = 天王参玉品
    for i in range(variety_count):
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

        print(f"\nVariety[{i}] @ 0x{variety:08X}: scanning buffers...")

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
                    records = read_kline_full(pm, buffer)
                    if records:
                        print(f"  Buffer[{buf_idx}] 0x{buffer:08X} period={period}: {len(records)} May23 records")
                        all_records.extend(records)
                        buffer_stats.append({
                            'variety': i,
                            'buffer': buffer,
                            'period': period,
                            'count': len(records)
                        })
                    buf_idx += 1

            node = next_node

    pm.close_process()

    # Sort and dedupe
    all_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = []
    for r in all_records:
        if r['datetime'] not in seen:
            seen.add(r['datetime'])
            unique.append(r)

    if not unique:
        print("\nNo May23 data found!")
        return

    # Export to data/memory-data
    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"\n=== Export Complete ===")
    print(f"File: {csv_file}")
    print(f"Total records: {len(unique)}")
    print(f"Time range: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    # Statistics
    closes = [r['close'] for r in unique]
    volumes = [r['volume'] for r in unique]
    print(f"Close range: {min(closes):.2f} ~ {max(closes):.2f}")
    print(f"Volume range: {min(volumes)} ~ {max(volumes)}")

    # Time period analysis
    times = [r['datetime'].split()[1] for r in unique]
    hours = sorted(set(t.split(':')[0] for t in times))
    print(f"Trading hours: {hours}")

    # Sample data
    print(f"\nFirst 10 records:")
    for r in unique[:10]:
        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

    print(f"\nLast 10 records:")
    for r in unique[-10:]:
        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

if __name__ == "__main__":
    main()