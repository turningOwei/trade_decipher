#!/usr/bin/env python3
"""
导出5月23日真正的1分钟K线数据 (period=1)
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

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

dat_addr = 0x00c90b34
main_obj = struct.unpack('<I', pm.read_bytes(dat_addr, 4))[0]
variety_count = struct.unpack('<i', pm.read_bytes(main_obj + 0x60, 4))[0]
variety_list = struct.unpack('<I', pm.read_bytes(main_obj + 0x94, 4))[0]

print(f"Varieties: {variety_count}")

all_records = []

for i in range(variety_count):
    variety = struct.unpack('<I', pm.read_bytes(variety_list + i * 4, 4))[0]
    ptr_1fc = struct.unpack('<I', pm.read_bytes(variety + 0x1fc, 4))[0]
    if ptr_1fc == 0: continue
    iVar1 = struct.unpack('<I', pm.read_bytes(ptr_1fc + 8, 4))[0]
    if iVar1 == 0: continue
    head = struct.unpack('<I', pm.read_bytes(iVar1 + 0xc, 4))[0]
    if head == 0: continue

    print(f"Variety[{i}] @ 0x{variety:08X}")

    visited = set()
    node = head

    while node != 0 and node not in visited and len(visited) < 100:
        visited.add(node)
        next_node = struct.unpack('<I', pm.read_bytes(node, 4))[0]
        meta = struct.unpack('<I', pm.read_bytes(node + 8, 4))[0]

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            buffer = struct.unpack('<I', pm.read_bytes(meta + 0x24, 4))[0]

            # Only period=1 is 1min data
            if buffer != 0 and buffer < 0x7fffffff and period == 1:
                stride = 41
                records = []

                try:
                    data = pm.read_bytes(buffer, 0x80000)
                    for j in range(0, len(data) - stride, stride):
                        excel = struct.unpack('<d', data[j:j+8])[0]
                        if excel < EXCEL_BASE or excel > 50000: continue

                        dt = excel_to_beijing(excel)
                        if dt is None: continue

                        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                        if not dt_str.startswith(TARGET_DATE): continue

                        o = struct.unpack('<f', data[j+8:j+12])[0]
                        h = struct.unpack('<f', data[j+12:j+16])[0]
                        l = struct.unpack('<f', data[j+16:j+20])[0]
                        c = struct.unpack('<f', data[j+20:j+24])[0]
                        v = struct.unpack('<f', data[j+24:j+28])[0]

                        if o > 0 and c > 0 and o < 10000 and h >= l:
                            records.append({
                                'datetime': dt_str,
                                'open': round(o, 2),
                                'high': round(h, 2),
                                'low': round(l, 2),
                                'close': round(c, 2),
                                'volume': int(v) if v > 0 else 0,
                            })
                except:
                    pass

                if records:
                    print(f"  Buffer 0x{buffer:08X} period={period}: {len(records)} May23 records")
                    all_records.extend(records)

        node = next_node

pm.close_process()

# Dedupe
all_records.sort(key=lambda x: x['datetime'])
seen = set()
unique = []
for r in all_records:
    if r['datetime'] not in seen:
        seen.add(r['datetime'])
        unique.append(r)

if not unique:
    print("No May23 1min data found!")
    exit(1)

# Verify interval
intervals = {}
for i in range(1, min(50, len(unique))):
    t1 = datetime.strptime(unique[i-1]['datetime'], '%Y-%m-%d %H:%M:%S')
    t2 = datetime.strptime(unique[i]['datetime'], '%Y-%m-%d %H:%M:%S')
    diff = int((t2 - t1).total_seconds() / 60)
    intervals[diff] = intervals.get(diff, 0) + 1

print(f"\nInterval distribution: {intervals}")

# Export
output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS.csv"

with open(csv_file, 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
    writer.writeheader()
    writer.writerows(unique)

print(f"\n=== Export Complete ===")
print(f"File: {csv_file}")
print(f"Records: {len(unique)}")
print(f"Time range: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

closes = [r['close'] for r in unique]
volumes = [r['volume'] for r in unique]
print(f"Close: {min(closes):.2f} ~ {max(closes):.2f}")
print(f"Volume: {min(volumes)} ~ {max(volumes)}")

# Sample
print(f"\nFirst 5:")
for r in unique[:5]:
    print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")