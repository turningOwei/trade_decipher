#!/usr/bin/env python3
"""
检查品种对象的+0xA48偏移（param_1[0x292]图表显示缓冲区）
以及相关的+0xA50偏移（param_1[0x294]时间戳）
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

def read_bytes_safe(pm, addr, size, chunk_size=0x10000):
    data = bytearray()
    for offset in range(0, size, chunk_size):
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            data.extend(chunk)
        except:
            break
    return bytes(data)

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

all_records = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 检查关键偏移 param_1[0x292] = variety + 0xA48
    # param_1[0x294] = variety + 0xA50

    key_offsets = {
        0xA48: "param_1[0x292] 图表显示缓冲区",
        0xA50: "param_1[0x294] 时间戳?",
        0xA54: "后续偏移",
        0xA58: "后续偏移",
        0xA5C: "后续偏移",
        0xA60: "后续偏移",
    }

    print("\n检查关键图表显示偏移:")
    for offset, desc in key_offsets.items():
        val = read_ptr(pm, variety + offset)
        print(f"  +0x{offset:03X} ({desc}): 0x{val:08X}")

    display_buffer = read_ptr(pm, variety + 0xA48)
    if display_buffer != 0 and display_buffer < 0x7fffffff:
        print(f"\n读取图表显示缓冲区 @ 0x{display_buffer:08X}")

        # 尝试读取显示缓冲区
        data = read_bytes_safe(pm, display_buffer, 0x100000)  # 1MB

        stride = 41
        by_date = Counter()
        intervals = Counter()
        prev_dt = None
        records = []

        for j in range(0, len(data) - stride, stride):
            try:
                excel = struct.unpack('<d', data[j:j+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                date_str = dt.strftime('%Y-%m-%d')
                by_date[date_str] += 1

                if prev_dt and dt > prev_dt:
                    diff = int((dt - prev_dt).total_seconds() / 60)
                    intervals[diff] += 1
                prev_dt = dt

                if date_str == TARGET_DATE:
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

        main_interval = intervals.most_common(1)[0][0] if intervals else 0

        print(f"  数据总条数: {sum(by_date.values())}")
        print(f"  日期分布: {dict(sorted(by_date.items())[-5:])}")
        print(f"  数据间隔: {main_interval}分钟")
        print(f"  {TARGET_DATE}: {len(records)}条")

        if len(records) >= 300 and main_interval == 1:
            print(f"  *** 找到完整1分钟数据! ***")
            all_records.extend(records)

    # 扫描更多偏移范围 (0xA00 - 0xB00)
    print(f"\n扫描0xA00-0xB00偏移范围:")
    for offset in range(0xA00, 0xB00, 4):
        val = read_ptr(pm, variety + offset)
        if val == 0 or val > 0x7fffffff:
            continue

        try:
            test_data = pm.read_bytes(val, 41)
            excel = struct.unpack('<d', test_data[0:8])[0]
            if excel > EXCEL_BASE and excel < 50000:
                dt = excel_to_beijing(excel)
                if dt and dt.strftime('%Y-%m-%d') == TARGET_DATE:
                    print(f"  +0x{offset:03X} → 0x{val:08X}: {dt.strftime('%H:%M:%S')}")

                    # 尝试读取更多
                    data = read_bytes_safe(pm, val, 0x80000)
                    stride = 41
                    records = []

                    for j in range(0, len(data) - stride, stride):
                        try:
                            excel = struct.unpack('<d', data[j:j+8])[0]
                            if excel < EXCEL_BASE or excel > 50000:
                                continue
                            dt = excel_to_beijing(excel)
                            if dt and dt.strftime('%Y-%m-%d') == TARGET_DATE:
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

                    # 检查间隔
                    intervals = Counter()
                    prev_dt = None
                    for r in records:
                        dt = datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S')
                        if prev_dt and dt > prev_dt:
                            diff = int((dt - prev_dt).total_seconds() / 60)
                            intervals[diff] += 1
                        prev_dt = dt

                    main_interval = intervals.most_common(1)[0] if intervals else 0

                    if len(records) >= 300 and main_interval == 1:
                        print(f"    找到 {len(records)}条 1分钟数据!")
                        all_records.extend(records)

        except:
            pass

pm.close_process()

# 汇总
if all_records:
    all_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"汇总: {len(unique)}条")
    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_display_buffer.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"导出: {csv_file}")
else:
    print(f"\n未找到 {TARGET_DATE} 的1分钟数据")

print("\n完成!")