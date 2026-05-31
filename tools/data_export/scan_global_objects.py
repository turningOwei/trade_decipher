#!/usr/bin/env python3
"""
检查全局对象DAT_00c90c3c和DAT_00c90b34的子对象
寻找图表显示缓冲区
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

# 检查全局对象
print("\n检查全局对象:")

# DAT_00c90b34 主对象
main_obj = read_ptr(pm, 0x00c90b34)
print(f"DAT_00c90b34 → 0x{main_obj:08X}")

# DAT_00c90c3c 配置对象
config_obj = read_ptr(pm, 0x00c90c3c)
print(f"DAT_00c90c3c → 0x{config_obj:08X}")

all_records = []

# 扫描主对象的子对象链
print("\n扫描主对象的偏移寻找图表控件:")
for offset in range(0, 0x4000, 4):
    val = read_ptr(pm, main_obj + offset)
    if val == 0 or val > 0x7fffffff:
        continue

    # 检查这个子对象是否有图表缓冲区
    try:
        for sub_offset in [0xA38, 0xA3C, 0xA40, 0xA48, 0xA50]:
            buf_ptr = read_ptr(pm, val + sub_offset)
            if buf_ptr != 0 and buf_ptr < 0x7fffffff:
                # 尝试读取数据
                try:
                    stride = 41
                    test_data = pm.read_bytes(buf_ptr, stride)

                    excel = struct.unpack('<d', test_data[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            # 发现有效数据
                            print(f"  main+0x{offset:03X} → obj @ 0x{val:08X}")
                            print(f"    obj+0x{sub_offset:03X} → buffer @ 0x{buf_ptr:08X}: {dt.strftime('%Y-%m-%d %H:%M:%S')}")

                            # 读取完整缓冲区
                            full_data = read_bytes_safe(pm, buf_ptr, 0x100000)
                            stride = 41
                            by_date = Counter()
                            intervals = Counter()
                            prev_dt = None
                            records = []

                            for j in range(0, len(full_data) - stride, stride):
                                try:
                                    excel = struct.unpack('<d', full_data[j:j+8])[0]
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
                                        o = struct.unpack('<f', full_data[j+8:j+12])[0]
                                        h = struct.unpack('<f', full_data[j+12:j+16])[0]
                                        l = struct.unpack('<f', full_data[j+16:j+20])[0]
                                        c = struct.unpack('<f', full_data[j+20:j+24])[0]
                                        v = struct.unpack('<f', full_data[j+24:j+28])[0]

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

                            print(f"    日期分布: {dict(sorted(by_date.items())[-5:])}")
                            print(f"    数据间隔: {main_interval}分钟")
                            print(f"    {TARGET_DATE}: {len(records)}条")

                            if len(records) >= 300 and main_interval == 1:
                                print(f"    *** 找到完整1分钟数据! ***")
                                all_records.extend(records)

                except:
                    pass
    except:
        pass

# 扫描配置对象的子对象链
print("\n扫描配置对象的偏移:")
for offset in range(0, 0x1000, 4):
    val = read_ptr(pm, config_obj + offset)
    if val == 0 or val > 0x7fffffff:
        continue

    try:
        for sub_offset in [0xA38, 0xA3C, 0xA40]:
            buf_ptr = read_ptr(pm, val + sub_offset)
            if buf_ptr != 0 and buf_ptr < 0x7fffffff:
                try:
                    stride = 41
                    test_data = pm.read_bytes(buf_ptr, stride)

                    excel = struct.unpack('<d', test_data[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            print(f"  config+0x{offset:03X} → obj @ 0x{val:08X}")
                            print(f"    obj+0x{sub_offset:03X} → buffer: {dt.strftime('%Y-%m-%d %H:%M:%S')}")

                            # 检查是否是目标日期
                            if dt.strftime('%Y-%m-%d') == TARGET_DATE:
                                print(f"    发现目标日期数据!")

                                full_data = read_bytes_safe(pm, buf_ptr, 0x100000)
                                stride = 41
                                records = []

                                for j in range(0, len(full_data) - stride, stride):
                                    try:
                                        excel = struct.unpack('<d', full_data[j:j+8])[0]
                                        if excel < EXCEL_BASE or excel > 50000:
                                            continue
                                        dt = excel_to_beijing(excel)
                                        if dt and dt.strftime('%Y-%m-%d') == TARGET_DATE:
                                            o = struct.unpack('<f', full_data[j+8:j+12])[0]
                                            h = struct.unpack('<f', full_data[j+12:j+16])[0]
                                            l = struct.unpack('<f', full_data[j+16:j+20])[0]
                                            c = struct.unpack('<f', full_data[j+20:j+24])[0]
                                            v = struct.unpack('<f', full_data[j+24:j+28])[0]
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
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_global.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"导出: {csv_file}")
else:
    print(f"\n未找到 {TARGET_DATE} 的完整1分钟数据")

print("\n完成!")