#!/usr/bin/env python3
"""
安全扫描iVar1+0x30到iVar1+0x50区域
尝试使用不同的读取方式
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

def try_read_byte(pm, addr):
    try:
        return pm.read_bytes(addr, 1)[0]
    except:
        return 0

def read_bytes_safe(pm, addr, size, chunk_size=0x4000):
    """更小的chunk size避免读取错误"""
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

all_records = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n品种 '{name}'")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    iVar1 = read_ptr(pm, ptr_1fc + 8)

    print(f"iVar1: 0x{iVar1:08X}")

    # 扫描iVar1+0x30到iVar1+0x50的每个值
    print(f"\niVar1+0x30到iVar1+0x50区域的详细扫描:")

    for offset in range(0x30, 0x50, 4):
        addr = iVar1 + offset
        val = read_ptr(pm, addr)

        print(f"\niVar1+0x{offset:02X} (地址0x{addr:08X}) = 0x{val:08X}")

        if val == 0 or val >= 0x80000000:
            print(f"  值无效，跳过")
            continue

        # 尝试读取这个地址本身是否是数据缓冲区
        try:
            stride = 41
            test_data = pm.read_bytes(val, stride)

            excel = struct.unpack('<d', test_data[0:8])[0]
            if excel > EXCEL_BASE and excel < 50000:
                dt = excel_to_beijing(excel)
                if dt:
                    print(f"  直接作为缓冲区: 第一条时间 {dt.strftime('%Y-%m-%d %H:%M:%S')}")

                    # 如果是目标日期，读取更多
                    if dt.strftime('%Y-%m-%d') == TARGET_DATE:
                        data = read_bytes_safe(pm, val, 0x50000)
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

                        # 计算间隔
                        intervals = Counter()
                        prev_dt = None
                        for r in records:
                            dt = datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S')
                            if prev_dt and dt > prev_dt:
                                diff = int((dt - prev_dt).total_seconds() / 60)
                                intervals[diff] += 1
                            prev_dt = dt

                        main_interval = intervals.most_common(1)[0] if intervals else (0, 0)

                        print(f"    找到 {len(records)}条 {TARGET_DATE} 数据")
                        print(f"    数据间隔: {main_interval[0]}分钟")

                        if len(records) >= 300 and main_interval[0] == 1:
                            print(f"    *** 找到完整1分钟数据! ***")
                            all_records.extend(records)

        except Exception as e:
            print(f"  直接读取失败: {e}")

        # 尝试将这个地址作为链表节点
        try:
            next_node = read_ptr(pm, val)
            meta = read_ptr(pm, val + 8)

            print(f"  作为链表节点: next=0x{next_node:08X}, meta=0x{meta:08X}")

            if meta != 0 and meta < 0x80000000:
                # 尝试读取meta
                try:
                    period = try_read_byte(pm, meta + 0x14)
                    count_val = read_int(pm, meta + 0x18)
                    buffer = read_ptr(pm, meta + 0x24)

                    print(f"    meta+0x14(period): {period}")
                    print(f"    meta+0x18(count): {count_val}")
                    print(f"    meta+0x24(buffer): 0x{buffer:08X}")

                    if buffer != 0 and buffer < 0x80000000:
                        data = read_bytes_safe(pm, buffer, 0x50000)
                        stride = 41

                        by_date = Counter()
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
                                date_str = dt.strftime('%Y-%m-%d')
                                by_date[date_str] += 1
                                if prev_dt and dt > prev_dt:
                                    diff = int((dt - prev_dt).total_seconds() / 60)
                                    intervals[diff] += 1
                                prev_dt = dt
                            except:
                                pass

                        main_interval = intervals.most_common(1)[0] if intervals else (0, 0)

                        print(f"    数据统计: 总{sum(by_date.values())}条, 主要间隔{main_interval[0]}分钟")

                        # 检查是否有目标日期
                        for date in sorted(by_date.keys())[-3:]:
                            print(f"      {date}: {by_date[date]}条")

                except Exception as e2:
                    print(f"    读取meta失败: {e2}")

        except Exception as e:
            print(f"  作为链表节点失败: {e}")

pm.close_process()

# 导出结果
if all_records:
    all_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"汇总: {len(unique)}条 {TARGET_DATE} 1分钟数据")

    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_iVar1_scan.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"导出: {csv_file}")
else:
    print(f"\n未在iVar1+0x30-0x50区域找到 {TARGET_DATE} 的1分钟数据")

print("\n完成!")