#!/usr/bin/env python3
"""
检查品种[0]（天王参臻选）的所有缓冲区
寻找5月23日的1分钟K线数据
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter

try:
    import pymem
except ImportError:
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def read_ptr(pm, addr):
    return struct.unpack('<I', pm.read_bytes(addr, 4))[0]

def read_int(pm, addr):
    return struct.unpack('<i', pm.read_bytes(addr, 4))[0]

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

# 只检查品种[0]（天王参臻选）
variety = read_ptr(pm, variety_list + 0)
print(f"\n品种[0] @ 0x{variety:08X}")

ptr_1fc = read_ptr(pm, variety + 0x1fc)
iVar1 = read_ptr(pm, ptr_1fc + 8)
head = read_ptr(pm, iVar1 + 0xc)

print(f"K线管理器: 0x{ptr_1fc:08X} → iVar1:0x{iVar1:08X} → head:0x{head:08X}")

# 遍历链表
visited = set()
node = head
all_buffers = []

while node != 0 and node not in visited and len(visited) < 100:
    visited.add(node)
    next_node = read_ptr(pm, node)
    meta = read_ptr(pm, node + 8)

    if meta != 0:
        period = pm.read_bytes(meta + 0x14, 1)[0]
        count = read_int(pm, meta + 0x18)
        buffer = read_ptr(pm, meta + 0x24)

        if buffer != 0 and buffer < 0x7fffffff:
            stride = 41
            try:
                data = pm.read_bytes(buffer, 0x80000)

                records = []
                by_date = Counter()
                intervals = Counter()

                prev_dt = None
                for j in range(0, len(data) - stride, stride):
                    excel = struct.unpack('<d', data[j:j+8])[0]
                    if excel < EXCEL_BASE or excel > 50000:
                        continue

                    dt = excel_to_beijing(excel)
                    if dt is None:
                        continue

                    dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                    by_date[dt.strftime('%Y-%m-%d')] += 1

                    if prev_dt:
                        diff = int((dt - prev_dt).total_seconds() / 60)
                        intervals[diff] += 1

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

                    prev_dt = dt

                # 确定主要时间间隔
                main_interval = intervals.most_common(1)[0][0] if intervals else 0

                all_buffers.append({
                    'period': period,
                    'buffer': buffer,
                    'count': count,
                    'records': len(records),
                    'by_date': dict(by_date),
                    'interval': main_interval,
                    'data': records,
                })

                print(f"\n缓冲区 0x{buffer:08X} period={period} count={count}")
                print(f"  有效记录: {len(records)}, 主要间隔: {main_interval}分钟")
                if by_date:
                    print(f"  日期分布: {dict(sorted(by_date.items())[:5])}")

            except Exception as e:
                print(f"\n缓冲区 0x{buffer:08X}: 读取失败 {e}")

    node = next_node

pm.close_process()

# 分析结果
print(f"\n{'='*60}")
print("缓冲区分析汇总")
print("="*60)

# 找有5月23日数据的缓冲区
may23_buffers = []
for b in all_buffers:
    if '2026-05-23' in b['by_date']:
        may23_buffers.append(b)
        print(f"\n缓冲区 0x{b['buffer']:08X} 包含5月23日数据:")
        print(f"  period={b['period']}, 间隔={b['interval']}分钟")
        print(f"  5月23日记录: {b['by_date']['2026-05-23']}条")

        # 导出
        may23_records = [r for r in b['data'] if r['datetime'].startswith('2026-05-23')]
        if may23_records:
            output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
            csv_file = output_dir / f"isky_buffer_{b['buffer']:08X}_2026-05-23.csv"

            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                writer.writeheader()
                writer.writerows(may23_records)

            print(f"  导出文件: {csv_file}")

# 找1分钟数据的缓冲区
print(f"\n{'='*60}")
print("1分钟数据缓冲区")
print("="*60")
for b in all_buffers:
    if b['interval'] == 1:
        print(f"缓冲区 0x{b['buffer']:08X}: {b['records']}条, 间隔=1分钟")
        print(f"  日期范围: {min(b['by_date'].keys())} ~ {max(b['by_date'].keys())}")

print("\n完成!")