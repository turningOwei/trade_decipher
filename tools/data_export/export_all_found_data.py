#!/usr/bin/env python3
"""
导出内存中所有找到的YPTWS数据
- Node[1]: 今天实时1分钟数据
- Node[3]: 5分钟聚合数据（5月26-28日）
- 其他节点的数据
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

output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
output_dir.mkdir(parents=True, exist_ok=True)

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' 数据汇总")
    print(f"{'='*60}")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    iVar1 = read_ptr(pm, ptr_1fc + 8)
    head = read_ptr(pm, iVar1 + 0xc)

    visited = set()
    node = head
    node_count = 0

    while node != 0 and node not in visited and len(visited) < 20:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)
        node_count += 1

        if meta != 0:
            period = pm.read_bytes(meta + 0x14, 1)[0]
            count_val = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            if buffer != 0 and buffer < 0x7fffffff:
                data = read_bytes_safe(pm, buffer, 0x80000)
                stride = 41

                by_date = Counter()
                intervals = Counter()
                prev_dt = None
                all_records = []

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

                        o = struct.unpack('<f', data[j+8:j+12])[0]
                        h = struct.unpack('<f', data[j+12:j+16])[0]
                        l = struct.unpack('<f', data[j+16:j+20])[0]
                        c = struct.unpack('<f', data[j+20:j+24])[0]
                        v = struct.unpack('<f', data[j+24:j+28])[0]

                        if o > 0 and c > 0 and o < 100000 and h >= l:
                            all_records.append({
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
                total_records = sum(by_date.values())

                print(f"\nNode[{node_count}] (count={count_val}):")
                print(f"  数据间隔: {main_interval}分钟")
                print(f"  总记录数: {total_records}")
                print(f"  日期分布:")
                for date, cnt in sorted(by_date.items())[-10:]:
                    print(f"    {date}: {cnt}条")

                # 导出数据
                if all_records:
                    all_records.sort(key=lambda x: x['datetime'])

                    # 按日期分别导出
                    by_date_records = {}
                    for r in all_records:
                        date = r['datetime'].split()[0]
                        if date not in by_date_records:
                            by_date_records[date] = []
                        by_date_records[date].append(r)

                    for date, records in by_date_records.items():
                        if len(records) >= 50:  # 只导出有足够数据的日期
                            csv_file = output_dir / f"isky_{main_interval}min_{date}_{name}_Node{node_count}.csv"

                            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                                writer.writeheader()
                                writer.writerows(records)

                            print(f"  导出: {csv_file.name} ({len(records)}条)")

        node = next_node

pm.close_process()

print(f"\n{'='*60}")
print(f"导出目录: {output_dir}")
print(f"{'='*60}")
print("\n请检查导出的CSV文件，与UI显示的数据进行对比:")
print("1. 如果UI显示的是1分钟数据，但导出的interval=5min文件内容匹配")
print("   则说明UI可能将5分钟数据显示为'分钟'周期")
print("2. 如果数据完全不匹配，说明UI使用了其他数据源")

print("\n完成!")