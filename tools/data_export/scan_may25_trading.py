#!/usr/bin/env python3
"""
专门搜索5月25日交易时段的1分钟K线数据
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

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def is_trading_time(dt):
    """检查是否在交易时段"""
    h, m = dt.hour, dt.minute
    # 上午: 9:30-11:30
    if h == 9 and m >= 30:
        return True
    if h == 10:
        return True
    if h == 11 and m <= 30:
        return True
    # 下午: 13:00-15:00
    if h == 13:
        return True
    if h == 14:
        return True
    if h == 15 and m == 0:
        return True
    return False

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 读取主对象
dat_addr = 0x00c90b34
main_obj = struct.unpack('<I', pm.read_bytes(dat_addr, 4))[0]
variety_count = struct.unpack('<i', pm.read_bytes(main_obj + 0x60, 4))[0]
variety_list = struct.unpack('<I', pm.read_bytes(main_obj + 0x94, 4))[0]

print(f"品种数量: {variety_count}")

all_records = []

for i in range(variety_count):
    variety = struct.unpack('<I', pm.read_bytes(variety_list + i * 4, 4))[0]
    if variety == 0:
        continue

    print(f"\n品种[{i}] @ 0x{variety:08X}")

    ptr_1fc = struct.unpack('<I', pm.read_bytes(variety + 0x1fc, 4))[0]
    if ptr_1fc == 0:
        continue

    iVar1 = struct.unpack('<I', pm.read_bytes(ptr_1fc + 8, 4))[0]
    if iVar1 == 0:
        continue

    head = struct.unpack('<I', pm.read_bytes(iVar1 + 0xc, 4))[0]
    if head == 0:
        continue

    visited = set()
    node = head

    while node != 0 and node not in visited and len(visited) < 100:
        visited.add(node)
        next_node = struct.unpack('<I', pm.read_bytes(node, 4))[0]
        meta = struct.unpack('<I', pm.read_bytes(node + 8, 4))[0]

        if meta != 0:
            buffer = struct.unpack('<I', pm.read_bytes(meta + 0x24, 4))[0]
            count = struct.unpack('<i', pm.read_bytes(meta + 0x18, 4))[0]

            if buffer != 0 and buffer < 0x7fffffff:
                # 读取完整缓冲区
                stride = 41
                try:
                    # 尝试读取更多数据
                    max_size = min(count * stride if count > 0 else 0x80000, 0x80000)
                    data = pm.read_bytes(buffer, max_size)

                    records = []
                    for j in range(0, len(data) - stride, stride):
                        excel = struct.unpack('<d', data[j:j+8])[0]
                        if excel < EXCEL_BASE or excel > 50000:
                            continue

                        dt = excel_to_beijing(excel)
                        if dt is None:
                            continue

                        dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')

                        # 只收集5月25日交易时段的数据
                        if not dt_str.startswith('2026-05-25'):
                            continue
                        if not is_trading_time(dt):
                            continue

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

                    if records:
                        # 检查时间间隔
                        times = sorted([datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in records])
                        intervals = []
                        for k in range(1, min(10, len(times))):
                            diff = int((times[k] - times[k-1]).total_seconds() / 60)
                            if diff > 0:
                                intervals.append(diff)

                        interval_str = f"间隔:{sum(intervals)/len(intervals):.0f}分钟" if intervals else "无法确定间隔"
                        print(f"  Buffer 0x{buffer:08X}: {len(records)}条 May25交易数据, {interval_str}")
                        all_records.extend(records)

                except Exception as e:
                    print(f"  Buffer 0x{buffer:08X}: 读取失败 {e}")

        node = next_node

pm.close_process()

# 去重排序
all_records.sort(key=lambda x: x['datetime'])
seen = set()
unique = []
for r in all_records:
    if r['datetime'] not in seen:
        seen.add(r['datetime'])
        unique.append(r)

print(f"\n{'='*60}")
print(f"结果汇总")
print(f"{'='*60}")

if unique:
    # 输出
    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_dir / "isky_1min_2026-05-25.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"导出文件: {csv_file}")
    print(f"记录数: {len(unique)}")
    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    # 验证间隔
    intervals = {}
    for i in range(1, min(50, len(unique))):
        t1 = datetime.strptime(unique[i-1]['datetime'], '%Y-%m-%d %H:%M:%S')
        t2 = datetime.strptime(unique[i]['datetime'], '%Y-%m-%d %H:%M:%S')
        diff = int((t2 - t1).total_seconds() / 60)
        intervals[diff] = intervals.get(diff, 0) + 1

    print(f"时间间隔分布: {intervals}")

    print(f"\n前10条数据:")
    for r in unique[:10]:
        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")
else:
    print("未找到5月25日交易时段数据!")
    print("\n可能原因:")
    print("  1. 今天(5月25日)交易时段尚未开始或数据尚未写入内存")
    print("  2. 实时数据存储在不同的内存结构中")
    print("  3. 需要扫描其他内存区域")