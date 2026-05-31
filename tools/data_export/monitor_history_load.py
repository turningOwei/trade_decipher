#!/usr/bin/env python3
"""
监控内存变化，检测历史数据加载
当用户在UI中查看历史数据时，这个脚本可以捕获加载的数据
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter
import csv
from pathlib import Path
import time

try:
    import pymem
except ImportError:
    print("需要安装 pymem: pip install pymem")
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

def scan_all_nodes(pm, target_date):
    """扫描所有节点，返回目标日期的数据"""
    main_obj = read_ptr(pm, 0x00c90b34)
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)

    results = {}

    for i in range(variety_count):
        variety = read_ptr(pm, variety_list + i * 4)
        name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

        if name != 'YPTWS':
            continue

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
                count = read_int(pm, meta + 0x18)
                buffer = read_ptr(pm, meta + 0x24)

                if buffer != 0 and buffer < 0x7fffffff:
                    stride = 41
                    data = read_bytes_safe(pm, buffer, 0x80000)

                    if len(data) >= stride:
                        by_date = Counter()
                        intervals = Counter()
                        prev_dt = None
                        target_records = []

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

                                if date_str == target_date:
                                    o = struct.unpack('<f', data[j+8:j+12])[0]
                                    h = struct.unpack('<f', data[j+12:j+16])[0]
                                    l = struct.unpack('<f', data[j+16:j+20])[0]
                                    c = struct.unpack('<f', data[j+20:j+24])[0]
                                    v = struct.unpack('<f', data[j+24:j+28])[0]

                                    if o > 0 and c > 0 and o < 100000 and h >= l:
                                        target_records.append({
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

                        results[node_count] = {
                            'count': count,
                            'interval': main_interval,
                            'total': sum(by_date.values()),
                            'by_date': dict(by_date),
                            'target_records': target_records,
                        }

            node = next_node

    return results

print("=" * 60)
print("历史数据监控脚本")
print("=" * 60)
print(f"目标日期: {TARGET_DATE}")
print(f"请在isky软件中查看 {TARGET_DATE} 的YPTWS 1分钟K线图")
print("脚本将每5秒扫描一次内存变化")
print("=" * 60)

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 初始扫描
print("\n初始扫描...")
initial_results = scan_all_nodes(pm, TARGET_DATE)

for node_id, info in initial_results.items():
    print(f"\nNode[{node_id}]:")
    print(f"  count字段: {info['count']}")
    print(f"  数据间隔: {info['interval']}分钟")
    print(f"  总数据: {info['total']}条")
    print(f"  {TARGET_DATE}: {len(info['target_records'])}条")

initial_target_count = sum(len(info['target_records']) for info in initial_results.values())

# 监控循环
print(f"\n当前找到 {TARGET_DATE} 的数据: {initial_target_count}条")
print("开始监控... (按Ctrl+C停止)")

output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
output_dir.mkdir(parents=True, exist_ok=True)

try:
    iteration = 0
    while True:
        time.sleep(5)
        iteration += 1

        current_results = scan_all_nodes(pm, TARGET_DATE)
        current_target_count = sum(len(info['target_records']) for info in current_results.values())

        # 检查变化
        if current_target_count != initial_target_count:
            print(f"\n[检测到变化!] 第{iteration}次扫描")
            print(f"数据量从 {initial_target_count} → {current_target_count}")

            for node_id, info in current_results.items():
                prev_info = initial_results.get(node_id, {})
                prev_count = len(prev_info.get('target_records', []))
                curr_count = len(info['target_records'])

                if curr_count != prev_count:
                    print(f"\nNode[{node_id}] 变化:")
                    print(f"  {TARGET_DATE}: {prev_count} → {curr_count}条")
                    print(f"  数据间隔: {info['interval']}分钟")

            # 如果找到足够的数据，导出
            if current_target_count >= 300:
                print(f"\n*** 找到足够数据 ({current_target_count}条)! ***")

                all_records = []
                for info in current_results.values():
                    all_records.extend(info['target_records'])

                if all_records:
                    all_records.sort(key=lambda x: x['datetime'])
                    seen = set()
                    unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

                    print(f"唯一记录: {len(unique)}条")
                    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

                    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_monitor.csv"
                    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                        writer.writeheader()
                        writer.writerows(unique)

                    print(f"\n导出: {csv_file}")

            initial_target_count = current_target_count
            initial_results = current_results

        elif iteration % 6 == 0:  # 每30秒显示一次状态
            print(f"[{iteration}] 监控中... 当前数据量: {current_target_count}")

except KeyboardInterrupt:
    print("\n用户停止监控")

    # 最终导出
    final_results = scan_all_nodes(pm, TARGET_DATE)
    all_records = []
    for info in final_results.values():
        all_records.extend(info['target_records'])

    if all_records:
        all_records.sort(key=lambda x: x['datetime'])
        seen = set()
        unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

        csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_final.csv"
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
            writer.writeheader()
            writer.writerows(unique)

        print(f"\n最终导出: {csv_file}")
        print(f"记录数: {len(unique)}")

pm.close_process()
print("\n完成!")