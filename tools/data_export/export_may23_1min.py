#!/usr/bin/env python3
"""
导出5月23日1分钟K线数据到data/memory-data目录

基于源码分析的指针链:
DAT_00c90b34 → 主对象
主对象 + 0x94 → 品种列表
品种对象 + 0x1fc → K线数据管理器
K线数据管理器 + 0x8 → iVar1
iVar1 + 0xC → 链表头
链表节点 + 0x8 → meta
meta + 0x24 → 数据缓冲区
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False
    print("错误: 需要安装 pymem 库")
    print("运行: pip install pymem")
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

# 目标日期
TARGET_DATE = "2026-05-23"

def excel_to_beijing(excel_days):
    """正确转换Excel时间为北京时间"""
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

def traverse_data_chain(pm, head_ptr):
    """遍历数据链表，返回所有数据缓冲区信息"""
    buffers = []
    visited = set()
    node = head_ptr

    while node != 0 and node not in visited and len(visited) < 50:
        visited.add(node)

        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            period = read_byte(pm, meta + 0x14)
            buffer = read_ptr(pm, meta + 0x24)

            if buffer != 0 and buffer < 0x7fffffff:
                buffers.append({
                    'buffer': buffer,
                    'period': period,
                    'meta': meta,
                    'node': node,
                })

        node = next_node

    return buffers

def read_kline_data(pm, buffer_addr, max_size=0x80000):
    """读取K线数据缓冲区，提取5月23日的数据"""
    stride = 41
    records = []

    try:
        data = pm.read_bytes(buffer_addr, max_size)

        for i in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[i:i+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue

            dt = excel_to_beijing(excel)
            if dt is None:
                continue

            # 只提取5月23日的数据
            dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
            if not dt_str.startswith(TARGET_DATE):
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

            # 过滤无效占位数据
            if o == h and h == l and l == c and v <= 0:
                continue

            records.append({
                'datetime': dt_str,
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
                'buffer': f"0x{buffer_addr:08X}",
            })
    except Exception as e:
        print(f"  读取缓冲区失败: {e}")

    return records

def export_may23_1min():
    print(f"=== 导出 {TARGET_DATE} 1分钟K线数据 ===\n")

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 从 DAT_00c90b34 读取主对象指针
    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    print(f"DAT_00c90b34 → 主对象: 0x{main_obj:08X}")

    if main_obj == 0:
        print("错误: 无法找到主对象")
        pm.close_process()
        return

    # 读取品种列表
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"品种数量: {variety_count}")
    print(f"品种列表: 0x{variety_list:08X}\n")

    all_may23_records = []
    buffer_stats = {}

    # 遍历每个品种
    for i in range(min(variety_count, 10)):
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

        print(f"品种[{i}] 0x{variety:08X}: 链表头 0x{head:08X}")

        # 遍历链表获取所有缓冲区
        buffers = traverse_data_chain(pm, head)

        for buf_info in buffers:
            buffer = buf_info['buffer']
            records = read_kline_data(pm, buffer)

            if records:
                # 分析时间间隔判断数据周期
                records.sort(key=lambda x: x['datetime'])
                intervals = {}
                prev = None
                for r in records:
                    if prev:
                        try:
                            t1 = datetime.strptime(prev['datetime'], '%Y-%m-%d %H:%M:%S')
                            t2 = datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S')
                            diff = int((t2 - t1).total_seconds() / 60)
                            if diff > 0 and diff <= 10:
                                intervals[diff] = intervals.get(diff, 0) + 1
                        except:
                            pass
                    prev = r

                # 确认是1分钟数据
                if 1 in intervals and intervals.get(1, 0) > 5:
                    print(f"  缓冲区 0x{buffer:08X}: {len(records)} 条 {TARGET_DATE} 1分钟记录")
                    all_may23_records.extend(records)
                    buffer_stats[f"0x{buffer:08X}"] = len(records)

    pm.close_process()

    # 去重并排序
    seen = set()
    unique = []
    for r in all_may23_records:
        key = (r['datetime'], r['open'], r['close'])
        if key not in seen:
            seen.add(key)
            unique.append(r)

    unique.sort(key=lambda x: x['datetime'])

    if not unique:
        print(f"\n[WARNING] 未找到 {TARGET_DATE} 的数据")
        print("可能原因:")
        print("  1. 该日期数据不在内存缓冲区中")
        print("  2. isky.exe未切换到包含历史数据的视图")
        print("  3. 数据已被覆盖或清理")
        return

    # 导出到 data/memory-data 目录
    output_path = Path(__file__).parent.parent.parent / "data" / "memory-data"
    csv_file = output_path / f"isky_1min_{TARGET_DATE}.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume', 'buffer']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in unique:
            writer.writerow({k: r[k] for k in fieldnames})

    print(f"\n=== 导出完成 ===")
    print(f"文件: {csv_file}")
    print(f"记录数: {len(unique)}")
    print(f"缓冲区统计:")
    for buf, count in buffer_stats.items():
        print(f"  {buf}: {count} 条")

    # 显示数据统计
    times = [r['datetime'] for r in unique]
    print(f"\n时间范围: {min(times)} ~ {max(times)}")

    # 价格统计
    prices = [r['close'] for r in unique]
    print(f"收盘价范围: {min(prices):.2f} ~ {max(prices):.2f}")

    # 成交量统计
    volumes = [r['volume'] for r in unique]
    print(f"成交量范围: {min(volumes)} ~ {max(volumes)}")

    # 显示部分数据样本
    print(f"\n{TARGET_DATE} 数据样本 (前10条):")
    for r in unique[:10]:
        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

if __name__ == "__main__":
    export_may23_1min()