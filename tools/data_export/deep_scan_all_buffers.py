#!/usr/bin/env python3
"""
全面扫描所有可能的K线数据存储区域
基于反编译源码分析的关键偏移:
- DAT_00c90b34 + 0x33d0: VTable管理器
- DAT_00b63548: 21MB全局缓冲区
- Variety + 0x1FC: K线管理器
- Node meta + 0x24: 数据缓冲区指针
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter
import csv
from pathlib import Path

try:
    import pymem
except ImportError:
    print("需要安装 pymem: pip install pymem")
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800
TARGET_DATE = "2026-05-31"

def excel_to_beijing(excel):
    """Excel时间戳转换为北京时间"""
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def read_ptr(pm, addr):
    """读取4字节指针"""
    try:
        return struct.unpack('<I', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_int(pm, addr):
    """读取4字节整数"""
    try:
        return struct.unpack('<i', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_float(pm, addr):
    """读取4字节浮点数"""
    try:
        return struct.unpack('<f', pm.read_bytes(addr, 4))[0]
    except:
        return 0.0

def read_double(pm, addr):
    """读取8字节双精度"""
    try:
        return struct.unpack('<d', pm.read_bytes(addr, 8))[0]
    except:
        return 0.0

def read_bytes_safe(pm, addr, size, chunk_size=0x10000):
    """安全分块读取内存"""
    data = bytearray()
    for offset in range(0, size, chunk_size):
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            data.extend(chunk)
        except:
            break
    return bytes(data)

def parse_kline_41(data, offset):
    """解析41字节K线记录"""
    try:
        excel = struct.unpack('<d', data[offset:offset+8])[0]
        if excel < EXCEL_BASE or excel > 50000:
            return None

        dt = excel_to_beijing(excel)
        if dt is None:
            return None

        o = struct.unpack('<f', data[offset+8:offset+12])[0]
        h = struct.unpack('<f', data[offset+12:offset+16])[0]
        l = struct.unpack('<f', data[offset+16:offset+20])[0]
        c = struct.unpack('<f', data[offset+20:offset+24])[0]
        v = struct.unpack('<f', data[offset+24:offset+28])[0]

        if o > 0 and c > 0 and o < 100000 and h >= l:
            return {
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            }
    except:
        pass
    return None

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 读取主对象
main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")
print(f"目标日期: {TARGET_DATE}")

# 检查全局缓冲区 DAT_00b63548
global_buffer = read_ptr(pm, 0x00b63548)
global_size = read_int(pm, 0x00b6354c)
print(f"\n全局缓冲区: 0x{global_buffer:08X}, 大小: {global_size} bytes")

# 检查VTable管理器 +0x33d0
vtable_mgr = read_ptr(pm, main_obj + 0x33d0)
print(f"VTable管理器 (+0x33d0): 0x{vtable_mgr:08X}")

if vtable_mgr != 0:
    # 检查VTable的关键偏移
    for vt_offset in [0x88, 0xa8, 0xb8, 0x98]:
        vt_entry = read_ptr(pm, vtable_mgr + vt_offset)
        print(f"  VTable+0x{vt_offset:02X}: 0x{vt_entry:08X}")

all_records = []

# 扫描所有品种
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 扫描品种对象的全部关键偏移
    key_offsets = {
        0x1fc: "K线管理器",
        0x1f8: "数据缓冲区?",
        0x200: "扩展缓冲区?",
        0x292: "临时缓冲区?",
        0x294: "时间戳?",
    }

    for offset, desc in key_offsets.items():
        val = read_ptr(pm, variety + offset)
        if val != 0:
            print(f"  +0x{offset:03X} ({desc}): 0x{val:08X}")

    # 深度扫描 +0x1FC 链表
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        print("  +0x1FC 为空，跳过")
        continue

    print(f"\n+0x1FC链表扫描 (0x{ptr_1fc:08X}):")

    # 扫描ptr_1fc对象结构
    iVar1 = read_ptr(pm, ptr_1fc + 8)
    print(f"  iVar1 (+8): 0x{iVar1:08X}")

    if iVar1 != 0:
        head = read_ptr(pm, iVar1 + 0xc)
        print(f"  链表头 (+0xc): 0x{head:08X}")

        # 遍历链表节点
        visited = set()
        node = head
        node_count = 0

        while node != 0 and node not in visited and len(visited) < 50:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)
            node_count += 1

            if meta != 0:
                period = pm.read_bytes(meta + 0x14, 1)[0]
                count = read_int(pm, meta + 0x18)
                buffer = read_ptr(pm, meta + 0x24)

                print(f"\n  Node[{node_count}] @ 0x{node:08X}")
                print(f"    meta: 0x{meta:08X}")
                print(f"    period: {period}")
                print(f"    count: {count}")
                print(f"    buffer: 0x{buffer:08X}")

                # 详细扫描meta对象
                meta_offsets = [0x14, 0x18, 0x1c, 0x24, 0x28, 0x30, 0x34, 0x38, 0x3c]
                for m_off in meta_offsets:
                    m_val = read_int(pm, meta + m_off)
                    if m_off == 0x14:
                        m_val = pm.read_bytes(meta + m_off, 1)[0]
                    print(f"      meta+0x{m_off:02X}: {m_val}")

                if buffer != 0 and buffer < 0x7fffffff:
                    # 读取缓冲区数据
                    stride = 41
                    data = read_bytes_safe(pm, buffer, 0x80000)

                    if len(data) >= stride:
                        by_date = Counter()
                        intervals = Counter()
                        prev_dt = None
                        target_records = []

                        for j in range(0, len(data) - stride, stride):
                            rec = parse_kline_41(data, j)
                            if rec is None:
                                continue

                            date_str = rec['datetime'].split()[0]
                            by_date[date_str] += 1

                            dt = datetime.strptime(rec['datetime'], '%Y-%m-%d %H:%M:%S')
                            if prev_dt and dt > prev_dt:
                                diff = int((dt - prev_dt).total_seconds() / 60)
                                intervals[diff] += 1
                            prev_dt = dt

                            if date_str == TARGET_DATE:
                                target_records.append(rec)

                        main_interval = intervals.most_common(1)[0][0] if intervals else 0

                        print(f"    日期分布: {dict(sorted(by_date.items())[-5:])}")
                        print(f"    主要间隔: {main_interval}分钟")
                        print(f"    {TARGET_DATE}: {len(target_records)}条")

                        if len(target_records) >= 50:
                            all_records.extend(target_records)
                            print(f"    *** 收集到数据! ***")

            node = next_node

    # 扫描其他可能的数据偏移
    print(f"\n扫描品种对象其他偏移:")
    for offset in range(0, 0x300, 4):
        val = read_ptr(pm, variety + offset)
        if val != 0 and val < 0x7fffffff and val != variety:
            # 尝试读取这个地址的数据
            try:
                test_data = pm.read_bytes(val, 41)
                rec = parse_kline_41(test_data, 0)
                if rec and rec['datetime'].startswith(TARGET_DATE):
                    print(f"  +0x{offset:03X} → 0x{val:08X}: {rec['datetime']}")
                    # 尝试读取更多数据
                    data = read_bytes_safe(pm, val, 0x10000)
                    for j in range(0, len(data) - 41, 41):
                        rec2 = parse_kline_41(data, j)
                        if rec2 and rec2['datetime'].startswith(TARGET_DATE):
                            all_records.append(rec2)
            except:
                pass

pm.close_process()

# 汇总结果
if all_records:
    all_records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"汇总结果")
    print(f"{'='*60}")
    print(f"总记录: {len(unique)}条")
    print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

    # 导出CSV
    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
    output_dir.mkdir(parents=True, exist_ok=True)
    csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS_deep_scan.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"\n导出: {csv_file}")
else:
    print(f"\n未找到 {TARGET_DATE} 的1分钟K线数据")

print("\n完成!")