#!/usr/bin/env python3
"""
基于反编译源码的完整内存结构扫描
找出所有K线数据存储位置
"""

import struct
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

# 从 DAT_00c90b34 开始的完整指针链
dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)

print(f"DAT_00c90b34 → 主对象: 0x{main_obj:08X}")

# 检查主对象的所有关键偏移
print("\n主对象关键偏移:")
key_offsets = {
    0x60: '品种数量',
    0x94: '品种列表',
    0x33d0: 'K线处理对象',
}

for offset, name in key_offsets.items():
    try:
        val = read_ptr(pm, main_obj + offset) if offset != 0x60 else read_int(pm, main_obj + offset)
        print(f"  +0x{offset:04X} ({name}): {val if offset == 0x60 else f'0x{val:08X}'}")
    except:
        pass

# 检查K线处理对象 (+0x33d0)
kline_obj = read_ptr(pm, main_obj + 0x33d0)
if kline_obj != 0:
    print(f"\nK线处理对象 @ 0x{kline_obj:08X}")

    # 检查vtable
    vtable = read_ptr(pm, kline_obj)
    print(f"  VTable: 0x{vtable:08X}")

    # 检查路径偏移 (+0x20c for DY2, +0x414 for USERS)
    for offset in [0x20c, 0x414, 0x518]:
        try:
            ptr = read_ptr(pm, kline_obj + offset)
            if ptr != 0 and ptr < 0x7fffffff:
                # 读取字符串
                try:
                    s = pm.read_bytes(ptr, 64).decode('gbk', errors='ignore').rstrip('\x00')
                    print(f"  +0x{offset:04X} → 0x{ptr:08X}: '{s[:40]}'")
                except:
                    print(f"  +0x{offset:04X} → 0x{ptr:08X}")
        except:
            pass

# 品种列表
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"\n品种数量: {variety_count}")
print(f"品种列表: 0x{variety_list:08X}")

# 详细扫描每个品种的所有偏移
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    # 读取品种名称
    try:
        name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore')
    except:
        name = 'unknown'

    print(f"\n{'='*60}")
    print(f"品种[{i}] '{name}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 扫描品种对象的所有可能存储数据的偏移 (0x100-0x300)
    data_found = []

    for offset in range(0, 0x300, 4):
        try:
            ptr = read_ptr(pm, variety + offset)
            if ptr != 0 and ptr < 0x7fffffff and ptr != variety:
                # 检查是否是数据缓冲区
                stride = 41
                try:
                    data = pm.read_bytes(ptr, stride * 10)

                    # 检查是否有有效的Excel datetime
                    excel = struct.unpack('<d', data[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            o = struct.unpack('<f', data[8:12])[0]
                            c = struct.unpack('<f', data[20:24])[0]

                            if o > 0 and c > 0 and o < 10000:
                                # 找到了有效数据
                                # 读取更多数据统计日期
                                full_data = pm.read_bytes(ptr, 0x80000)
                                by_date = Counter()

                                for j in range(0, len(full_data) - stride, stride):
                                    e = struct.unpack('<d', full_data[j:j+8])[0]
                                    if e > EXCEL_BASE and e < 50000:
                                        d = excel_to_beijing(e)
                                        if d:
                                            by_date[d.strftime('%Y-%m-%d')] += 1

                                if by_date:
                                    data_found.append({
                                        'offset': offset,
                                        'ptr': ptr,
                                        'first_dt': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                        'by_date': dict(sorted(by_date.items())[-10:]),
                                        'may23': by_date.get('2026-05-23', 0),
                                    })
                except:
                    pass
        except:
            pass

    if data_found:
        print(f"数据缓冲区:")
        for d in data_found:
            print(f"  +0x{d['offset']:03X} → 0x{d['ptr']:08X}: 首条={d['first_dt']}")
            print(f"    日期分布(最近): {d['by_date']}")
            if d['may23'] > 0:
                print(f"    *** 5月23日数据: {d['may23']}条 ***")

pm.close_process()
print("\n完成!")