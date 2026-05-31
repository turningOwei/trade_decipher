#!/usr/bin/env python3
"""
尝试读取Node[1]的1分钟实时数据
使用不同方法读取可能不可访问的内存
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

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    print(f"\n品种 '{name}'")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    head = read_ptr(pm, iVar1 + 0xc)
    if head == 0:
        continue

    # Node[1] - 当前1分钟数据
    node1 = head
    meta1 = read_ptr(pm, node1 + 8)
    if meta1 == 0:
        continue

    period1 = pm.read_bytes(meta1 + 0x14, 1)[0]
    count1 = read_int(pm, meta1 + 0x18)
    buffer1 = read_ptr(pm, meta1 + 0x24)

    print(f"  Node[1]: period={period1}, count={count1}, buffer=0x{buffer1:08X}")

    # 尝试分块读取buffer
    if buffer1 != 0:
        stride = 41
        chunk_sizes = [stride, stride*10, stride*100, stride*400, stride*800, 0x10000]

        for chunk_size in chunk_sizes:
            try:
                data = pm.read_bytes(buffer1, chunk_size)
                print(f"  成功读取 {chunk_size} 字节")

                # 解析数据
                records = []
                for j in range(0, min(len(data), chunk_size) - stride, stride):
                    excel = struct.unpack('<d', data[j:j+8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            o = struct.unpack('<f', data[j+8:j+12])[0]
                            h = struct.unpack('<f', data[j+12:j+16])[0]
                            l = struct.unpack('<f', data[j+16:j+20])[0]
                            c = struct.unpack('<f', data[j+20:j+24])[0]
                            v = struct.unpack('<f', data[j+24:j+28])[0]

                            if o > 0 and c > 0 and o < 10000:
                                records.append({
                                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                    'open': o,
                                    'close': c,
                                })

                if records:
                    print(f"  找到 {len(records)} 条有效记录")
                    print(f"  时间范围: {records[0]['datetime']} ~ {records[-1]['datetime']}")
                    for r in records[:10]:
                        print(f"    {r['datetime']} O={r['open']:.2f} C={r['close']:.2f}")

                break
            except Exception as e:
                print(f"  尝试 {chunk_size} 字节失败: {e}")

    # 检查是否有其他位置存储完整的1分钟数据
    # 搜索品种对象的所有指针
    print(f"\n  搜索品种对象(0x{variety:08X})的所有数据指针:")

    for offset in range(0, 0x400, 4):
        try:
            ptr = read_ptr(pm, variety + offset)
            if ptr != 0 and ptr < 0x7fffffff and ptr != variety:
                # 检查是否是数据结构
                try:
                    # 检查是否是缓冲区指针
                    test_data = pm.read_bytes(ptr, stride)
                    excel = struct.unpack('<d', test_data[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt and dt.strftime('%Y-%m-%d') == '2026-05-25':
                            o = struct.unpack('<f', test_data[8:12])[0]
                            c = struct.unpack('<f', test_data[20:24])[0]
                            print(f"    +0x{offset:03X} → 0x{ptr:08X}: {dt.strftime('%H:%M:%S')} O={o:.2f} C={c:.2f}")
                except:
                    pass
        except:
            pass

pm.close_process()
print("\n完成!")