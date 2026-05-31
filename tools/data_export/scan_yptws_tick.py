#!/usr/bin/env python3
"""
检查YPTWS品种的+0x1E8偏移及其他数据存储位置
寻找原始tick或1分钟数据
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

    if name != 'YPTWS':
        continue

    print(f"\n品种 '{name}' @ 0x{variety:08X}")

    # 详细检查+0x1E8偏移
    ptr_1e8 = read_ptr(pm, variety + 0x1e8)
    print(f"\n+0x1E8 = 0x{ptr_1e8:08X}")

    if ptr_1e8 != 0 and ptr_1e8 < 0x7fffffff:
        # 检查这个对象的结构
        print(f"  对象内容:")
        for offset in range(0, 0x40, 4):
            try:
                val = read_ptr(pm, ptr_1e8 + offset)
                print(f"    +0x{offset:02X}: 0x{val:08X}")

                # 如果是有效指针，读取数据
                if val != 0 and val < 0x7fffffff and offset > 0:
                    try:
                        data = pm.read_bytes(val, 41)
                        excel = struct.unpack('<d', data[0:8])[0]
                        if excel > EXCEL_BASE and excel < 50000:
                            dt = excel_to_beijing(excel)
                            if dt:
                                o = struct.unpack('<f', data[8:12])[0]
                                c = struct.unpack('<f', data[20:24])[0]
                                print(f"      → 数据: {dt.strftime('%Y-%m-%d %H:%M:%S')} O={o:.2f} C={c:.2f}")
                    except:
                        pass
            except:
                pass

        # 尝试读取+0x1E8对象的更多内容
        try:
            obj_data = pm.read_bytes(ptr_1e8, 0x200)
            print(f"\n  原始数据(前0x200字节):")

            # 搜索可能的datetime
            stride = 41
            for j in range(0, len(obj_data) - stride, stride):
                try:
                    excel = struct.unpack('<d', obj_data[j:j+8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt and dt.strftime('%Y-%m-%d') == '2026-05-25':
                            o = struct.unpack('<f', obj_data[j+8:j+12])[0]
                            c = struct.unpack('<f', obj_data[j+20:j+24])[0]
                            print(f"    offset +0x{j:02X}: {dt.strftime('%H:%M:%S')} O={o:.2f} C={c:.2f}")
                except:
                    pass
        except Exception as e:
            print(f"  读取失败: {e}")

    # 检查品种对象的所有可能存储tick数据的偏移
    print(f"\n扫描品种对象偏移0x200-0x400:")
    for offset in range(0x200, 0x400, 4):
        try:
            ptr = read_ptr(pm, variety + offset)
            if ptr != 0 and ptr < 0x7fffffff:
                # 尝试读取数据
                try:
                    data = pm.read_bytes(ptr, 41*10)
                    excel = struct.unpack('<d', data[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            print(f"  +0x{offset:03X} → 0x{ptr:08X}: {dt.strftime('%Y-%m-%d %H:%M:%S')}")
                except:
                    pass
        except:
            pass

    # 检查K线管理器(+0x1FC)的其他字段
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc != 0:
        print(f"\n+0x1FC对象 @ 0x{ptr_1fc:08X}")
        for offset in range(0, 0x20, 4):
            try:
                val = read_ptr(pm, ptr_1fc + offset)
                print(f"  +0x{offset:02X}: 0x{val:08X}")
            except:
                pass

        # 检查+0x1FC对象的子对象
        for offset in [0x4, 0x10, 0x14, 0x18, 0x1c]:
            val = read_ptr(pm, ptr_1fc + offset)
            if val != 0 and val < 0x7fffffff:
                try:
                    sub_data = pm.read_bytes(val, 41*5)
                    excel = struct.unpack('<d', sub_data[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt:
                            print(f"    子对象+0x{offset:02X}: {dt.strftime('%Y-%m-%d %H:%M:%S')}")
                except:
                    pass

pm.close_process()
print("\n完成!")