#!/usr/bin/env python3
"""
基于源码分析的精确K线数据扫描

源码关键发现：
- DAT_00c90b34 (VA 0x00c90b34) 是全局变量，存储主对象指针
- 主对象 + 0x94 存储品种列表指针
- 主对象 + 0x60 存储品种数量

指针链：
DAT_00c90b34 → 主对象
主对象 + 0x94 → 品种对象指针数组
品种对象 + 0x1fc → K线数据管理器
"""

import struct
import ctypes
from datetime import datetime, timedelta, timezone

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel_days):
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def read_ptr(pm, addr):
    try:
        data = pm.read_bytes(addr, 4)
        return struct.unpack('<I', data)[0]
    except:
        return 0

def read_int(pm, addr):
    try:
        data = pm.read_bytes(addr, 4)
        return struct.unpack('<i', data)[0]
    except:
        return 0

def read_short(pm, addr):
    try:
        data = pm.read_bytes(addr, 2)
        return struct.unpack('<h', data)[0]
    except:
        return 0

def read_ushort(pm, addr):
    try:
        data = pm.read_bytes(addr, 2)
        return struct.unpack('<H', data)[0]
    except:
        return 0

def read_byte(pm, addr):
    try:
        return pm.read_bytes(addr, 1)[0]
    except:
        return 0

def read_float(pm, addr):
    try:
        data = pm.read_bytes(addr, 4)
        return struct.unpack('<f', data)[0]
    except:
        return 0

def read_double(pm, addr):
    try:
        data = pm.read_bytes(addr, 8)
        return struct.unpack('<d', data)[0]
    except:
        return 0

def find_module_base(pm, module_name):
    """查找模块基址"""
    for entry in pm.list_modules():
        if entry.name.lower() == module_name.lower():
            return entry.lpBaseOfDll
    return 0

def scan():
    if not HAS_PYMEM:
        print("需要 pymem 库")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 查找主模块基址
    main_module = find_module_base(pm, "isky.exe")
    if main_module == 0:
        # 尝试查找 Sky2020.exe
        main_module = find_module_base(pm, "Sky2020.exe")

    print(f"主模块基址: 0x{main_module:08X}")

    # DAT_00c90b34 是虚拟地址，需要转换为实际地址
    # 如果模块基址是 0x400000，则 VA 0x00c90b34 对应 0x00c90b34
    # 如果模块基址不同，需要计算偏移

    # 尝试直接读取 VA 0x00c90b34
    dat_addr = 0x00c90b34

    print(f"\n尝试读取 DAT_00c90b34 (0x{dat_addr:08X})...")
    main_obj = read_ptr(pm, dat_addr)
    print(f"DAT_00c90b34 内容: 0x{main_obj:08X}")

    if main_obj == 0 or main_obj > 0x7fffffff:
        print("无效的主对象指针，尝试扫描内存...")

        # 枚举内存区域，寻找可能的 DAT_00c90b34
        class MEMORY_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_uint64),
                ("AllocationBase", ctypes.c_uint64),
                ("AllocationProtect", ctypes.c_uint32),
                ("RegionSize", ctypes.c_uint64),
                ("State", ctypes.c_uint32),
                ("Protect", ctypes.c_uint32),
                ("Type", ctypes.c_uint32),
            ]

        MEM_COMMIT = 0x1000
        PAGE_READWRITE = 0x04

        kernel32 = ctypes.windll.kernel32
        process_handle = pm.process_handle

        address = 0
        mbi = MEMORY_BASIC_INFORMATION()
        regions = []

        while True:
            result = kernel32.VirtualQueryEx(process_handle, address, ctypes.byref(mbi), ctypes.sizeof(mbi))
            if result <= 0:
                break
            if mbi.State == MEM_COMMIT and (mbi.Protect & PAGE_READWRITE):
                regions.append((mbi.BaseAddress, mbi.RegionSize))
            address = mbi.BaseAddress + mbi.RegionSize
            if address >= 0x7FFF0000:
                break

        print(f"找到 {len(regions)} 个可读写区域")

        # 在每个区域寻找主对象特征
        # 主对象特征：+0x60 品种数量 > 0, +0x94 有效指针
        for base, size in regions:
            try:
                data = pm.read_bytes(base, min(size, 0x10000))
                for i in range(0, len(data) - 0xa0, 4):
                    addr = base + i
                    count_60 = struct.unpack('<i', data[i + 0x60:i + 0x64])[0]
                    ptr_94 = struct.unpack('<I', data[i + 0x94:i + 0x98])[0]

                    if count_60 > 0 and count_60 < 100 and ptr_94 != 0 and ptr_94 < 0x7fffffff:
                        print(f"潜在主对象: 0x{addr:08X} (品种数={count_60}, 列表指针=0x{ptr_94:08X})")
                        main_obj = addr
                        break
            except:
                continue
    else:
        # 从主对象读取品种数量和列表
        count_60 = read_int(pm, main_obj + 0x60)
        ptr_94 = read_ptr(pm, main_obj + 0x94)
        print(f"主对象 +0x60 品种数量: {count_60}")
        print(f"主对象 +0x94 品种列表指针: 0x{ptr_94:08X}")

    if main_obj == 0:
        print("无法找到主对象")
        pm.close_process()
        return

    # 从主对象读取品种列表
    count_60 = read_int(pm, main_obj + 0x60)
    ptr_94 = read_ptr(pm, main_obj + 0x94)

    print(f"\n=== 品种列表 ===")
    print(f"品种数量: {count_60}")
    print(f"列表指针: 0x{ptr_94:08X}")

    if ptr_94 == 0:
        print("无效的品种列表指针")
        pm.close_process()
        return

    # 遍历品种对象
    all_records = []

    for i in range(min(count_60, 50)):  # 最多读取50个品种
        品种_ptr = read_ptr(pm, ptr_94 + i * 4)
        if 品种_ptr == 0:
            continue

        # 读取品种对象关键字段
        code = read_ushort(pm, 品种_ptr + 0x56)
        flag62 = read_short(pm, 品种_ptr + 0x62)

        # 读取K线数据管理器指针
        ptr_1fc = read_ptr(pm, 品种_ptr + 0x1fc)

        if ptr_1fc != 0:
            print(f"\n品种[{i}] 0x{品种_ptr:08X}: code={code}, ptr_1fc=0x{ptr_1fc:08X}")

            # K线数据管理器 + 8 处是数据链表头
            ptr_data_head = read_ptr(pm, ptr_1fc + 8)
            print(f"  数据链表头: 0x{ptr_data_head:08X}")

            if ptr_data_head != 0:
                # 遍历链表
                records = traverse_data_chain(pm, ptr_data_head)
                if records:
                    all_records.extend(records)

    pm.close_process()

    # 分析结果
    print(f"\n=== 扫描结果 ===")
    print(f"总记录数: {len(all_records)}")

    # 按周期分组
    by_period = {}
    for r in all_records:
        p = r['period']
        if p not in by_period:
            by_period[p] = []
        by_period[p].append(r)

    for period, recs in sorted(by_period.items()):
        print(f"\n周期 {period}: {len(recs)} 条记录")
        if recs:
            recs.sort(key=lambda x: x['datetime'])
            dates = [r['datetime'] for r in recs]
            print(f"时间范围: {min(dates)} ~ {max(dates)}")

            # 显示04/30 20:xx的数据
            print("\n04/30 20:26-20:35 数据:")
            for r in recs:
                if '2026-04-30 20:' in r['datetime']:
                    m = int(r['datetime'].split(':')[1])
                    if 26 <= m <= 35:
                        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']}")

def traverse_data_chain(pm, head_ptr):
    """遍历数据链表"""
    records = []
    visited = set()
    node_addr = head_ptr
    stride = 41

    while node_addr != 0 and node_addr not in visited and len(visited) < 100:
        visited.add(node_addr)

        try:
            next_node = read_ptr(pm, node_addr)
            meta_ptr = read_ptr(pm, node_addr + 8)

            if meta_ptr != 0:
                period_type = read_byte(pm, meta_ptr + 0x14)
                count = read_int(pm, meta_ptr + 0x18)
                buffer = read_ptr(pm, meta_ptr + 0x1c)

                print(f"    链表节点 0x{node_addr:08X}: 周期={period_type}, 数量={count}, 缓冲区=0x{buffer:08X}")

                if buffer != 0 and count > 0 and count < 100000:
                    # 读取K线数据
                    try:
                        size = min(count * stride, 0x200000)
                        data = pm.read_bytes(buffer, size)

                        for j in range(0, len(data) - stride, stride):
                            excel = struct.unpack('<d', data[j:j+8])[0]
                            if excel < EXCEL_BASE or excel > 50000:
                                continue

                            dt = excel_to_beijing(excel)
                            if dt is None:
                                continue

                            o = struct.unpack('<f', data[j+8:j+12])[0]
                            h = struct.unpack('<f', data[j+12:j+16])[0]
                            l = struct.unpack('<f', data[j+16:j+20])[0]
                            c = struct.unpack('<f', data[j+20:j+24])[0]
                            v = struct.unpack('<f', data[j+24:j+28])[0]

                            if o <= 0 or c <= 0:
                                continue

                            records.append({
                                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                'open': round(o, 2),
                                'high': round(h, 2),
                                'low': round(l, 2),
                                'close': round(c, 2),
                                'volume': int(v) if v > 0 else 0,
                                'period': period_type,
                            })
                    except Exception as e:
                        print(f"    读取缓冲区失败: {e}")

            node_addr = next_node
        except:
            break

    return records

if __name__ == "__main__":
    scan()