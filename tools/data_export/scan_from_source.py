#!/usr/bin/env python3
"""
基于源码分析的K线数据扫描

源码关键结构：
1. 品种对象:
   - +0x56: 品种代码 (ushort)
   - +0x62: 某个标志 (short)
   - +0x98: 价格 (float)
   - +0x1fc: K线数据管理器指针

2. K线数据管理器:
   - +8: 数据链表头指针
   - 链表节点结构: [下一节点, ?, 数据块元数据指针]

3. 数据块元数据:
   - +0x14: 周期类型 (byte) - 1=1min, 2=5min
   - +0x1c: 数据缓冲区基址
   - +0x14: 当前记录索引 (int)
   - +0x18: 最大记录数

4. K线数据格式 (41字节):
   - +0: datetime (double, Excel格式)
   - +8: open (float)
   - +12: high (float)
   - +16: low (float)
   - +20: close (float)
   - +24: volume (float)
   - +40: flag (byte)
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
    """正确转换Excel时间为北京时间"""
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def read_ptr(pm, addr):
    """读取指针"""
    try:
        return struct.unpack('<I', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_ushort(pm, addr):
    """读取ushort"""
    try:
        return struct.unpack('<H', pm.read_bytes(addr, 2))[0]
    except:
        return 0

def read_short(pm, addr):
    """读取short"""
    try:
        return struct.unpack('<h', pm.read_bytes(addr, 2))[0]
    except:
        return 0

def read_int(pm, addr):
    """读取int"""
    try:
        return struct.unpack('<i', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_float(pm, addr):
    """读取float"""
    try:
        return struct.unpack('<f', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_double(pm, addr):
    """读取double"""
    try:
        return struct.unpack('<d', pm.read_bytes(addr, 8))[0]
    except:
        return 0

def read_byte(pm, addr):
    """读取byte"""
    try:
        return pm.read_bytes(addr, 1)[0]
    except:
        return 0

def scan品种对象(pm, regions):
    """扫描品种对象"""
    print("扫描品种对象...")
    品种列表 = []

    for base, size in regions:
        try:
            data = pm.read_bytes(base, size)
            # 搜索品种对象特征: 品种代码在偏移0x56
            for i in range(0, len(data) - 0x200, 4):
                addr = base + i
                # 检查 +0x1fc 是否是有效指针 (非0且在合理范围内)
                try:
                    ptr_1fc = struct.unpack('<I', data[i + 0x1fc:i + 0x200])[0]
                    if ptr_1fc == 0 or ptr_1fc > 0x7fffffff:
                        continue

                    # 检查 +0x56 品种代码
                    code = struct.unpack('<H', data[i + 0x56:i + 0x58])[0]
                    if code == 0 or code > 0xffff:
                        continue

                    # 检查 +0x62 标志
                    flag62 = struct.unpack('<h', data[i + 0x62:i + 0x64])[0]

                    品种列表.append({
                        'addr': addr,
                        'code': code,
                        'flag62': flag62,
                        'ptr_1fc': ptr_1fc,
                    })
                except:
                    continue
        except:
            continue

    print(f"找到 {len(品种列表)} 个潜在品种对象")
    return 品种列表

def scanK线数据(pm, 品种列表):
    """通过品种对象指针链扫描K线数据"""
    print("\n扫描K线数据...")

    all_records = []

    for 品种 in 品种列表:
        ptr_1fc = 品种['ptr_1fc']
        if ptr_1fc == 0:
            continue

        # K线数据管理器 + 8 处是数据链表头指针
        ptr_data_head = read_ptr(pm, ptr_1fc + 8)
        if ptr_data_head == 0:
            continue

        print(f"品种 {品种['code']} (地址 0x{品种['addr']:08X}): 数据管理器 0x{ptr_1fc:08X}, 链表头 0x{ptr_data_head:08X}")

        # 遍历数据链表
        node_addr = ptr_data_head
        visited = set()
        while node_addr != 0 and node_addr not in visited:
            visited.add(node_addr)

            try:
                # 链表节点: [下一节点, ?, 数据块元数据指针]
                next_node = read_ptr(pm, node_addr)
                meta_ptr = read_ptr(pm, node_addr + 8)

                if meta_ptr != 0:
                    # 数据块元数据
                    period_type = read_byte(pm, meta_ptr + 0x14)
                    data_count = read_int(pm, meta_ptr + 0x18)
                    data_buffer = read_ptr(pm, meta_ptr + 0x1c)

                    print(f"  节点 0x{node_addr:08X}: 周期={period_type}, 数量={data_count}, 缓冲区=0x{data_buffer:08X}")

                    if data_buffer != 0 and data_count > 0:
                        # 读取K线数据
                        records = readK线Data(pm, data_buffer, data_count, period_type)
                        all_records.extend(records)

                node_addr = next_node
            except:
                break

    return all_records

def readK线Data(pm, buffer_addr, count, period_type):
    """读取K线数据缓冲区"""
    records = []
    stride = 41

    try:
        # 读取缓冲区
        size = count * stride
        data = pm.read_bytes(buffer_addr, min(size, 0x100000))

        for i in range(0, len(data) - stride, stride):
            excel_time = struct.unpack('<d', data[i:i+8])[0]
            if excel_time < EXCEL_BASE or excel_time > 50000:
                continue

            dt = excel_to_beijing(excel_time)
            if dt is None:
                continue

            open_p = struct.unpack('<f', data[i+8:i+12])[0]
            high_p = struct.unpack('<f', data[i+12:i+16])[0]
            low_p = struct.unpack('<f', data[i+16:i+20])[0]
            close_p = struct.unpack('<f', data[i+20:i+24])[0]
            volume = struct.unpack('<f', data[i+24:i+28])[0]

            if open_p <= 0 or close_p <= 0:
                continue

            records.append({
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(open_p, 2),
                'high': round(high_p, 2),
                'low': round(low_p, 2),
                'close': round(close_p, 2),
                'volume': int(volume) if volume > 0 else 0,
                'period': period_type,
            })
    except Exception as e:
        print(f"读取缓冲区失败: {e}")

    return records

def main():
    if not HAS_PYMEM:
        print("需要 pymem 库")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 枚举内存区域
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
    PAGE_EXECUTE_READWRITE = 0x40

    kernel32 = ctypes.windll.kernel32
    process_handle = pm.process_handle

    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    regions = []

    while True:
        result = kernel32.VirtualQueryEx(process_handle, address, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result <= 0:
            break

        if mbi.State == MEM_COMMIT and (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)):
            if mbi.RegionSize <= 0x2000000:  # 最大32MB
                regions.append((mbi.BaseAddress, mbi.RegionSize))

        address = mbi.BaseAddress + mbi.RegionSize
        if address >= 0x7FFF0000:
            break

    print(f"找到 {len(regions)} 个可读写内存区域")

    # 扫描品种对象
    品种列表 = scan品种对象(pm, regions)

    # 扫描K线数据
    records = scanK线数据(pm, 品种列表)

    # 按周期类型分组
    by_period = {}
    for r in records:
        p = r['period']
        if p not in by_period:
            by_period[p] = []
        by_period[p].append(r)

    print(f"\n=== 扫描结果 ===")
    for period, recs in sorted(by_period.items()):
        print(f"\n周期 {period}: {len(recs)} 条记录")
        if recs:
            recs.sort(key=lambda x: x['datetime'])
            print(f"时间范围: {recs[0]['datetime']} ~ {recs[-1]['datetime']}")

            # 显示04/30 20:xx的数据
            print("\n04/30 20:26-20:35 数据:")
            for r in recs:
                if '2026-04-30 20:' in r['datetime']:
                    m = int(r['datetime'].split(':')[1])
                    if 26 <= m <= 35:
                        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

    pm.close_process()

if __name__ == "__main__":
    main()