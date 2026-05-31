#!/usr/bin/env python3
"""
综合扫描：检查品种对象的所有相关偏移
寻找1分钟K线数据的完整存储位置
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

def read_double(pm, addr):
    return struct.unpack('<d', pm.read_bytes(addr, 8))[0]

def read_float(pm, addr):
    return struct.unpack('<f', pm.read_bytes(addr, 4))[0]

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

# 综合检查每个品种
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    print(f"\n{'='*60}")
    print(f"品种[{i}] @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 1. 实时行情 (+0xa8区域)
    print("\n【实时行情字段】")
    realtime_fields = {
        0xa8: 'open/price',
        0x9c: 'low',
        0xa0: 'high',
        0xa4: 'close?',
        0xdc: 'volume',
        0xe0: 'turnover',
    }

    for offset, name in realtime_fields.items():
        try:
            val = read_float(pm, variety + offset)
            print(f"  +0x{offset:03X} ({name}): {val:.2f}")
        except:
            pass

    # 2. 时间相关字段
    print("\n【时间相关字段】")
    time_offsets = [0x14c, 0x148, 0x150, 0x40]
    for offset in time_offsets:
        try:
            val = read_int(pm, variety + offset)
            # 尝试解析为Excel datetime
            excel = val / 86400.0 + EXCEL_BASE if val > 10000 else val
            dt = excel_to_beijing(excel) if val > 10000 else None
            if dt:
                print(f"  +0x{offset:03X}: {val} → {dt}")
            else:
                print(f"  +0x{offset:03X}: {val}")
        except:
            pass

    # 3. K线管理器 (+0x1fc)
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc != 0:
        print(f"\n【K线管理器】+0x1FC → 0x{ptr_1fc:08X}")

        # 扫描管理器对象
        for mgr_offset in [0x8, 0xc, 0x10, 0x14, 0x18, 0x20]:
            try:
                val = read_ptr(pm, ptr_1fc + mgr_offset)
                print(f"  +0x{mgr_offset:02X}: 0x{val:08X}")
            except:
                pass

        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 != 0:
            print(f"\n【iVar1对象】+0x{iVar1:08X}")

            # 检查链表头
            head = read_ptr(pm, iVar1 + 0xc)
            if head != 0:
                print(f"  链表头: 0x{head:08X}")

                # 遍历链表
                visited = set()
                node = head
                period_buffers = {}

                while node != 0 and node not in visited and len(visited) < 100:
                    visited.add(node)
                    next_node = read_ptr(pm, node)
                    meta = read_ptr(pm, node + 8)

                    if meta != 0:
                        period = pm.read_bytes(meta + 0x14, 1)[0]
                        count = read_int(pm, meta + 0x18)
                        buffer = read_ptr(pm, meta + 0x24)

                        if buffer != 0 and buffer < 0x7fffffff:
                            # 检查缓冲区数据日期
                            try:
                                first_excel = read_double(pm, buffer)
                                if first_excel > EXCEL_BASE and first_excel < 50000:
                                    dt = excel_to_beijing(first_excel)
                                    if dt:
                                        period_buffers[period] = {
                                            'buffer': buffer,
                                            'count': count,
                                            'date': dt.strftime('%Y-%m-%d'),
                                            'first_time': dt.strftime('%H:%M:%S'),
                                        }
                            except:
                                period_buffers[period] = {'buffer': buffer, 'count': count}

                    node = next_node

                print(f"\n  【缓冲区汇总】")
                for period, info in sorted(period_buffers.items()):
                    period_name = {0: '其他', 1: '1分钟', 2: '5分钟', 5: '日K'}.get(period, f'P{period}')
                    print(f"    period={period} ({period_name}): buffer=0x{info['buffer']:08X}")
                    if 'date' in info:
                        print(f"      首条数据: {info['date']} {info['first_time']}, count={info['count']}")

    # 4. 检查其他可能有K线数据的偏移
    print(f"\n【扫描品种对象所有数据偏移】")
    data_offsets = []

    for offset in range(0, 0x500, 4):
        try:
            ptr = read_ptr(pm, variety + offset)
            if ptr != 0 and ptr < 0x7fffffff and ptr != variety:
                # 检查是否是数据缓冲区
                try:
                    first_8_bytes = pm.read_bytes(ptr, 8)
                    excel = struct.unpack('<d', first_8_bytes)[0]

                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt and dt.hour >= 9 and dt.hour <= 15:
                            # 可能是K线数据
                            o = read_float(pm, ptr + 8)
                            c = read_float(pm, ptr + 20)
                            if o > 0 and c > 0 and o < 10000:
                                data_offsets.append({
                                    'offset': offset,
                                    'buffer': ptr,
                                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                    'open': o,
                                    'close': c,
                                })
                except:
                    pass
        except:
            pass

    if data_offsets:
        print(f"  发现 {len(data_offsets)} 个可能的K线缓冲区:")
        for d in data_offsets[:20]:
            print(f"    +0x{d['offset']:03X} → 0x{d['buffer']:08X}: {d['datetime']} O={d['open']:.2f} C={d['close']:.2f}")

pm.close_process()
print("\n完成!")