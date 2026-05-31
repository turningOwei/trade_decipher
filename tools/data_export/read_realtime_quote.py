#!/usr/bin/env python3
"""
从品种对象的实时行情字段读取数据
偏移: +0xa8=open, +0x9c=low, +0xa0=high, +0xdc=volume, +0xe0=turnover
这些是当前实时报价，不是历史K线
"""

import struct
from datetime import datetime, timezone, timedelta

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

def read_float(pm, addr):
    return struct.unpack('<f', pm.read_bytes(addr, 4))[0]

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 主对象
dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
print(f"主对象: 0x{main_obj:08X}")

variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)
print(f"品种数量: {variety_count}")

print(f"\n{'='*60}")
print("实时行情数据 (品种对象偏移)")
print("="*60)

# 实时行情偏移 (来自 FUN_005b4640 分析)
QUOTE_OFFSETS = {
    'open': 0xa8,      # 开盘价
    'low': 0x9c,       # 最低价
    'high': 0xa0,      # 最高价
    'close': 0xa4,     # 收盘价(推测)
    'volume': 0xdc,    # 成交量
    'turnover': 0xe0,  # 成交额
    'time': 0x14c,     # 时间戳阈值?
}

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    print(f"\n品种[{i}] @ 0x{variety:08X}")

    # 读取实时行情
    try:
        open_price = read_float(pm, variety + QUOTE_OFFSETS['open'])
        low_price = read_float(pm, variety + QUOTE_OFFSETS['low'])
        high_price = read_float(pm, variety + QUOTE_OFFSETS['high'])
        close_price = read_float(pm, variety + QUOTE_OFFSETS['close'])
        volume = read_float(pm, variety + QUOTE_OFFSETS['volume'])
        turnover = read_float(pm, variety + QUOTE_OFFSETS['turnover'])

        print(f"  实时行情:")
        print(f"    Open:  {open_price:.2f} (+0x{QUOTE_OFFSETS['open']:03X})")
        print(f"    High:  {high_price:.2f} (+0x{QUOTE_OFFSETS['high']:03X})")
        print(f"    Low:   {low_price:.2f} (+0x{QUOTE_OFFSETS['low']:03X})")
        print(f"    Close: {close_price:.2f} (+0x{QUOTE_OFFSETS['close']:03X})")
        print(f"    Volume: {volume:.0f} (+0x{QUOTE_OFFSETS['volume']:03X})")
        print(f"    Turnover: {turnover:.2f} (+0x{QUOTE_OFFSETS['turnover']:03X})")

        # 检查 +0x58 (可能存储品种代码)
        code_offset = 0x58
        try:
            code_bytes = pm.read_bytes(variety + code_offset, 8)
            code = code_bytes.decode('gbk', errors='ignore').rstrip('\x00')
            print(f"    Code: '{code}' (+0x{code_offset:02X})")
        except:
            pass

        # 检查 +0x14c 时间阈值
        try:
            threshold = read_int(pm, variety + QUOTE_OFFSETS['time'])
            print(f"    Threshold: {threshold} (+0x{QUOTE_OFFSETS['time']:03X})")
        except:
            pass

    except Exception as e:
        print(f"  读取失败: {e}")

    # 同时检查历史K线链表
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc != 0:
        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 != 0:
            head = read_ptr(pm, iVar1 + 0xc)
            print(f"\n  K线链表: 0x{ptr_1fc:08X} → iVar1:0x{iVar1:08X} → head:0x{head:08X}")

            # 遍历链表看period分布
            visited = set()
            node = head
            periods = {}
            while node != 0 and node not in visited and len(visited) < 50:
                visited.add(node)
                next_node = read_ptr(pm, node)
                meta = read_ptr(pm, node + 8)

                if meta != 0:
                    period = pm.read_bytes(meta + 0x14, 1)[0]
                    count = read_int(pm, meta + 0x18)
                    buffer = read_ptr(pm, meta + 0x24)
                    periods[period] = (count, buffer)

                node = next_node

            print(f"  Period分布: {dict(sorted(periods.items()))}")

pm.close_process()
print("\n完成!")