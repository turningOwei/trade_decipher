#!/usr/bin/env python3
"""
直接读取品种对象的所有字段
找到品种名称和正确的数据缓冲区位置
"""

import struct
from datetime import datetime, timezone, timedelta

try:
    import pymem
except ImportError:
    exit(1)

def read_ptr(pm, addr):
    return struct.unpack('<I', pm.read_bytes(addr, 4))[0]

def read_int(pm, addr):
    return struct.unpack('<i', pm.read_bytes(addr, 4))[0]

def read_bytes(pm, addr, size):
    return pm.read_bytes(addr, size)

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 主对象
dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"主对象: 0x{main_obj:08X}")
print(f"品种数量: {variety_count}")
print(f"品种列表: 0x{variety_list:08X}")

# 详细检查每个品种对象
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    print(f"\n{'='*60}")
    print(f"品种[{i}] @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 找品种名称 - 扫描所有字符串偏移
    name_found = None
    for offset in range(0, 0x100, 4):
        try:
            ptr = read_ptr(pm, variety + offset)
            if ptr != 0 and ptr < 0x7fffffff:
                # 检查是否是字符串指针
                try:
                    data = read_bytes(pm, ptr, 20)
                    # 尝试解码为GBK字符串
                    s = data.decode('gbk', errors='ignore').rstrip('\x00')
                    if len(s) >= 4 and s.isalnum():
                        name_found = (offset, ptr, s)
                        print(f"  +0x{offset:02X} → 0x{ptr:08X}: '{s}'")
                except:
                    pass

            # 也检查直接存储的字符串
            try:
                data = read_bytes(pm, variety + offset, 8)
                s = data.decode('gbk', errors='ignore').rstrip('\x00')
                if len(s) >= 4 and s.isalnum():
                    print(f"  +0x{offset:02X} (直接): '{s}'")
            except:
                pass
        except:
            pass

    # 检查品种对象的头部区域（名称可能直接存储）
    try:
        header = read_bytes(pm, variety, 0x60)
        print(f"\n  头部字节 (0x00-0x60):")
        for offset in range(0, 0x60, 8):
            chunk = header[offset:offset+8]
            # 显示hex和尝试解码
            hex_str = ' '.join(f'{b:02x}' for b in chunk[:8])
            try:
                text = chunk.decode('gbk', errors='ignore').rstrip('\x00')
                if text and len(text) >= 2:
                    print(f"    +0x{offset:02X}: {hex_str} → '{text}'")
                else:
                    print(f"    +0x{offset:02X}: {hex_str}")
            except:
                print(f"    +0x{offset:02X}: {hex_str}")
    except:
        pass

    # 检查0x58区域（品种代码）
    try:
        code_area = read_bytes(pm, variety + 0x58, 32)
        print(f"\n  +0x58区域:")
        hex_str = ' '.join(f'{b:02x}' for b in code_area[:16])
        print(f"    Hex: {hex_str}")
        try:
            text = code_area.decode('gbk', errors='ignore')
            print(f"    Text: '{text}'")
        except:
            pass
    except:
        pass

pm.close_process()
print("\n完成!")