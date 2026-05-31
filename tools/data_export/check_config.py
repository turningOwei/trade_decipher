#!/usr/bin/env python3
"""
检查内存中的关键配置参数 DAT_00b3e378
"""

import struct

try:
    import pymem
except ImportError:
    exit(1)

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 检查DAT_00b3e378
DAT_00b3e378_addr = 0x00b3e378
try:
    value = struct.unpack('<I', pm.read_bytes(DAT_00b3e378_addr, 4))[0]
    print(f"DAT_00b3e378 @ 0x{DAT_00b3e378_addr:08X} = 0x{value:08X} ({value})")
except Exception as e:
    print(f"读取DAT_00b3e378失败: {e}")

# 检查DAT_00c90b34主对象
DAT_00c90b34_addr = 0x00c90b34
try:
    main_obj = struct.unpack('<I', pm.read_bytes(DAT_00c90b34_addr, 4))[0]
    print(f"DAT_00c90b34 @ 0x{DAT_00c90b34_addr:08X} = 0x{main_obj:08X}")
except Exception as e:
    print(f"读取DAT_00c90b34失败: {e}")

# 检查相关配置内存区域
print("\n检查周边内存:")
for offset in range(-16, 20, 4):
    addr = DAT_00b3e378_addr + offset
    try:
        val = struct.unpack('<I', pm.read_bytes(addr, 4))[0]
        print(f"  0x{addr:08X}: 0x{val:08X} ({val})")
    except:
        pass

pm.close_process()
print("\n完成!")