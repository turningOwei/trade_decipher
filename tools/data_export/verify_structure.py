#!/usr/bin/env python3
"""
从反编译源码理解，直接读取运行时的VTable和关键指针
验证数据结构是否正确
"""

import struct

try:
    import pymem
except ImportError:
    exit(1)

def read_ptr(pm, addr):
    return struct.unpack('<I', pm.read_bytes(addr, 4))[0]

def read_int(pm, addr):
    return struct.unpack('<i', pm.read_bytes(addr, 4))[0]

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 1. 验证 DAT_00c90b34 主对象
dat_addr = 0x00c90b34
main_obj = read_ptr(pm, dat_addr)
print(f"\n[1] DAT_00c90b34 = 0x{main_obj:08X}")

# 2. 验证 K线处理对象 (+0x33D0)
kline_obj = read_ptr(pm, main_obj + 0x33d0)
print(f"\n[2] main_obj+0x33D0 = 0x{kline_obj:08X}")

# 3. 验证 VTable
vtable = read_ptr(pm, kline_obj)
print(f"\n[3] VTable = 0x{vtable:08X}")

# 4. 读取VTable的所有slot
print(f"\n[4] VTable slots:")
vtable_slots = {}
for offset in [0x88, 0x98, 0xa8, 0xb0, 0xb8, 0xe8]:
    try:
        slot = read_ptr(pm, vtable + offset)
        vtable_slots[offset] = slot
        print(f"  +0x{offset:03X}: 0x{slot:08X}")
    except:
        pass

# 5. 验证品种列表 (+0x94)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)
print(f"\n[5] 品种数量: {variety_count}")
print(f"[5] 品种列表: 0x{variety_list:08X}")

# 6. 对每个品种验证数据结构
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    if variety == 0:
        continue

    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore')

    print(f"\n{'='*50}")
    print(f"[6] 品种[{i}] '{name}' @ 0x{variety:08X}")
    print(f"{'='*50}")

    # 验证 +0x1FC K线管理器
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    print(f"  +0x1FC = 0x{ptr_1fc:08X}")

    if ptr_1fc != 0:
        # 验证 iVar1 (ptr_1fc + 8)
        iVar1 = read_ptr(pm, ptr_1fc + 8)
        print(f"    ptr_1fc+0x8 (iVar1) = 0x{iVar1:08X}")

        if iVar1 != 0:
            # 验证链表头 (iVar1 + 0xC)
            head = read_ptr(pm, iVar1 + 0xc)
            print(f"      iVar1+0xC (head) = 0x{head:08X}")

            # 验证 iVar1 的其他字段
            for offset in [0x0, 0x4, 0x10, 0x14]:
                try:
                    val = read_ptr(pm, iVar1 + offset)
                    print(f"      iVar1+0x{offset:02X} = 0x{val:08X}")
                except:
                    pass

            # 遍历第一个节点，验证结构
            if head != 0:
                print(f"      第一个节点:")
                next_node = read_ptr(pm, head)
                meta = read_ptr(pm, head + 8)
                print(f"        node+0 = 0x{next_node:08X} (next)")
                print(f"        node+8 = 0x{meta:08X} (meta)")

                if meta != 0:
                    # 验证 meta 结构（对应 FUN_00514500）
                    print(f"        meta结构:")
                    for offset in [0x14, 0x18, 0x24]:
                        try:
                            val = read_int(pm, meta + offset) if offset == 0x18 else read_ptr(pm, meta + offset)
                            if offset == 0x14:
                                val = pm.read_bytes(meta + offset, 1)[0]
                            print(f"          meta+0x{offset:02X} = {val}")
                        except:
                            pass

                    # 验证缓冲区（meta+0x24）
                    buffer = read_ptr(pm, meta + 0x24)
                    if buffer != 0 and buffer < 0x7fffffff:
                        print(f"        缓冲区 @ 0x{buffer:08X}")

                        # 读取第一条数据验证
                        stride = 41
                        try:
                            data = pm.read_bytes(buffer, stride)
                            excel = struct.unpack('<d', data[0:8])[0]
                            o = struct.unpack('<f', data[8:12])[0]
                            c = struct.unpack('<f', data[20:24])[0]

                            from datetime import datetime, timedelta, timezone
                            EXCEL_BASE = 25569
                            unix_utc = (excel - EXCEL_BASE) * 86400 - 28800
                            try:
                                dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
                                dt = dt_utc + timedelta(hours=8)
                                print(f"          首条数据: {dt.strftime('%Y-%m-%d %H:%M:%S')} O={o:.2f} C={c:.2f}")
                            except:
                                print(f"          首条数据: excel={excel:.6f} O={o:.2f} C={c:.2f}")
                        except:
                            print(f"          缓冲区读取失败")

pm.close_process()
print("\n完成!")