#!/usr/bin/env python3
"""
枚举进程内存区域并扫描数据
"""

import struct
from pathlib import Path

try:
    import pymem
    import pymem.process
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

def enum_and_scan():
    """枚举内存区域并扫描"""
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 枚举所有内存区域
    print("\n枚举内存区域...")

    # 使用 pymem 的内存枚举
    try:
        # 获取进程句柄
        process_handle = pm.process_handle

        # 手动枚举内存区域
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32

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

        address = 0
        mbi = MEMORY_BASIC_INFORMATION()
        regions = []

        while kernel32.VirtualQueryEx(process_handle, address, ctypes.byref(mbi), ctypes.sizeof(mbi)) > 0:
            region_size = mbi.RegionSize
            base = mbi.BaseAddress
            state = mbi.State
            protect = mbi.Protect

            # 只关注已提交、可读写的内存
            if state == MEM_COMMIT and (protect & PAGE_READWRITE or protect & PAGE_EXECUTE_READWRITE):
                # 排除太大的区域
                if region_size <= 0x1000000:  # 最大16MB
                    regions.append((base, region_size, protect))

            address = base + region_size
            if address >= 0x7FFF0000:  # 用户空间结束
                break

        print(f"找到 {len(regions)} 个可读写内存区域")

        # 扫描每个区域
        ac_marker = bytes.fromhex('ac7be640')
        ad_marker = bytes.fromhex('ad7be640')

        raw_records = []
        processed_records = []

        for base, size, protect in regions[:50]:  # 只扫描前50个区域
            try:
                data = pm.read_bytes(base, size)

                # 检查是否包含AC/AD标记
                has_ac = ac_marker in data
                has_ad = ad_marker in data

                # 扫描41字节格式 (Excel datetime)
                stride = 41
                for i in range(0, len(data) - stride, stride):
                    excel_time = struct.unpack('<d', data[i:i+8])[0]
                    if 45000 < excel_time < 47000:
                        open_p = struct.unpack('<f', data[i+8:i+12])[0]
                        if open_p > 0 and open_p < 100000:
                            processed_records.append({
                                'addr': base + i,
                                'excel': excel_time,
                                'open': open_p,
                            })

                # 扫描45字节格式 (AC/AD标记)
                for i in range(len(data) - 45):
                    marker = data[i+4:i+8]
                    if marker == ac_marker or marker == ad_marker:
                        counter = struct.unpack('<I', data[i:i+4])[0]
                        open_p = struct.unpack('<f', data[i+8:i+12])[0]
                        if open_p > 0 and open_p < 100000:
                            step = round(counter / 95443718)
                            raw_records.append({
                                'addr': base + i,
                                'counter': counter,
                                'step': step,
                                'open': open_p,
                                'marker': marker.hex(),
                            })

            except Exception as e:
                continue

        print(f"\n找到处理后41字节记录: {len(processed_records)} 条")
        print(f"找到原始45字节记录: {len(raw_records)} 条")

        if processed_records:
            print("\n处理后数据示例:")
            for r in processed_records[:5]:
                print(f"  0x{r['addr']:08X}: excel={r['excel']:.6f}, open={r['open']:.2f}")

        if raw_records:
            print("\n原始45字节数据示例:")
            for r in raw_records[:10]:
                # 计算时间
                if r['step'] < 120:
                    mins = 570 + r['step']
                else:
                    mins = 780 + (r['step'] - 120)
                h = mins // 60
                m = mins % 60
                time_str = f"{h:02d}:{m:02d}"
                print(f"  0x{r['addr']:08X}: counter={r['counter']}, step={r['step']}, time={time_str}, open={r['open']:.2f}")

    except Exception as e:
        print(f"枚举失败: {e}")

    pm.close_process()

if __name__ == "__main__":
    enum_and_scan()