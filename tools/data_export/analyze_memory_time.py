#!/usr/bin/env python3
"""
从内存获取数据并分析时间字段
根据源码逻辑正确解析
"""

import struct
from datetime import datetime, timedelta, timezone

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

def analyze_raw_data():
    """从内存获取原始数据进行分析"""
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 搜索AC/AD标记（原始45字节格式）
    print("\n=== 搜索原始45字节数据 (AC/AD标记) ===")

    regions_to_scan = [
        (0x06210000, 0x200000),
        (0x07E00000, 0x200000),
        (0x06240000, 0x100000),
        (0x063D0000, 0x100000),
    ]

    raw_records = []

    for base_addr, size in regions_to_scan:
        try:
            data = pm.read_bytes(base_addr, size)
            print(f"扫描 0x{base_addr:08X} ({size} 字节)")

            # 搜索 AC 7B E6 40 或 AD 7B E6 40
            ac_marker = bytes.fromhex('ac7be640')
            ad_marker = bytes.fromhex('ad7be640')

            for i in range(len(data) - 45):
                if data[i+4:i+8] == ac_marker or data[i+4:i+8] == ad_marker:
                    # 找到原始记录
                    record = data[i:i+45]
                    marker = data[i+4:i+8].hex()

                    # 解析counter（偏移0）
                    counter = struct.unpack('<I', record[0:4])[0]

                    # 计算时间
                    step = round(counter / 95443718)
                    if step < 120:
                        mins = 570 + step
                    else:
                        mins = 780 + (step - 120)
                    h = mins // 60
                    m = mins % 60
                    time_str = f"{h:02d}:{m:02d}"

                    # 解析价格（偏移8-23）
                    open_p = struct.unpack('<f', record[8:12])[0]
                    high_p = struct.unpack('<f', record[12:16])[0]
                    low_p = struct.unpack('<f', record[16:20])[0]
                    close_p = struct.unpack('<f', record[20:24])[0]
                    volume = struct.unpack('<f', record[24:28])[0]

                    if open_p > 0 and close_p > 0 and open_p < 100000:
                        raw_records.append({
                            'addr': base_addr + i,
                            'marker': marker,
                            'counter': counter,
                            'step': step,
                            'time': time_str,
                            'open': open_p,
                            'high': high_p,
                            'low': low_p,
                            'close': close_p,
                            'volume': volume,
                        })

        except Exception as e:
            print(f"读取失败: {e}")

    print(f"\n找到原始记录: {len(raw_records)} 条")

    if raw_records:
        print("\n原始45字节数据示例 (前10条):")
        print("地址       标记  counter   step  时间   open   high   low    close  volume")
        print("-" * 90)
        for r in raw_records[:10]:
            print(f"0x{r['addr']:08X} {r['marker']} {r['counter']:10d} {r['step']:4d} {r['time']} "
                  f"{r['open']:.2f} {r['high']:.2f} {r['low']:.2f} {r['close']:.2f} {r['volume']:.0f}")

    # 分析处理后的41字节数据
    print("\n=== 分析处理后41字节数据 ===")

    # 从已知区域读取处理后数据
    processed_regions = [
        (0x0621BFD0, 0x1000),
        (0x06770000, 0x10000),
    ]

    processed_records = []

    for base_addr, size in processed_regions:
        try:
            data = pm.read_bytes(base_addr, size)
            print(f"读取 0x{base_addr:08X} ({size} 字节)")

            # 以41字节步长扫描
            stride = 41
            for i in range(0, len(data) - stride, stride):
                record = data[i:i+stride]

                # 检查是否是有效记录
                excel_time = struct.unpack('<d', record[0:8])[0]
                if excel_time < 45000 or excel_time > 47000:
                    continue

                open_p = struct.unpack('<f', record[8:12])[0]
                if open_p <= 0 or open_p > 100000:
                    continue

                high_p = struct.unpack('<f', record[12:16])[0]
                low_p = struct.unpack('<f', record[16:20])[0]
                close_p = struct.unpack('<f', record[20:24])[0]

                if high_p < low_p:
                    continue

                # 当前时间解析方式
                unix_utc = (excel_time - 25569) * 86400
                try:
                    dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
                    dt_beijing = dt_utc + timedelta(hours=8)
                    time_current = dt_beijing.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    time_current = "无效"

                processed_records.append({
                    'addr': base_addr + i,
                    'excel': excel_time,
                    'time_current': time_current,
                    'open': open_p,
                    'high': high_p,
                    'low': low_p,
                    'close': close_p,
                    'raw_hex': record.hex()[:60],
                })

        except Exception as e:
            print(f"读取失败: {e}")

    print(f"\n找到处理后记录: {len(processed_records)} 条")

    if processed_records:
        print("\n处理后41字节数据示例 (前10条):")
        print("地址       Excel值      当前解析时间         open   high   low    close")
        print("-" * 80)
        for r in processed_records[:10]:
            print(f"0x{r['addr']:08X} {r['excel']:.6f}  {r['time_current']}  "
                  f"{r['open']:.2f} {r['high']:.2f} {r['low']:.2f} {r['close']:.2f}")

    # 分析源码中的时间转换公式
    print("\n=== 源码时间转换分析 ===")
    print("源码行21198-21199:")
    print("  dVar16 = ((double)(puVar15[-2] + 0x7080) + lookup) / 86400 + 25569")
    print()
    print("其中:")
    print("  puVar15 = (undefined4 *)(iVar8 + 8)  // 指向源数据偏移8")
    print("  puVar15[-2] = 源数据偏移0的值 (counter?)")
    print("  0x7080 = 28800 (UTC+8偏移秒数)")
    print()
    print("如果源偏移0是counter，那么:")
    print("  excel = (counter + 28800) / 86400 + 25569")
    print("  这意味着counter是unix时间戳？")
    print()
    print("但memory_scan_guide说counter是步长计数器:")
    print("  step = counter / 95443718")
    print("  时间 = 09:30 + step分钟")
    print()

    # 验证：如果处理后数据的Excel值来自counter
    if processed_records and raw_records:
        print("=== 对比分析 ===")
        print("处理后Excel值 vs 原始counter值:")
        # 尝试找到对应关系
        for pr in processed_records[:5]:
            excel_val = pr['excel']
            # 反推counter
            inferred_counter_raw = (excel_val - 25569) * 86400 - 28800
            print(f"处理后Excel: {excel_val:.6f}")
            print(f"  反推原始值: {inferred_counter_raw:.0f}")
            print(f"  当前解析时间: {pr['time_current']}")
            print()

    pm.close_process()

if __name__ == "__main__":
    analyze_raw_data()