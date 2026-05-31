#!/usr/bin/env python3
"""
扫描原始45字节数据格式 (AC/AD标记)
根据memory_scan_guide.md的时间计算公式

原始记录结构:
- 偏移0: counter (步长 × 95443718)
- 偏移4: 标记 (AC 7B E6 40 或 AD 7B E6 40)
- 偏移8-43: OHLCV数据

时间计算:
step = counter / 95443718
if step < 120: 时间 = 09:30 + step分钟 (上午)
else: 时间 = 13:00 + (step-120)分钟 (下午，跳过午休)
"""

import struct
import csv
from pathlib import Path
from datetime import datetime

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

def counter_to_time(counter):
    """根据counter计算A股交易时间"""
    step = round(counter / 95443718)
    if step < 120:
        # 上午 09:30 ~ 11:29
        mins = 570 + step  # 09:30 = 570分钟
    else:
        # 下午 13:00 ~ 14:59 (跳过午休)
        mins = 780 + (step - 120)  # 13:00 = 780分钟
    h = mins // 60
    m = mins % 60
    return f"{h:02d}:{m:02d}", step

def scan_raw_45byte():
    """扫描原始45字节格式数据"""
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # AC/AD标记
    ac_marker = bytes.fromhex('ac7be640')
    ad_marker = bytes.fromhex('ad7be640')

    # 扫描更大的内存区域
    all_records = []

    # 尝试多个可能的内存区域
    regions = [
        (0x06000000, 0x1000000),  # 16MB
        (0x07000000, 0x1000000),
        (0x07E00000, 0x200000),
    ]

    for base_addr, size in regions:
        try:
            print(f"扫描 0x{base_addr:08X} ({size//1024//1024}MB)...")
            data = pm.read_bytes(base_addr, size)

            for i in range(len(data) - 45):
                marker = data[i+4:i+8]
                if marker == ac_marker or marker == ad_marker:
                    # 找到原始记录
                    record = data[i:i+45]

                    # 解析counter
                    counter = struct.unpack('<I', record[0:4])[0]

                    # 计算时间
                    time_str, step = counter_to_time(counter)

                    # 解析价格
                    open_p = struct.unpack('<f', record[8:12])[0]
                    high_p = struct.unpack('<f', record[12:16])[0]
                    low_p = struct.unpack('<f', record[16:20])[0]
                    close_p = struct.unpack('<f', record[20:24])[0]
                    volume = struct.unpack('<f', record[24:28])[0]
                    turnover = struct.unpack('<f', record[28:32])[0]

                    # 验证价格合理
                    if open_p > 0 and close_p > 0 and open_p < 100000:
                        if high_p >= low_p:
                            all_records.append({
                                'addr': base_addr + i,
                                'marker': marker.hex(),
                                'counter': counter,
                                'step': step,
                                'time': time_str,
                                'open': round(open_p, 2),
                                'high': round(high_p, 2),
                                'low': round(low_p, 2),
                                'close': round(close_p, 2),
                                'volume': int(volume) if volume > 0 else 0,
                                'turnover': turnover,
                            })

        except Exception as e:
            print(f"读取失败: {e}")

    pm.close_process()

    print(f"\n找到原始记录: {len(all_records)} 条")

    if all_records:
        # 按时间排序
        all_records.sort(key=lambda x: x['step'])

        # 显示示例
        print("\n原始45字节数据示例 (前20条):")
        print("地址       标记    counter    step  时间   open   high   low    close  volume")
        print("-" * 90)
        for r in all_records[:20]:
            print(f"0x{r['addr']:08X} {r['marker']} {r['counter']:10d} {r['step']:4d} {r['time']} "
                  f"{r['open']:.2f} {r['high']:.2f} {r['low']:.2f} {r['close']:.2f} {r['volume']}")

        # 导出
        output_path = Path("e:/vsCodeWorkspace/trade_decipher/export")
        csv_file = output_path / "isky_raw_45byte.csv"

        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['time', 'open', 'high', 'low', 'close', 'volume', 'step', 'counter', 'marker', 'addr']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in all_records:
                writer.writerow(r)

        print(f"\n导出: {csv_file}")

        # 时间分布
        steps = [r['step'] for r in all_records]
        print(f"\nStep范围: {min(steps)} ~ {max(steps)}")

        times = [r['time'] for r in all_records]
        print(f"时间范围: {min(times)} ~ {max(times)}")

    else:
        print("未找到原始45字节数据")
        print("可能原因:")
        print("1. 内存区域不正确")
        print("2. 数据已被处理转换")
        print("3. 需要在交易时间运行程序")

if __name__ == "__main__":
    scan_raw_45byte()