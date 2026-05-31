#!/usr/bin/env python3
"""
基于源码分析的最终蜡烛图数据导出

源码 FUN_00594fc0 分析结论:
41字节结构:
- 偏移0-7: datetime (double, Excel格式)
- 偏移8-11: open (float)
- 偏移12-15: high (float)
- 偏移16-19: low (float)
- 偏移20-23: close (float)
- 偏移24-27: volume (float) ← 关键修正！
- 偏移28-39: 其他数据 (不作为volume)
- 偏移40: flag (byte)
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timezone, timedelta

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
SECONDS_PER_DAY = 86400
BEIJING_OFFSET = 28800  # UTC+8 秒数

def excel_to_beijing(excel_days: float) -> datetime:
    """
    正确转换Excel时间为北京时间

    源码公式: excel = (unix_utc + 28800) / 86400 + 25569
    反推: unix_utc = (excel - 25569) * 86400 - 28800

    正确流程:
    1. 从excel反推unix_utc (减去28800)
    2. unix_utc转为UTC时间
    3. UTC时间加8小时得到北京时间
    """
    # 反推unix UTC时间戳
    unix_utc = (excel_days - EXCEL_BASE) * SECONDS_PER_DAY - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        dt_beijing = dt_utc + timedelta(hours=8)
        return dt_beijing.replace(tzinfo=None)
    except:
        return None

def parse_record_corrected(data: bytes) -> dict:
    """正确解析41字节记录"""
    if len(data) < 41:
        return None

    try:
        # datetime (偏移0-7, double)
        excel_time = struct.unpack('<d', data[0:8])[0]
        if excel_time < EXCEL_BASE or excel_time > 100000:
            return None

        dt = excel_to_beijing(excel_time)
        if dt is None:
            return None

        # 价格字段 (偏移8-23, 4个float)
        open_p = struct.unpack('<f', data[8:12])[0]
        high_p = struct.unpack('<f', data[12:16])[0]
        low_p = struct.unpack('<f', data[16:20])[0]
        close_p = struct.unpack('<f', data[20:24])[0]

        # 价格合理性检查
        if open_p <= 0 or close_p <= 0 or open_p > 100000:
            return None
        if high_p < low_p or high_p <= 0:
            return None

        # volume (偏移24-27, float) ← 关键修正！
        volume_float = struct.unpack('<f', data[24:28])[0]

        # volume合理性检查
        # 成交量应该是正数且在合理范围内 (1 ~ 100万手)
        if volume_float <= 0 or volume_float > 1000000:
            volume = 0
        else:
            volume = int(volume_float)

        # flag (偏移40)
        flag = data[40]

        return {
            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
            'open': round(open_p, 2),
            'high': round(high_p, 2),
            'low': round(low_p, 2),
            'close': round(close_p, 2),
            'volume': volume,
            'flag': flag,
        }
    except:
        return None

def export_corrected():
    """导出修正后的数据"""
    if not HAS_PYMEM:
        print("需要 pymem 库")
        return

    print("=== 基于源码分析的蜡烛图数据导出 ===")
    print("字段映射:")
    print("  偏移0-7:  datetime (double)")
    print("  偏移8-11: open (float)")
    print("  偏移12-15: high (float)")
    print("  偏移16-19: low (float)")
    print("  偏移20-23: close (float)")
    print("  偏移24-27: volume (float) ← 修正位置")
    print("  偏移40: flag (byte)")
    print()

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 扫描内存区域
    all_records = []
    stride = 41

    regions = [
        (0x0621BFD0, 0x100000),
        (0x084C8000, 0x100000),
    ]

    for base_addr, size in regions:
        try:
            data = pm.read_bytes(base_addr, size)
            print(f"扫描 0x{base_addr:08X}: {len(data)} 字节")

            for i in range(0, len(data) - stride, stride):
                record = parse_record_corrected(data[i:i+stride])
                if record:
                    all_records.append(record)
        except Exception as e:
            print(f"读取 0x{base_addr:08X} 失败: {e}")

    # 去重
    seen = set()
    unique = []
    for r in all_records:
        key = (r['datetime'], r['open'], r['close'])
        if key not in seen:
            seen.add(key)
            unique.append(r)

    unique.sort(key=lambda x: x['datetime'])

    # 导出
    output_path = Path("e:/vsCodeWorkspace/trade_decipher/export")
    csv_file = output_path / "isky_candles_source.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in unique:
            row = {k: r[k] for k in fieldnames}
            writer.writerow(row)

    print(f"\n=== 导出完成 ===")
    print(f"文件: {csv_file}")
    print(f"记录数: {len(unique)}")

    if unique:
        dates = [r['datetime'] for r in unique]
        print(f"时间范围: {min(dates)} ~ {max(dates)}")

        # 时间分布统计
        hour_counts = {}
        for d in dates:
            hour = int(d.split()[1].split(':')[0])
            hour_counts[hour] = hour_counts.get(hour, 0) + 1

        print("\n时间分布:")
        for h in sorted(hour_counts.keys()):
            print(f"  {h:02d}:00 - {hour_counts[h]} 条")

        # 价格统计
        closes = [r['close'] for r in unique]
        print(f"\n收盘价范围: {min(closes):.2f} ~ {max(closes):.2f}")

        # Volume统计
        volumes = [r['volume'] for r in unique if r['volume'] > 0]
        if volumes:
            print(f"\n成交量统计:")
            print(f"  有效记录: {len(volumes)} 条")
            print(f"  最小成交量: {min(volumes)}")
            print(f"  最大成交量: {max(volumes)}")
            print(f"  平均成交量: {sum(volumes)/len(volumes):.0f}")

            # 显示前10条记录的volume
            print("\n前10条记录成交量:")
            for i, r in enumerate(unique[:10]):
                print(f"  {r['datetime']}: volume={r['volume']}")

    pm.close_process()

if __name__ == "__main__":
    export_corrected()