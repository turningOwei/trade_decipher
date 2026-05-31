#!/usr/bin/env python3
"""
isky.exe 全面蜡烛图内存扫描
扫描更大内存范围，导出所有历史记录
"""

import struct
import csv
import time
from pathlib import Path
from datetime import datetime

try:
    import pymem
    import pymem.process
    import pymem.memory
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_datetime(excel_days: float) -> datetime:
    unix_ts = (excel_days - EXCEL_BASE) * 86400 + BEIJING_OFFSET
    try:
        return datetime.fromtimestamp(unix_ts)
    except:
        return None

def parse_record_41(data: bytes) -> dict:
    """解析41字节记录"""
    if len(data) < 41:
        return None

    try:
        excel_time = struct.unpack('<d', data[0:8])[0]
        if excel_time < 25569 or excel_time > 100000:
            return None

        open_p = struct.unpack('<f', data[8:12])[0]
        high_p = struct.unpack('<f', data[12:16])[0]
        low_p = struct.unpack('<f', data[16:20])[0]
        close_p = struct.unpack('<f', data[20:24])[0]

        # 价格合理性检查
        if open_p < 0 or open_p > 100000:
            return None
        if high_p < low_p:
            return None

        # volume在不同位置尝试
        vol = struct.unpack('<I', data[28:32])[0]  # 尝试整数位置

        dt = excel_to_datetime(excel_time)

        return {
            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S') if dt else 'N/A',
            'open': round(open_p, 2),
            'high': round(high_p, 2),
            'low': round(low_p, 2),
            'close': round(close_p, 2),
            'volume': vol,
        }
    except:
        return None

def scan_large_region(pm, start_addr: int, max_size: int, stride: int = 41) -> list:
    """扫描大内存区域"""
    records = []
    chunk_size = 0x10000  # 64KB chunks

    for offset in range(0, max_size, chunk_size):
        try:
            data = pm.read_bytes(start_addr + offset, chunk_size)

            for i in range(0, len(data) - stride, stride):
                record = parse_record_41(data[i:i+stride])
                if record:
                    record['address'] = f"0x{start_addr + offset + i:08X}"
                    records.append(record)

        except Exception as e:
            # 到达内存边界
            break

    return records

def scan_all_memory(pm) -> list:
    """扫描进程所有可读内存"""
    all_records = []

    print("获取进程内存映射...")
    try:
        # 获取模块列表
        modules = list(pymem.process.module_list(pm.process_handle))
        print(f"找到 {len(modules)} 个模块")

        for mod in modules:
            if mod.name and 'isky' in mod.name.lower():
                print(f"\n扫描模块: {mod.name} (基地址: 0x{mod.lpBaseOfDll:08X}, 大小: 0x{mod.SizeOfImage:X})")

                # 扫描模块内存
                records = scan_large_region(pm, mod.lpBaseOfDll, mod.SizeOfImage)
                print(f"  找到 {len(records)} 条记录")
                all_records.extend(records)

    except Exception as e:
        print(f"扫描模块失败: {e}")

    # 也扫描已知的数据区域
    known_regions = [
        (0x0621BFD0, 0x100000),  # 处理后数据区域扩展
        (0x084C8000, 0x100000),  # 原始数据区域扩展
        (0x05B9BAA0, 0x100000),  # 处理器对象
    ]

    print("\n扫描已知数据区域...")
    for addr, size in known_regions:
        try:
            records = scan_large_region(pm, addr, size)
            if records:
                print(f"  0x{addr:08X}: 找到 {len(records)} 条记录")
                all_records.extend(records)
        except:
            continue

    return all_records

def deduplicate_records(records: list) -> list:
    """去重"""
    seen = set()
    unique = []

    for r in records:
        key = (r['datetime'], r['open'], r['close'])
        if key not in seen:
            seen.add(key)
            unique.append(r)

    return unique

def sort_by_time(records: list) -> list:
    """按时间排序"""
    return sorted(records, key=lambda x: x['datetime'])

def main():
    if not HAS_PYMEM:
        print("需要 pymem: pip install pymem")
        return

    print("=== 全面蜡烛图内存扫描 ===")

    try:
        pm = pymem.Pymem("isky.exe")
        print(f"进程ID: {pm.process_id}")

        start_time = time.time()

        # 扫描所有内存
        all_records = scan_all_memory(pm)

        # 去重
        unique_records = deduplicate_records(all_records)
        print(f"\n去重后: {len(unique_records)} 条 (原始 {len(all_records)} 条)")

        # 按时间排序
        sorted_records = sort_by_time(unique_records)

        # 导出
        output_path = Path("e:/vsCodeWorkspace/trade_decipher/data/export/candles")
        output_path.mkdir(parents=True, exist_ok=True)

        csv_file = output_path / "candles_full_export.csv"

        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume', 'address']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(sorted_records)

        elapsed = time.time() - start_time

        print(f"\n=== 导出完成 ===")
        print(f"文件: {csv_file}")
        print(f"记录数: {len(sorted_records)}")
        print(f"耗时: {elapsed:.2f} 秒")

        # 统计
        if sorted_records:
            dates = [r['datetime'] for r in sorted_records if r['datetime'] != 'N/A']
            if dates:
                print(f"\n时间范围:")
                print(f"  开始: {min(dates)}")
                print(f"  结束: {max(dates)}")
                print(f"  跨度: {len(set(d.split()[0] for d in dates))} 天")

            prices = [r['close'] for r in sorted_records]
            print(f"\n价格统计:")
            print(f"  最高: {max(prices):.2f}")
            print(f"  最低: {min(prices):.2f}")
            print(f"  平均: {sum(prices)/len(prices):.2f}")

        pm.close_process()

    except pymem.exception.ProcessNotFound:
        print("isky.exe 进程未运行")
    except Exception as e:
        print(f"错误: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()