#!/usr/bin/env python3
"""
isky.exe 完整蜡烛图内存扫描与导出
直接从进程内存读取所有蜡烛数据

使用:
1. 扫描进程内存查找蜡烛数据区域
2. 解析并导出所有记录到CSV
"""

import struct
import csv
import os
import sys
from datetime import datetime
from pathlib import Path

try:
    import pymem
    import pymem.process
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False
    print("警告: 未安装 pymem，使用备用方法")

# Excel日期转换参数
EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_datetime(excel_days: float) -> datetime:
    """Excel日期转换为datetime"""
    unix_ts = (excel_days - EXCEL_BASE) * 86400 + BEIJING_OFFSET
    try:
        return datetime.fromtimestamp(unix_ts)
    except:
        return None

def is_valid_candle_record(data: bytes, record_type: str = 'processed') -> bool:
    """
    验证是否为有效的蜡烛记录
    """
    if record_type == 'processed' and len(data) >= 41:
        # 检查datetime字段是否合理 (Excel日期 25569-100000)
        excel_time = struct.unpack('<d', data[0:8])[0]
        if excel_time < 25569 or excel_time > 100000:
            return False

        # 检查价格是否合理 (0-10000)
        open_price = struct.unpack('<f', data[8:12])[0]
        if open_price < 0 or open_price > 100000:
            return False

        return True

    elif record_type == 'raw' and len(data) >= 45:
        # 检查marker
        marker = data[0]
        # 有效marker: 0xAC-0xCF 范围或其他有效值
        if marker >= 0xAC and marker <= 0xCF:
            return True
        # 也检查其他可能的marker
        if marker in (0x00, 0x1C, 0x22, 0x27, 0x38, 0x40, 0x44, 0x48, 0x4B, 0x5B, 0x7B):
            return True
        return False

    return False

def parse_processed_record(data: bytes) -> dict:
    """解析41字节处理后记录"""
    if len(data) < 41:
        return None

    excel_time = struct.unpack('<d', data[0:8])[0]
    open_price = struct.unpack('<f', data[8:12])[0]
    high_price = struct.unpack('<f', data[12:16])[0]
    low_price = struct.unpack('<f', data[16:20])[0]
    close_price = struct.unpack('<f', data[20:24])[0]

    # volume可能在不同位置，尝试多种解析
    volume = 0
    try:
        volume = struct.unpack('<d', data[24:32])[0]
        if volume > 1e15:  # 异常大，可能是其他数据
            volume = struct.unpack('<I', data[24:28])[0]
    except:
        volume = struct.unpack('<I', data[24:28])[0]

    flag = data[32] if len(data) > 32 else 0

    dt = excel_to_datetime(excel_time)

    return {
        'datetime_excel': excel_time,
        'datetime': dt.strftime('%Y-%m-%d %H:%M:%S') if dt else 'N/A',
        'open': round(open_price, 2),
        'high': round(high_price, 2),
        'low': round(low_price, 2),
        'close': round(close_price, 2),
        'volume': int(volume) if volume < 1e12 else 0,
        'flag': flag,
    }

def scan_memory_for_candles(pm, base_addr: int, size: int, stride: int = 41) -> list:
    """
    扫描内存区域查找蜡烛记录
    """
    records = []

    try:
        data = pm.read_bytes(base_addr, size)
    except Exception as e:
        print(f"读取内存失败: {e}")
        return records

    # 扫描所有可能的记录位置
    for i in range(0, len(data) - stride, stride):
        try:
            record_data = data[i:i+stride]
            if is_valid_candle_record(record_data, 'processed'):
                record = parse_processed_record(record_data)
                if record:
                    record['offset'] = base_addr + i
                    records.append(record)
        except:
            continue

    return records

def find_candle_memory_regions(pm) -> list:
    """
    查找包含蜡烛数据的内存区域
    基于已知地址:
    - 0x0621BFD0: 处理后数据
    - 0x084C8000: 原始数据
    """
    regions = []

    # 尝试已知地址
    known_addrs = [
        (0x0621BFD0, 0x10000, 'processed'),  # 处理后数据区域
        (0x084C8000, 0x10000, 'raw'),        # 原始数据区域
    ]

    for addr, size, type_ in known_addrs:
        try:
            data = pm.read_bytes(addr, min(size, 0x1000))  # 先读小块测试
            if data and len(data) > 0:
                regions.append((addr, size, type_))
        except:
            continue

    return regions

def export_all_candles_pymem():
    """使用pymem导出所有蜡烛数据"""
    if not HAS_PYMEM:
        print("需要安装 pymem: pip install pymem")
        return

    print("=== 使用 pymem 扫描内存 ===")

    try:
        # 查找isky进程
        pm = pymem.Pymem("isky.exe")
        print(f"找到进程: {pm.process_id}")

        # 查找蜡烛数据区域
        regions = find_candle_memory_regions(pm)
        print(f"找到 {len(regions)} 个可能的数据区域")

        all_records = []

        for addr, size, type_ in regions:
            print(f"\n扫描区域: 0x{addr:08X} ({type_})")
            records = scan_memory_for_candles(pm, addr, size, stride=41 if type_ == 'processed' else 45)
            print(f"  找到 {len(records)} 条记录")
            all_records.extend(records)

        # 导出到CSV
        output_path = Path("e:/vsCodeWorkspace/trade_decipher/data/export/candles")
        output_path.mkdir(parents=True, exist_ok=True)

        if all_records:
            csv_file = output_path / "candles_all.csv"
            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume', 'flag', 'datetime_excel', 'offset']
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(all_records)

            print(f"\n导出完成: {csv_file}")
            print(f"总记录数: {len(all_records)}")

        pm.close_process()

    except pymem.exception.ProcessNotFound:
        print("未找到 isky.exe 进程，请确保程序正在运行")
    except Exception as e:
        print(f"错误: {e}")

def export_from_hex_dumps():
    """从现有hex dump导出"""
    print("\n=== 从 hex dump 文件导出 ===")

    base_path = Path("e:/vsCodeWorkspace/trade_decipher/data/export/memory_dump")
    output_path = Path("e:/vsCodeWorkspace/trade_decipher/data/export/candles")
    output_path.mkdir(parents=True, exist_ok=True)

    # 合并所有已有的数据
    all_processed = []
    all_raw = []

    for hex_file in base_path.glob("*.hex"):
        print(f"处理: {hex_file.name}")

        data = bytearray()
        with open(hex_file, 'r', encoding='utf-8') as f:
            for line in f:
                if line.startswith(';') or not line.strip():
                    continue
                if '|' in line:
                    parts = line.split('|')
                    if len(parts) >= 2:
                        hex_data = parts[1].strip().replace(' ', '')
                        try:
                            data.extend(bytes.fromhex(hex_data))
                        except:
                            continue

        # 查找蜡烛记录
        for i in range(0, len(data) - 41, 41):
            try:
                if is_valid_candle_record(data[i:i+41], 'processed'):
                    record = parse_processed_record(data[i:i+41])
                    if record:
                        all_processed.append(record)
            except:
                continue

        for i in range(0, len(data) - 45, 45):
            try:
                if is_valid_candle_record(data[i:i+45], 'raw'):
                    # 原始记录解析
                    pass
            except:
                continue

    # 导出
    if all_processed:
        csv_file = output_path / "candles_combined.csv"
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume', 'flag', 'datetime_excel']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(all_processed)

        print(f"\n导出处理后记录: {len(all_processed)} 条")

        # 显示统计
        dates = [r['datetime'] for r in all_processed if r['datetime'] != 'N/A']
        if dates:
            print(f"时间范围: {min(dates)} ~ {max(dates)}")

        prices = [r['close'] for r in all_processed]
        if prices:
            print(f"价格范围: {min(prices):.2f} ~ {max(prices):.2f}")

def main():
    """主函数"""
    print("=== isky.exe 蜡烛图完整导出工具 ===")

    # 首先尝试从进程内存读取
    if HAS_PYMEM:
        export_all_candles_pymem()

    # 然后从hex dump导出
    export_from_hex_dumps()

    print("\n=== 完成 ===")

if __name__ == "__main__":
    main()