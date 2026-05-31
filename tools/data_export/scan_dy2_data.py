#!/usr/bin/env python3
"""
扫描.DY2文件加载区域的数据区 (偏移0x560200起)
只找1分钟K线数据 (MIN类型, data_type=2)
"""

import struct
import ctypes
import csv
from pathlib import Path
from collections import Counter

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

def safe_read(pm, addr, size, chunk_size=0x10000):
    """分块读取内存"""
    result = b''
    offset = 0
    while offset < size:
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            result += chunk
            offset += len(chunk)
            if len(chunk) < chunk_size:
                break
        except:
            break
    return result

def main():
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    ac_marker = bytes.fromhex('ac7be640')
    ad_marker = bytes.fromhex('ad7be640')

    # .DY2文件头地址 (从之前扫描已知)
    dy2_headers = [
        {'addr': 0x04DEE564, 'type': 2, 'name': 'MIN-45stocks'},
        {'addr': 0x04DEE8A4, 'type': 2, 'name': 'MIN-41stocks'},
    ]

    all_records = []

    for dy2 in dy2_headers:
        base = dy2['addr']
        print(f"\n=== 扫描 {dy2['name']} @ 0x{base:08X} ===")

        # 先读头部确认
        try:
            hdr = safe_read(pm, base, 32)
            version = struct.unpack('<I', hdr[0:4])[0]
            sep = hdr[4:8]
            stock_count = struct.unpack('<I', hdr[12:16])[0]
            rec_size = struct.unpack('<I', hdr[16:20])[0]
            data_size = struct.unpack('<I', hdr[24:28])[0]
            data_type = struct.unpack('<I', hdr[28:32])[0]
            print(f"  version={version}, sep={sep.hex()}, stocks={stock_count}, "
                  f"rec_size={rec_size}, data_size={data_size}, type={data_type}")
        except Exception as e:
            print(f"  读头部失败: {e}")
            continue

        # 扫描不同偏移的AC/AD标记
        scan_ranges = [
            (0x560200, 0x10000),     # 主数据区开始 (128KB)
            (0x000020, 0x1000),       # 股票索引区
            (0x00049C, 0x10000),      # 零填充后
        ]

        for offset, size in scan_ranges:
            print(f"\n  扫描偏移 0x{offset:X} (大小 0x{size:X})...")
            try:
                data = safe_read(pm, base + offset, size)
                ac_count = 0
                ad_count = 0
                positions = []

                for i in range(len(data) - 45):
                    marker = data[i+4:i+8]
                    if marker == ac_marker:
                        ac_count += 1
                        if len(positions) < 3:
                            positions.append(('AC', i))
                    elif marker == ad_marker:
                        ad_count += 1
                        if len(positions) < 3:
                            positions.append(('AD', i))

                print(f"    AC={ac_count}, AD={ad_count}")

                if ac_count > 0 or ad_count > 0:
                    # 详细解析前几条
                    for marker_type, pos in positions[:5]:
                        chunk = data[pos:pos+45]
                        counter = struct.unpack('<I', chunk[0:4])[0]
                        step = counter // 95443718
                        o = struct.unpack('<f', chunk[8:12])[0]
                        h = struct.unpack('<f', chunk[12:16])[0]
                        l = struct.unpack('<f', chunk[16:20])[0]
                        c = struct.unpack('<f', chunk[20:24])[0]
                        v = struct.unpack('<f', chunk[24:28])[0]

                        if step < 120:
                            mins = 570 + step
                        else:
                            mins = 780 + (step - 120)

                        print(f"    {marker_type} offset=0x{pos:X} step={step} time={mins//60:02d}:{mins%60:02d} "
                              f"O={o:.1f} H={h:.1f} L={l:.1f} C={c:.1f} V={v:.0f}")

                    # 解析所有记录
                    for i in range(len(data) - 45):
                        marker = data[i+4:i+8]
                        if marker != ac_marker and marker != ad_marker:
                            continue

                        counter = struct.unpack('<I', data[i:i+4])[0]
                        step = counter // 95443718
                        if step < 0 or step > 300:
                            continue

                        o = struct.unpack('<f', data[i+8:i+12])[0]
                        h = struct.unpack('<f', data[i+12:i+16])[0]
                        l = struct.unpack('<f', data[i+16:i+20])[0]
                        c = struct.unpack('<f', data[i+20:i+24])[0]
                        v = struct.unpack('<f', data[i+24:i+28])[0]

                        if o <= 0 or c <= 0 or o > 10000:
                            continue
                        if h < l:
                            continue

                        if step < 120:
                            mins = 570 + step
                        else:
                            mins = 780 + (step - 120)

                        all_records.append({
                            'source': dy2['name'],
                            'offset': offset + i,
                            'step': step,
                            'time': f"{mins//60:02d}:{mins%60:02d}",
                            'open': round(o, 2),
                            'high': round(h, 2),
                            'low': round(l, 2),
                            'close': round(c, 2),
                            'volume': int(v) if v > 0 else 0,
                            'marker': 'AC' if marker == ac_marker else 'AD',
                        })
            except Exception as e:
                print(f"    读取失败: {e}")

    pm.close_process()

    print(f"\n{'='*60}")
    print(f"总共找到 {len(all_records)} 条MIN原始记录")

    if all_records:
        by_source = Counter(r['source'] for r in all_records)
        for s, c in sorted(by_source.items()):
            print(f"  {s}: {c} 条")

        by_marker = Counter(r['marker'] for r in all_records)
        for m, c in sorted(by_marker.items()):
            print(f"  {m}: {c} 条")

        # 保存
        output_dir = Path("data/memory-data")
        output_dir.mkdir(parents=True, exist_ok=True)
        csv_file = output_dir / "min_dy2_records.csv"

        all_records.sort(key=lambda x: (x['source'], x['marker'], x['step']))
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['source', 'marker', 'step', 'time', 'open', 'high', 'low', 'close', 'volume', 'offset']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in all_records:
                writer.writerow(r)

        print(f"\n已保存: {csv_file}")

        # 显示完整数据
        print(f"\n=== 数据明细 ===")
        for r in all_records:
            print(f"  {r['source']} {r['marker']} step={r['step']:3d} {r['time']} "
                  f"O:{r['open']:>8.1f} H:{r['high']:>8.1f} L:{r['low']:>8.1f} C:{r['close']:>8.1f} V:{r['volume']}")

if __name__ == "__main__":
    main()
