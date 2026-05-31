#!/usr/bin/env python3
"""
全面扫描YPTWS品种的所有内存区域
寻找5月27日的完整1分钟数据
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter

try:
    import pymem
except ImportError:
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800
TARGET_DATE = "2026-05-27"

def excel_to_beijing(excel):
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def read_ptr(pm, addr):
    return struct.unpack('<I', pm.read_bytes(addr, 4))[0]

def read_int(pm, addr):
    return struct.unpack('<i', pm.read_bytes(addr, 4))[0]

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")
print(f"目标日期: {TARGET_DATE}")

# 扫描所有品种的完整对象结构
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n{'='*60}")
    print(f"品种 '{name}' @ 0x{variety:08X}")
    print(f"{'='*60}")

    # 扫描品种对象的全部偏移（0x00-0x400）
    print("\n品种对象完整扫描:")
    data_buffers = []

    for offset in range(0, 0x400, 4):
        try:
            val = read_ptr(pm, variety + offset)
            if val != 0 and val < 0x7fffffff and val != variety:
                # 尝试读取这个地址的数据
                stride = 41
                try:
                    test = pm.read_bytes(val, stride)
                    excel = struct.unpack('<d', test[0:8])[0]
                    if excel > EXCEL_BASE and excel < 50000:
                        dt = excel_to_beijing(excel)
                        if dt and dt.strftime('%Y-%m-%d') == TARGET_DATE:
                            o = struct.unpack('<f', test[8:12])[0]
                            c = struct.unpack('<f', test[20:24])[0]
                            print(f"  +0x{offset:03X} → 0x{val:08X}: {dt.strftime('%H:%M:%S')} O={o:.2f} C={c:.2f}")
                            data_buffers.append((offset, val))
                except:
                    pass
        except:
            pass

    # 检查+0x1FC链表的完整结构
    print("\n+0x1FC链表完整扫描:")
    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc != 0:
        print(f"  ptr_1fc @ 0x{ptr_1fc:08X}")

        # 扫描ptr_1fc对象的全部偏移
        for offset in range(0, 0x30, 4):
            try:
                val = read_ptr(pm, ptr_1fc + offset)
                print(f"    +0x{offset:02X}: 0x{val:08X}")
            except:
                pass

        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 != 0:
            print(f"  iVar1 @ 0x{iVar1:08X}")

            # 扫描iVar1的全部偏移
            for offset in range(0, 0x20, 4):
                try:
                    val = read_ptr(pm, iVar1 + offset)
                    print(f"    iVar1+0x{offset:02X}: 0x{val:08X}")
                except:
                    pass

            head = read_ptr(pm, iVar1 + 0xc)
            if head != 0:
                print(f"  链表头 @ 0x{head:08X}")

                # 遍历完整链表（最多100节点）
                visited = set()
                node = head
                node_count = 0
                may27_buffers = []

                while node != 0 and node not in visited and len(visited) < 100:
                    visited.add(node)
                    next_node = read_ptr(pm, node)
                    meta = read_ptr(pm, node + 8)

                    node_count += 1

                    if meta != 0:
                        period = pm.read_bytes(meta + 0x14, 1)[0]
                        count = read_int(pm, meta + 0x18)
                        buffer = read_ptr(pm, meta + 0x24)

                        print(f"\n  Node[{node_count}] @ 0x{node:08X}")
                        print(f"    meta @ 0x{meta:08X}, period={period}, count={count}")
                        print(f"    buffer @ 0x{buffer:08X}")

                        # 扫描meta的全部偏移
                        for m_offset in range(0, 0x30, 4):
                            try:
                                m_val = read_ptr(pm, meta + m_offset)
                                if m_offset == 0x14:
                                    m_val = pm.read_bytes(meta + m_offset, 1)[0]
                                print(f"      meta+0x{m_offset:02X}: 0x{m_val:08X}")
                            except:
                                pass

                        if buffer != 0 and buffer < 0x7fffffff:
                            # 读取缓冲区
                            stride = 41
                            try:
                                # 分块读取避免错误
                                chunk_size = 0x10000
                                data = bytearray()
                                for chunk_offset in range(0, 0x80000, chunk_size):
                                    try:
                                        chunk = pm.read_bytes(buffer + chunk_offset, chunk_size)
                                        data.extend(chunk)
                                    except:
                                        break

                                data = bytes(data)
                                by_date = Counter()
                                intervals = Counter()
                                prev_dt = None
                                target_records = []

                                for j in range(0, len(data) - stride, stride):
                                    excel = struct.unpack('<d', data[j:j+8])[0]
                                    if excel < EXCEL_BASE or excel > 50000:
                                        continue

                                    dt = excel_to_beijing(excel)
                                    if dt is None:
                                        continue

                                    date_str = dt.strftime('%Y-%m-%d')
                                    by_date[date_str] += 1

                                    if prev_dt and dt > prev_dt:
                                        diff = int((dt - prev_dt).total_seconds() / 60)
                                        intervals[diff] += 1
                                    prev_dt = dt

                                    if date_str == TARGET_DATE:
                                        o = struct.unpack('<f', data[j+8:j+12])[0]
                                        h = struct.unpack('<f', data[j+12:j+16])[0]
                                        l = struct.unpack('<f', data[j+16:j+20])[0]
                                        c = struct.unpack('<f', data[j+20:j+24])[0]
                                        v = struct.unpack('<f', data[j+24:j+28])[0]

                                        if o > 0 and c > 0 and o < 10000 and h >= l:
                                            target_records.append({
                                                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                                'open': round(o, 2),
                                                'high': round(h, 2),
                                                'low': round(l, 2),
                                                'close': round(c, 2),
                                                'volume': int(v) if v > 0 else 0,
                                            })

                                main_interval = intervals.most_common(1)[0][0] if intervals else 0

                                print(f"    日期分布: {dict(sorted(by_date.items())[-10:])}")
                                print(f"    主要间隔: {main_interval}分钟")
                                print(f"    {TARGET_DATE}: {len(target_records)}条")

                                if len(target_records) >= 300 and main_interval == 1:
                                    may27_buffers.append({
                                        'node': node_count,
                                        'buffer': buffer,
                                        'records': target_records,
                                        'interval': main_interval,
                                    })
                                    print(f"    *** 找到完整1分钟数据! ***")

                            except Exception as e:
                                print(f"    buffer读取失败: {e}")

                    node = next_node

                # 汇总找到的数据
                if may27_buffers:
                    print(f"\n{'='*40}")
                    print(f"找到 {len(may27_buffers)} 个完整缓冲区")
                    print(f"{'='*40}")

                    # 合并所有数据
                    all_records = []
                    for buf in may27_buffers:
                        all_records.extend(buf['records'])

                    if all_records:
                        all_records.sort(key=lambda x: x['datetime'])
                        seen = set()
                        unique = [r for r in all_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

                        print(f"总记录: {len(unique)}条")
                        print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

                        # 导出到CSV
                        import csv
                        from pathlib import Path
                        output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
                        csv_file = output_dir / f"isky_1min_{TARGET_DATE}_YPTWS.csv"

                        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                            writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                            writer.writeheader()
                            writer.writerows(unique)

                        print(f"\n导出: {csv_file}")

pm.close_process()
print("\n完成!")