#!/usr/bin/env python3
"""
全面扫描品种对象的所有指针字段
找出软件当前显示的数据缓冲区位置
"""

import struct
from datetime import datetime, timezone, timedelta

try:
    import pymem
except ImportError:
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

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

def read_double(pm, addr):
    return struct.unpack('<d', pm.read_bytes(addr, 8))[0]

def read_float(pm, addr):
    return struct.unpack('<f', pm.read_bytes(addr, 4))[0]

def check_buffer(pm, addr, size=0x8000):
    """检查地址是否包含有效K线数据"""
    stride = 41
    try:
        data = pm.read_bytes(addr, size)
        dates = {}

        for j in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[j:j+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue

            dt = excel_to_beijing(excel)
            if dt is None:
                continue

            o = struct.unpack('<f', data[j+8:j+12])[0]
            c = struct.unpack('<f', data[j+20:j+24])[0]

            if o > 0 and c > 0 and o < 10000:
                date_str = dt.strftime('%Y-%m-%d')
                if date_str not in dates:
                    dates[date_str] = {'count': 0, 'first': dt.strftime('%H:%M:%S')}
                dates[date_str]['count'] += 1

        return dates
    except:
        return None

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

# 品种[1] YPTWS
variety_list = read_ptr(pm, read_ptr(pm, 0x00c90b34) + 0x94)
variety = read_ptr(pm, variety_list + 1 * 4)

print(f"品种[1] YPTWS @ 0x{variety:08X}")
print(f"品种名称确认: {pm.read_bytes(variety + 8, 6).decode('gbk')}")

# 扫描品种对象的所有4字节对齐偏移（0-0x500）
print(f"\n扫描品种对象的所有指针:")
found_buffers = []

for offset in range(0, 0x500, 4):
    try:
        ptr = read_ptr(pm, variety + offset)
        if ptr != 0 and ptr < 0x7fffffff and ptr != variety:
            # 检查是否是数据缓冲区
            dates = check_buffer(pm, ptr, 0x10000)  # 64KB

            if dates:
                # 找到了数据缓冲区
                total_count = sum(d['count'] for d in dates.values())
                may_dates = [d for d in dates.keys() if d.startswith('2026-05')]
                found_buffers.append({
                    'offset': offset,
                    'buffer': ptr,
                    'dates': dates,
                    'total': total_count,
                    'may_dates': may_dates,
                })
    except:
        pass

# 输出找到的缓冲区
print(f"\n发现的数据缓冲区: {len(found_buffers)}")

for b in found_buffers:
    print(f"\n+0x{b['offset']:03X} → 0x{b['buffer']:08X}")
    print(f"  总记录: {b['total']}")
    print(f"  日期分布: {dict(sorted(b['dates'].items())[:10])}")
    if b['may_dates']:
        print(f"  5月数据: {b['may_dates']}")
        for d in b['may_dates']:
            print(f"    {d}: {b['dates'][d]['count']}条, 首条时间: {b['dates'][d]['first']}")

# 找包含5月23日数据的缓冲区
print(f"\n{'='*60}")
print("包含5月23日数据的缓冲区")
print("="*60)

for b in found_buffers:
    if '2026-05-23' in b['dates']:
        print(f"\n缓冲区 0x{b['buffer']:08X} (+0x{b['offset']:03X})")
        print(f"  5月23日: {b['dates']['2026-05-23']['count']}条")

        # 详细读取
        stride = 41
        try:
            data = pm.read_bytes(b['buffer'], 0x80000)
            records = []

            for j in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[j:j+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                if not dt_str.startswith('2026-05-23'):
                    continue

                o = struct.unpack('<f', data[j+8:j+12])[0]
                h = struct.unpack('<f', data[j+12:j+16])[0]
                l = struct.unpack('<f', data[j+16:j+20])[0]
                c = struct.unpack('<f', data[j+20:j+24])[0]
                v = struct.unpack('<f', data[j+24:j+28])[0]

                if o > 0 and c > 0 and o < 10000 and h >= l:
                    records.append({
                        'datetime': dt_str,
                        'open': round(o, 2),
                        'high': round(h, 2),
                        'low': round(l, 2),
                        'close': round(c, 2),
                        'volume': int(v) if v > 0 else 0,
                    })

            if records:
                records.sort(key=lambda x: x['datetime'])
                print(f"  有效记录: {len(records)}")
                print(f"  时间范围: {records[0]['datetime']} ~ {records[-1]['datetime']}")

                # 检查间隔
                times = [datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S') for r in records]
                from collections import Counter
                intervals = Counter()
                for k in range(1, len(times)):
                    diff = int((times[k] - times[k-1]).total_seconds() / 60)
                    intervals[diff] += 1
                print(f"  时间间隔分布: {dict(intervals)}")

        except Exception as e:
            print(f"  详细读取失败: {e}")

pm.close_process()
print("\n完成!")