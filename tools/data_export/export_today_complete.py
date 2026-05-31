#!/usr/bin/env python3
"""
导出今天(当前交易日)的完整1分钟K线数据
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter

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

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

all_today_data = []

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    print(f"\n品种 '{name}'")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    if ptr_1fc == 0:
        continue

    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        continue

    head = read_ptr(pm, iVar1 + 0xc)
    if head == 0:
        continue

    # 只读取Node[1]（当天实时数据）
    node = head
    meta = read_ptr(pm, node + 8)
    if meta == 0:
        continue

    period = pm.read_bytes(meta + 0x14, 1)[0]
    count = read_int(pm, meta + 0x18)
    buffer = read_ptr(pm, meta + 0x24)

    print(f"  Node[1]: buffer=0x{buffer:08X}, count={count}")

    if buffer != 0 and buffer < 0x7fffffff:
        stride = 41
        try:
            # 读取缓冲区
            data = pm.read_bytes(buffer, 0x80000)

            # 找到最新的日期（今天）
            by_date = Counter()
            intervals = Counter()
            prev_dt = None

            for j in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[j:j+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                by_date[dt.strftime('%Y-%m-%d')] += 1

                if prev_dt and dt > prev_dt:
                    diff = int((dt - prev_dt).total_seconds() / 60)
                    intervals[diff] += 1
                prev_dt = dt

            # 找到今天
            today = max(by_date.keys())
            today_count = by_date[today]
            main_interval = intervals.most_common(1)[0][0] if intervals else 0

            print(f"  日期分布: {dict(sorted(by_date.items())[-3:])}")
            print(f"  今天({today}): {today_count}条, interval={main_interval}分钟")

            # 导出今天的数据
            records = []
            for j in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[j:j+8])[0]
                if excel < EXCEL_BASE or excel > 50000:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
                    continue

                dt_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                if not dt_str.startswith(today):
                    continue

                o = struct.unpack('<f', data[j+8:j+12])[0]
                h = struct.unpack('<f', data[j+12:j+16])[0]
                l = struct.unpack('<f', data[j+16:j+20])[0]
                c = struct.unpack('<f', data[j+20:j+24])[0]
                v = struct.unpack('<f', data[j+24:j+28])[0]

                if o > 0 and c > 0 and o < 10000 and h >= l:
                    records.append({
                        'variety': name,
                        'datetime': dt_str,
                        'open': round(o, 2),
                        'high': round(h, 2),
                        'low': round(l, 2),
                        'close': round(c, 2),
                        'volume': int(v) if v > 0 else 0,
                    })

            if records:
                all_today_data.extend(records)
                print(f"  导出 {len(records)} 条")

        except Exception as e:
            print(f"  读取失败: {e}")

pm.close_process()

# 导出到CSV和数据库
if all_today_data:
    all_today_data.sort(key=lambda x: (x['variety'], x['datetime']))
    seen = set()
    unique = [r for r in all_today_data if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"\n{'='*60}")
    print(f"当天1分钟K线数据汇总")
    print(f"{'='*60}")
    print(f"总记录: {len(unique)}")

    by_variety = Counter(r['variety'] for r in unique)
    print(f"品种分布: {dict(by_variety)}")

    # 导出CSV
    output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"

    for variety_name in by_variety:
        variety_data = [r for r in unique if r['variety'] == variety_name]
        if variety_data:
            today = variety_data[0]['datetime'].split()[0]
            csv_file = output_dir / f"isky_1min_{today}_{variety_name}.csv"

            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
                writer.writeheader()
                for r in variety_data:
                    writer.writerow({
                        'datetime': r['datetime'],
                        'open': r['open'],
                        'high': r['high'],
                        'low': r['low'],
                        'close': r['close'],
                        'volume': r['volume'],
                    })

            print(f"\n导出 {variety_name}: {csv_file}")
            print(f"  时间范围: {variety_data[0]['datetime']} ~ {variety_data[-1]['datetime']}")

    # 导入数据库
    try:
        from dotenv import load_dotenv
        import os
        import pymysql

        load_dotenv()

        conn = pymysql.connect(
            host=os.getenv('MYSQL_HOST'),
            port=int(os.getenv('MYSQL_PORT', 3306)),
            user=os.getenv('MYSQL_USER'),
            password=os.getenv('MYSQL_PASSWORD'),
            database=os.getenv('MYSQL_DATABASE'),
            charset='utf8mb4'
        )

        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS kline_1min (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    variety VARCHAR(10) NOT NULL,
                    datetime DATETIME NOT NULL,
                    open DECIMAL(10,2) NOT NULL,
                    high DECIMAL(10,2) NOT NULL,
                    low DECIMAL(10,2) NOT NULL,
                    close DECIMAL(10,2) NOT NULL,
                    volume INT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE KEY unique_variety_datetime (variety, datetime)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
        conn.commit()

        # 批量插入
        batch_size = 100
        inserted = 0

        with conn.cursor() as cursor:
            for i in range(0, len(unique), batch_size):
                batch = unique[i:i+batch_size]
                try:
                    cursor.executemany("""
                        INSERT IGNORE INTO kline_1min (variety, datetime, open, high, low, close, volume)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """, [(r['variety'], r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume']) for r in batch])
                    inserted += cursor.rowcount
                except Exception as e:
                    print(f"批次插入失败: {e}")
            conn.commit()

        print(f"\n数据库导入: {inserted}条新记录")
        conn.close()

    except Exception as e:
        print(f"数据库导入失败: {e}")

print("\n完成!")