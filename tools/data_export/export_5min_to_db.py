#!/usr/bin/env python3
"""
导出4月和5月的5分钟K线数据并导入数据库
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter
import csv
from pathlib import Path

try:
    import pymem
except ImportError:
    print("需要安装 pymem")
    exit(1)

try:
    from dotenv import load_dotenv
    import os
    import pymysql
except ImportError:
    print("需要安装 pymysql 和 python-dotenv")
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
    try:
        return struct.unpack('<I', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_int(pm, addr):
    try:
        return struct.unpack('<i', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_bytes_safe(pm, addr, size, chunk_size=0x10000):
    data = bytearray()
    for offset in range(0, size, chunk_size):
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            data.extend(chunk)
        except:
            break
    return bytes(data)

print("开始导出5分钟K线数据...")

pm = pymem.Pymem("isky.exe")
print(f"PID: {pm.process_id}")

main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

print(f"品种数量: {variety_count}")

all_5min_records = []
target_months = ['2026-04', '2026-05']

for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip().replace('\x00', '')

    if name != 'YPTWS':
        continue

    print(f"\n品种 '{name}'")

    ptr_1fc = read_ptr(pm, variety + 0x1fc)
    iVar1 = read_ptr(pm, ptr_1fc + 8)
    head = read_ptr(pm, iVar1 + 0xc)

    # 遍历链表找count=5的节点(5分钟数据)
    visited = set()
    node = head

    while node != 0 and node not in visited and len(visited) < 20:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            count_val = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)

            # count=5 表示5分钟数据
            if count_val == 5 and buffer != 0 and buffer < 0x80000000:
                print(f"  找到5分钟数据缓冲区 (count=5)")

                data = read_bytes_safe(pm, buffer, 0x80000)
                stride = 41

                by_date = Counter()

                for j in range(0, len(data) - stride, stride):
                    try:
                        excel = struct.unpack('<d', data[j:j+8])[0]
                        if excel < EXCEL_BASE or excel > 50000:
                            continue

                        dt = excel_to_beijing(excel)
                        if dt is None:
                            continue

                        date_str = dt.strftime('%Y-%m-%d')
                        month_str = dt.strftime('%Y-%m')

                        by_date[date_str] += 1

                        if month_str in target_months:
                            o = struct.unpack('<f', data[j+8:j+12])[0]
                            h = struct.unpack('<f', data[j+12:j+16])[0]
                            l = struct.unpack('<f', data[j+16:j+20])[0]
                            c = struct.unpack('<f', data[j+20:j+24])[0]
                            v = struct.unpack('<f', data[j+24:j+28])[0]

                            if o > 0 and c > 0 and o < 100000 and h >= l:
                                all_5min_records.append({
                                    'variety': name,
                                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                                    'open': round(o, 2),
                                    'high': round(h, 2),
                                    'low': round(l, 2),
                                    'close': round(c, 2),
                                    'volume': int(v) if v > 0 else 0,
                                })
                    except:
                        pass

                print(f"    日期分布: {dict(sorted(by_date.items())[-10:])}")

        node = next_node

pm.close_process()

print(f"\n收集到 {len(all_5min_records)} 条5分钟数据")

# 去重
all_5min_records.sort(key=lambda x: x['datetime'])
seen = set()
unique = [r for r in all_5min_records if r['datetime'] not in seen and not seen.add(r['datetime'])]

print(f"去重后: {len(unique)} 条")

# 按日期统计
by_date = Counter(r['datetime'].split()[0] for r in unique)
print(f"日期分布: {dict(sorted(by_date.items())[-10:])}")

# 导出CSV
output_dir = Path(__file__).parent.parent.parent / "data" / "memory-data"
output_dir.mkdir(parents=True, exist_ok=True)
csv_file = output_dir / "trade_5min_apr_may.csv"

with open(csv_file, 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=['variety', 'datetime', 'open', 'high', 'low', 'close', 'volume'])
    writer.writeheader()
    writer.writerows(unique)

print(f"导出CSV: {csv_file}")

# 导入数据库
print("\n导入数据库...")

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
    # 创建表
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS trade_5min (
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
    print("创建表 trade_5min")

conn.commit()

# 批量插入
batch_size = 100
inserted = 0
skipped = 0

with conn.cursor() as cursor:
    for i in range(0, len(unique), batch_size):
        batch = unique[i:i+batch_size]
        try:
            cursor.executemany("""
                INSERT IGNORE INTO trade_5min (variety, datetime, open, high, low, close, volume)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, [(r['variety'], r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume']) for r in batch])
            inserted += cursor.rowcount
        except Exception as e:
            print(f"批次插入失败: {e}")
            skipped += len(batch)
    conn.commit()

print(f"数据库导入完成: {inserted}条新记录, {skipped}条跳过")

conn.close()
print("\n完成!")