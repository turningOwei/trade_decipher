#!/usr/bin/env python3
"""
导入CSV数据到MySQL数据库（包含占位数据）
"""

import csv
from pathlib import Path
from dotenv import load_dotenv
import os
import pymysql

load_dotenv()

# 连接MySQL
conn = pymysql.connect(
    host=os.getenv('MYSQL_HOST'),
    port=int(os.getenv('MYSQL_PORT', 3306)),
    user=os.getenv('MYSQL_USER'),
    password=os.getenv('MYSQL_PASSWORD'),
    database=os.getenv('MYSQL_DATABASE'),
    charset='utf8mb4'
)

# 创建1分钟K线表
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
print("表 kline_1min 创建成功")

# 导入CSV文件
csv_files = [
    ('ZXLRP', Path('f:/vscodeWorkspace/trade_decipher/data/memory-data/isky_1min_2026-05-25_ZXLRP.csv')),
    ('YPTWS', Path('f:/vscodeWorkspace/trade_decipher/data/memory-data/isky_1min_2026-05-25_YPTWS.csv')),
]

total_inserted = 0
total_skipped = 0

for variety, csv_file in csv_files:
    if not csv_file.exists():
        print(f"文件不存在: {csv_file}")
        continue

    print(f"\n导入 {variety}: {csv_file}")

    # 查询已有记录
    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT datetime FROM kline_1min WHERE variety = %s",
            (variety,)
        )
        existing = set(row[0].strftime('%Y-%m-%d %H:%M:%S') if hasattr(row[0], 'strftime') else str(row[0]) for row in cursor.fetchall())

    records = []
    with open(csv_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            dt = row['datetime']
            if dt not in existing:
                records.append({
                    'variety': variety,
                    'datetime': dt,
                    'open': float(row['open']),
                    'high': float(row['high']),
                    'low': float(row['low']),
                    'close': float(row['close']),
                    'volume': int(row['volume']),
                })

    skipped = len(list(csv.DictReader(open(csv_file, 'r', encoding='utf-8')))) - len(records)
    print(f"  跳过已存在: {skipped}条")

    if not records:
        continue

    # 批量插入
    batch_size = 100
    with conn.cursor() as cursor:
        for i in range(0, len(records), batch_size):
            batch = records[i:i+batch_size]
            try:
                cursor.executemany("""
                    INSERT IGNORE INTO kline_1min (variety, datetime, open, high, low, close, volume)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                """, [(r['variety'], r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume']) for r in batch])
                total_inserted += len(batch)
                print(f"  插入批次 {i//batch_size + 1}: {len(batch)}条")
            except Exception as e:
                print(f"  批次插入失败: {e}")
        conn.commit()

    total_skipped += skipped

conn.close()

print(f"\n=== 导入完成 ===")
print(f"新插入: {total_inserted}条")
print(f"跳过已存在: {total_skipped}条")

# 查询确认
conn = pymysql.connect(
    host=os.getenv('MYSQL_HOST'),
    port=int(os.getenv('MYSQL_PORT', 3306)),
    user=os.getenv('MYSQL_USER'),
    password=os.getenv('MYSQL_PASSWORD'),
    database=os.getenv('MYSQL_DATABASE'),
    charset='utf8mb4'
)

with conn.cursor() as cursor:
    cursor.execute("SELECT COUNT(*) FROM kline_1min WHERE datetime >= '2026-05-25'")
    count = cursor.fetchone()[0]
    print(f"数据库中5月25日数据: {count}条")

    cursor.execute("SELECT variety, COUNT(*) FROM kline_1min WHERE datetime >= '2026-05-25' GROUP BY variety")
    for row in cursor.fetchall():
        print(f"  {row[0]}: {row[1]}条")

conn.close()