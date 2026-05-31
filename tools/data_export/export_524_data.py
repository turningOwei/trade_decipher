#!/usr/bin/env python3
"""
提取5月24日1分钟K线数据并保存到CSV和MySQL

基于全内存扫描找到的781条5/24记录
"""

import struct
import ctypes
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import os

load_dotenv()

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel_days):
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def main():
    if not HAS_PYMEM:
        print("需要 pymem")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 枚举内存区域
    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", ctypes.c_uint32),
            ("RegionSize", ctypes.c_uint64),
            ("State", ctypes.c_uint32),
            ("Protect", ctypes.c_uint32),
            ("Type", ctypes.c_uint32),
        ]

    MEM_COMMIT = 0x1000
    PAGE_READWRITE = 0x04
    PAGE_EXECUTE_READWRITE = 0x40

    kernel32 = ctypes.windll.kernel32
    process_handle = pm.process_handle

    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    regions = []

    while True:
        result = kernel32.VirtualQueryEx(process_handle, address, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result <= 0:
            break

        if mbi.State == MEM_COMMIT and (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)):
            if 0x1000 < mbi.RegionSize <= 0x2000000:
                regions.append((mbi.BaseAddress, mbi.RegionSize))

        address = mbi.BaseAddress + mbi.RegionSize
        if address >= 0x7FFF0000:
            break

    print(f"找到 {len(regions)} 个可读写内存区域")

    # 目标: 2026-05-24 的数据
    target_date = datetime(2026, 5, 24)
    # Excel日期范围: 5/24 00:00 到 5/25 00:00
    # 5/24 = 46165.0 (approx)

    # 先计算5/24的Excel日期
    unix_524_start = (target_date - timedelta(hours=8)).timestamp()
    excel_524_start = unix_524_start / 86400 + EXCEL_BASE
    excel_524_end = excel_524_start + 1.0

    print(f"目标日期: 2026-05-24")
    print(f"Excel范围: {excel_524_start:.2f} ~ {excel_524_end:.2f}")

    stride = 41
    all_records = []

    print("\n扫描41字节格式...")
    for idx, (base, size) in enumerate(regions):
        try:
            data = pm.read_bytes(base, size)

            for i in range(0, len(data) - stride, stride):
                excel = struct.unpack('<d', data[i:i+8])[0]
                if excel < excel_524_start or excel > excel_524_end:
                    continue

                dt = excel_to_beijing(excel)
                if dt is None:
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
                if o == h == l == c and v <= 0:
                    continue

                all_records.append({
                    'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                    'open': round(o, 2),
                    'high': round(h, 2),
                    'low': round(l, 2),
                    'close': round(c, 2),
                    'volume': int(v) if v > 0 else 0,
                    'addr': base + i,
                })
        except:
            pass

    pm.close_process()

    # 去重
    seen = set()
    unique = []
    for r in all_records:
        key = r['datetime']
        if key not in seen:
            seen.add(key)
            unique.append(r)

    unique.sort(key=lambda x: x['datetime'])

    print(f"\n找到 {len(unique)} 条去重后的5/24记录")

    if unique:
        print(f"时间范围: {unique[0]['datetime']} ~ {unique[-1]['datetime']}")

        # 按小时统计
        by_hour = {}
        for r in unique:
            hour = r['datetime'][11:13]
            by_hour[hour] = by_hour.get(hour, 0) + 1
        print(f"\n按小时分布:")
        for hour, count in sorted(by_hour.items()):
            print(f"  {hour}:00 - {count} 条")

        # 显示首尾数据
        print(f"\n最早5条:")
        for r in unique[:5]:
            print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")
        print(f"\n最新5条:")
        for r in unique[-5:]:
            print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

    # 保存CSV
    output_dir = Path("data/memory-data")
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_file = output_dir / "isky_1min_2026-05-24.csv"
    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in unique:
            writer.writerow({k: r[k] for k in fieldnames})

    print(f"\nCSV已保存: {csv_file}")

    # 导入MySQL
    print(f"\n导入MySQL...")
    try:
        import pymysql
        conn = pymysql.connect(
            host=os.getenv('MYSQL_HOST', 'localhost'),
            port=int(os.getenv('MYSQL_PORT', 3306)),
            user=os.getenv('MYSQL_USER', 'root'),
            password=os.getenv('MYSQL_PASSWORD', ''),
            database=os.getenv('MYSQL_DATABASE', 'trade'),
            charset='utf8mb4'
        )

        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tianwangshen_1min (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    datetime DATETIME NOT NULL,
                    open DECIMAL(10,2) NOT NULL,
                    high DECIMAL(10,2) NOT NULL,
                    low DECIMAL(10,2) NOT NULL,
                    close DECIMAL(10,2) NOT NULL,
                    volume INT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE KEY unique_datetime (datetime)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
        conn.commit()

        # 查已有日期
        with conn.cursor() as cursor:
            cursor.execute("SELECT datetime FROM tianwangshen_1min")
            existing = set()
            for row in cursor.fetchall():
                existing.add(row[0].strftime('%Y-%m-%d %H:%M:%S') if hasattr(row[0], 'strftime') else str(row[0]))

        new = [r for r in unique if r['datetime'] not in existing]
        skipped = len(unique) - len(new)
        if skipped > 0:
            print(f"跳过已有: {skipped} 条")

        if new:
            batch_size = 100
            inserted = 0
            with conn.cursor() as cursor:
                for batch_idx in range(0, len(new), batch_size):
                    batch = new[batch_idx:batch_idx + batch_size]
                    values = [
                        (r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume'])
                        for r in batch
                    ]
                    cursor.executemany("""
                        INSERT IGNORE INTO tianwangshen_1min (datetime, open, high, low, close, volume)
                        VALUES (%s, %s, %s, %s, %s, %s)
                    """, values)
                    inserted += len(batch)
                    print(f"  批次 {batch_idx // batch_size + 1}: 插入 {len(batch)} 条")
                conn.commit()

            print(f"写入数据库: {inserted} 条新记录")
        else:
            print("没有新数据")

        conn.close()
    except Exception as e:
        print(f"MySQL操作失败: {e}")

if __name__ == "__main__":
    main()
