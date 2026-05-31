#!/usr/bin/env python3
"""
1分钟K线数据导出到MySQL数据库

基于源码分析的指针链:
DAT_00c90b34 → 主对象
主对象 + 0x94 → 品种列表
品种对象 + 0x1fc → K线数据管理器
K线数据管理器 + 0x8 → iVar1
iVar1 + 0xC → 链表头
链表节点 + 0x8 → meta
meta + 0x24 → 数据缓冲区
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import os
import pymysql

# 加载环境变量
load_dotenv()

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False


def excel_to_beijing(excel_days):
    """正确转换Excel时间为北京时间"""
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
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


def read_byte(pm, addr):
    try:
        return pm.read_bytes(addr, 1)[0]
    except:
        return 0


def traverse_data_chain(pm, head_ptr):
    """遍历数据链表，返回所有数据缓冲区信息"""
    buffers = []
    visited = set()
    node = head_ptr

    while node != 0 and node not in visited and len(visited) < 50:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            period = read_byte(pm, meta + 0x14)
            buffer = read_ptr(pm, meta + 0x24)

            if buffer != 0 and buffer < 0x7fffffff:
                buffers.append({
                    'buffer': buffer,
                    'period': period,
                    'meta': meta,
                    'node': node,
                })

        node = next_node

    return buffers


def read_kline_data(pm, buffer_addr, max_size=0x80000):
    """读取K线数据缓冲区"""
    stride = 41
    records = []

    try:
        data = pm.read_bytes(buffer_addr, max_size)

        for i in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[i:i+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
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
            # 过滤无效占位数据
            if o == h and h == l and l == c and v <= 0:
                continue

            records.append({
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })
    except:
        pass

    return records


def get_mysql_connection():
    """获取MySQL连接"""
    return pymysql.connect(
        host=os.getenv('MYSQL_HOST', 'localhost'),
        port=int(os.getenv('MYSQL_PORT', 3306)),
        user=os.getenv('MYSQL_USER', 'root'),
        password=os.getenv('MYSQL_PASSWORD', ''),
        database=os.getenv('MYSQL_DATABASE', 'trade_data'),
        charset='utf8mb4'
    )


def create_table(conn):
    """创建trade表"""
    with conn.cursor() as cursor:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS trade (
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
    print("表 trade 创建成功")


def insert_records(conn, records):
    """批量插入K线数据，100条一批，日期重复跳过"""
    if not records:
        return 0, 0

    # 去重
    seen = set()
    unique = []
    for r in records:
        key = r['datetime']
        if key not in seen:
            seen.add(key)
            unique.append(r)

    unique.sort(key=lambda x: x['datetime'])

    # 先查询已有日期，避免重复插入
    with conn.cursor() as cursor:
        cursor.execute("SELECT datetime FROM trade")
        existing_dates = set(row[0].strftime('%Y-%m-%d %H:%M:%S') if hasattr(row[0], 'strftime') else str(row[0]) for row in cursor.fetchall())

    # 过滤已存在的日期
    new_records = [r for r in unique if r['datetime'] not in existing_dates]
    skipped = len(unique) - len(new_records)

    if skipped > 0:
        print(f"跳过已存在记录: {skipped} 条")

    if not new_records:
        return 0, skipped

    # 批量插入，100条一批
    batch_size = 100
    inserted = 0
    total_batches = (len(new_records) + batch_size - 1) // batch_size

    with conn.cursor() as cursor:
        for batch_idx in range(total_batches):
            start = batch_idx * batch_size
            end = min(start + batch_size, len(new_records))
            batch = new_records[start:end]

            try:
                values = [
                    (r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume'])
                    for r in batch
                ]
                cursor.executemany("""
                    INSERT IGNORE INTO trade (datetime, open, high, low, close, volume)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, values)
                inserted += len(batch)
                print(f"批次 {batch_idx + 1}/{total_batches}: 插入 {len(batch)} 条")
            except Exception as e:
                print(f"批次 {batch_idx + 1} 插入失败: {e}")
                # 单条插入作为备选
                for r in batch:
                    try:
                        cursor.execute("""
                            INSERT IGNORE INTO trade (datetime, open, high, low, close, volume)
                            VALUES (%s, %s, %s, %s, %s, %s)
                        """, (r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume']))
                        inserted += 1
                    except Exception as e2:
                        print(f"单条插入失败: {r['datetime']} - {e2}")

            conn.commit()

    return inserted, skipped


def export_to_mysql():
    if not HAS_PYMEM:
        print("需要 pymem 库")
        return

    # 连接MySQL
    print("连接MySQL数据库...")
    conn = get_mysql_connection()
    create_table(conn)

    # 连接isky进程
    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 读取主对象
    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    print(f"DAT_00c90b34 → 主对象: 0x{main_obj:08X}")

    if main_obj == 0:
        print("无法找到主对象")
        pm.close_process()
        conn.close()
        return

    # 读取品种列表
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"品种数量: {variety_count}")
    print(f"品种列表: 0x{variety_list:08X}")

    all_1min_records = []

    # 遍历品种
    for i in range(min(variety_count, 10)):
        variety = read_ptr(pm, variety_list + i * 4)
        if variety == 0:
            continue

        ptr_1fc = read_ptr(pm, variety + 0x1fc)
        if ptr_1fc == 0:
            continue

        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 == 0:
            continue

        head = read_ptr(pm, iVar1 + 0xc)
        if head == 0:
            continue

        print(f"品种[{i}] 0x{variety:08X}: 链表头 0x{head:08X}")

        buffers = traverse_data_chain(pm, head)

        for buf_info in buffers:
            buffer = buf_info['buffer']
            records = read_kline_data(pm, buffer)

            if records:
                records.sort(key=lambda x: x['datetime'])
                print(f"  缓冲区 0x{buffer:08X}: {len(records)} 条记录")
                all_1min_records.extend(records)

    pm.close_process()

    # 写入MySQL
    print(f"\n写入MySQL数据库...")
    inserted, skipped = insert_records(conn, all_1min_records)

    conn.close()

    print(f"\n=== 导出完成 ===")
    print(f"新写入记录: {inserted} 条")
    print(f"跳过重复记录: {skipped} 条")

    if all_1min_records:
        dates = [r['datetime'] for r in all_1min_records]
        unique_dates = sorted(set(dates))
        print(f"时间范围: {min(unique_dates)} ~ {max(unique_dates)}")


if __name__ == "__main__":
    export_to_mysql()