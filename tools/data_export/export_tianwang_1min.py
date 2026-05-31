#!/usr/bin/env python3
"""
专门提取天王参的1分钟K线数据

运行方法:
python export_tianwang_1min.py
"""

import struct
import csv
from datetime import datetime, timedelta, timezone
from collections import Counter, defaultdict
from pathlib import Path

try:
    import pymem
except ImportError:
    print("错误: 需要安装 pymem")
    print("运行: pip install pymem")
    exit(1)

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel_days):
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

def read_string(pm, addr, max_len=32):
    """读取品种名称字符串"""
    try:
        data = pm.read_bytes(addr, max_len)
        # 找到第一个 \x00 作为结束
        end = data.find(b'\x00')
        if end > 0:
            data = data[:end]
        return data.decode('gbk', errors='ignore').strip()
    except:
        return ""

def read_buffer_all(pm, buffer_addr, max_size=0x100000):
    """
    读取缓冲区全部数据，尽可能多读
    对于 count=-1 的缓冲区，尝试读取最大范围
    """
    stride = 41
    records = []
    
    # 分块读取
    chunk_size = 0x10000
    offset = 0
    all_data = b''
    
    while offset < max_size:
        try:
            chunk = pm.read_bytes(buffer_addr + offset, chunk_size)
            all_data += chunk
            offset += len(chunk)
            if len(chunk) < chunk_size:
                break
        except:
            break
    
    print(f"    读取了 {len(all_data)} 字节 (约 {len(all_data)//stride} 条记录空间)")
    
    # 解析数据
    for i in range(0, len(all_data) - stride, stride):
        try:
            excel = struct.unpack('<d', all_data[i:i+8])[0]
            
            # 时间范围验证 (2026年数据)
            if excel < 45658 or excel > 50000:  # 2026-01-01 ~ 2035
                continue
            
            dt = excel_to_beijing(excel)
            if dt is None:
                continue
            
            o = struct.unpack('<f', all_data[i+8:i+12])[0]
            h = struct.unpack('<f', all_data[i+12:i+16])[0]
            l = struct.unpack('<f', all_data[i+16:i+20])[0]
            c = struct.unpack('<f', all_data[i+20:i+24])[0]
            v = struct.unpack('<f', all_data[i+24:i+28])[0]
            
            # 数据验证
            if o <= 0 or c <= 0 or o > 10000:
                continue
            if h < l:
                continue
            if o == h and h == l and l == c and v <= 0:
                continue
            
            # 时间间隔验证（必须是1分钟）
            records.append({
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'date': dt.strftime('%Y-%m-%d'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })
        except:
            continue
    
    return records

def find_tianwang(pm):
    """找到天王参品种"""
    
    # 读取主对象
    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    
    if main_obj == 0:
        return None, None
    
    # 读取品种列表
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    
    print(f"\n品种总数: {variety_count}")
    
    # 查找天王参
    for i in range(min(variety_count, 20)):
        variety = read_ptr(pm, variety_list + i * 4)
        if variety == 0:
            continue
        
        # 尝试读取品种名称（可能在不同偏移位置）
        # 常见偏移: 0x10, 0x14, 0x18, 0x20, 0x24
        name = ""
        for offset in [0x10, 0x14, 0x18, 0x20, 0x24, 0x28, 0x30]:
            name_addr = read_ptr(pm, variety + offset)
            if name_addr > 0 and name_addr < 0x7fffffff:
                test_name = read_string(pm, name_addr)
                if test_name:
                    name = test_name
                    break
        
        # 也尝试直接从品种对象读取
        if not name:
            name = read_string(pm, variety + 0x10)
        
        print(f"  品种[{i}] 0x{variety:08X}: {name if name else '(未找到名称)'}")
        
        # 检查是否包含"天王"或"参"
        if name and ('天王' in name or '参' in name or '天王参' in name):
            print(f"  ✓ 找到天王参! 品种索引={i}")
            return i, variety
    
    # 如果没找到名称匹配，返回品种[0]和[1]供用户确认
    print(f"\n未找到名称匹配的品种，请确认:")
    return 0, read_ptr(pm, variety_list)

def export_tianwang_1min():
    """导出天王参1分钟K线"""
    
    print("="*60)
    print("提取天王参1分钟K线数据")
    print("="*60)
    
    # 连接进程
    pm = pymem.Pymem("isky.exe")
    print(f"\n进程ID: {pm.process_id}")
    
    # 找到天王参品种
    variety_idx, variety_obj = find_tianwang(pm)
    
    if variety_obj == 0:
        print("错误: 无法找到品种")
        pm.close_process()
        return
    
    print(f"\n目标品种: 品种[{variety_idx}] @ 0x{variety_obj:08X}")
    
    # 读取K线管理器
    ptr_1fc = read_ptr(pm, variety_obj + 0x1fc)
    if ptr_1fc == 0:
        print("错误: 该品种无K线数据")
        pm.close_process()
        return
    
    iVar1 = read_ptr(pm, ptr_1fc + 8)
    if iVar1 == 0:
        print("错误: 无数据链表")
        pm.close_process()
        return
    
    head = read_ptr(pm, iVar1 + 0xc)
    print(f"数据链表头: 0x{head:08X}")
    
    # 遍历链表，只找 period=1 的缓冲区
    all_records = []
    visited = set()
    node = head
    buffer_count = 0
    
    print(f"\n扫描 period=1 的缓冲区:")
    
    while node != 0 and node not in visited and len(visited) < 100:
        visited.add(node)
        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)
        
        if meta != 0:
            period = read_byte(pm, meta + 0x14)
            count = read_int(pm, meta + 0x18)
            buffer = read_ptr(pm, meta + 0x24)
            
            if period == 1 and buffer != 0 and buffer < 0x7fffffff:
                buffer_count += 1
                print(f"\n  缓冲区 #{buffer_count}: 0x{buffer:08X} (count={count})")
                
                # 读取数据
                # 对于 count=-1 或 count 很大，尝试读取最大范围
                if count == -1 or count > 5000:
                    max_size = 0x100000  # 1MB
                else:
                    max_size = min(count * 41 + 1000, 0x100000)
                
                records = read_buffer_all(pm, buffer, max_size)
                
                if records:
                    # 验证时间间隔是否为1分钟
                    records.sort(key=lambda x: x['datetime'])
                    intervals = Counter()
                    
                    for j in range(1, len(records)):
                        t1 = datetime.strptime(records[j-1]['datetime'], '%Y-%m-%d %H:%M:%S')
                        t2 = datetime.strptime(records[j]['datetime'], '%Y-%m-%d %H:%M:%S')
                        diff = int((t2 - t1).total_seconds() / 60)
                        if 0 < diff <= 10:
                            intervals[diff] += 1
                    
                    # 确认是1分钟数据
                    if intervals.get(1, 0) > len(records) * 0.5:
                        print(f"    ✓ 确认1分钟K线: {len(records)} 条")
                        all_records.extend(records)
                    else:
                        print(f"    ⚠️ 非纯1分钟数据: {len(records)} 条")
                        print(f"    时间间隔分布: {dict(intervals)}")
                        # 如果大部分是5分钟，也记录但标注
                        if intervals.get(5, 0) > 10:
                            print(f"    可能是5分钟数据，跳过")
        
        node = next_node
    
    pm.close_process()
    
    # ========== 去重统计 ==========
    print(f"\n{'='*60}")
    print("数据汇总")
    print("="*60)
    
    if not all_records:
        print("未找到任何数据")
        return
    
    # 去重
    seen = set()
    unique = []
    for r in all_records:
        key = r['datetime']
        if key not in seen:
            seen.add(key)
            unique.append(r)
    
    unique.sort(key=lambda x: x['datetime'])
    
    print(f"\n总记录数: {len(all_records)} 条")
    print(f"去重后: {len(unique)} 条")
    
    # 按日期统计
    by_date = Counter(r['date'] for r in unique)
    print(f"\n按日期统计:")
    
    for date in sorted(by_date.keys()):
        count = by_date[date]
        ideal = 390
        pct = count / ideal * 100
        status = "✓" if count >= ideal * 0.9 else "⚠️"
        print(f"  {date}: {count} 条 ({pct:.1f}% of {ideal}) {status}")
    
    # ========== 导出CSV ==========
    output_path = Path(__file__).parent.parent.parent / "data" / "memory-data"
    output_path.mkdir(parents=True, exist_ok=True)
    
    csv_file = output_path / "tianwang_1min.csv"
    
    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in unique:
            writer.writerow({k: r[k] for k in fieldnames})
    
    print(f"\n导出文件: {csv_file}")
    
    # 显示数据样本
    print(f"\n数据样本 (前10条):")
    for r in unique[:10]:
        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")
    
    print(f"\n数据样本 (后10条):")
    for r in unique[-10:]:
        print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")
    
    print(f"\n完成!")

if __name__ == "__main__":
    export_tianwang_1min()