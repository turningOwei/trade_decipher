#!/usr/bin/env python3
"""
验证1分钟K线数据量是否为390条

使用正确的 period==1 过滤，在 Windows 上运行

运行方法:
1. 确保 isky.exe 正在运行
2. 在 Windows PowerShell 中运行:
   python verify_1min_count.py
"""

import struct
from datetime import datetime, timedelta, timezone
from collections import Counter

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

def verify_1min_count():
    """验证1分钟K线数据量"""
    
    print("="*60)
    print("验证1分钟K线数据量 (使用 period==1 过滤)")
    print("="*60)
    
    # 连接进程
    pm = pymem.Pymem("isky.exe")
    print(f"\n进程ID: {pm.process_id}")
    
    # 读取主对象
    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    print(f"DAT_00c90b34 → 主对象: 0x{main_obj:08X}")
    
    if main_obj == 0:
        print("错误: 无法找到主对象")
        pm.close_process()
        return
    
    # 读取品种列表
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"品种数量: {variety_count}")
    print(f"品种列表: 0x{variety_list:08X}")
    
    # 统计 period 类型
    period_stats = Counter()
    buffer_count = 0
    total_records = 0
    
    # 按日期统计
    by_date = Counter()
    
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
        
        # 遍历链表
        visited = set()
        node = head
        
        while node != 0 and node not in visited and len(visited) < 50:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)
            
            if meta != 0:
                # ========== 关键：读取 period 字段 ==========
                period = read_byte(pm, meta + 0x14)
                count = read_int(pm, meta + 0x18)
                buffer = read_ptr(pm, meta + 0x24)
                
                period_stats[period] += 1
                
                if buffer != 0 and buffer < 0x7fffffff:
                    buffer_count += 1
                    
                    # ========== 只处理 period==1 的缓冲区 ==========
                    if period == 1:
                        print(f"品种[{i}] period=1 buffer=0x{buffer:08X} count={count}")
                        
                        # 读取数据验证
                        if count > 0 and count < 10000:
                            try:
                                stride = 41
                                max_size = min(count * stride, 0x80000)
                                data = pm.read_bytes(buffer, max_size)
                                
                                valid_records = 0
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
                                        valid_records += 1
                                        by_date[dt.strftime('%Y-%m-%d')] += 1
                                
                                print(f"  -> 有效记录: {valid_records} 条")
                                total_records += valid_records
                                
                            except Exception as e:
                                print(f"  -> 读取失败: {e}")
            
            node = next_node
    
    pm.close_process()
    
    # ========== 输出统计结果 ==========
    print(f"\n{'='*60}")
    print("统计结果")
    print("="*60)
    
    print(f"\n【Period类型分布】")
    for p, c in sorted(period_stats.items()):
        period_name = {0: "其他", 1: "1分钟", 2: "5分钟", 3: "15分钟", 4: "30分钟", 5: "日K"}
        name = period_name.get(p, f"未知({p})")
        print(f"  period={p} ({name}): {c} 个缓冲区")
    
    print(f"\n【总缓冲区数】: {buffer_count}")
    
    print(f"\n【period=1 的记录统计】")
    print(f"  总记录数: {total_records}")
    
    if by_date:
        print(f"\n【按日期统计】(period=1)")
        for date, count in sorted(by_date.items()):
            print(f"  {date}: {count} 条")
            if count >= 380 and count <= 400:
                print(f"    ✓ 接近理想值390条")
            elif count > 400:
                print(f"    ⚠️ 超过理想值")
            else:
                print(f"    ⚠️ 少于理想值")
    
    # ========== 最终结论 ==========
    print(f"\n{'='*60}")
    print("最终结论")
    print("="*60)
    
    avg_per_day = sum(by_date.values()) / len(by_date) if by_date else 0
    
    if avg_per_day >= 380 and avg_per_day <= 400:
        print(f"\n✓ 平均每日 {avg_per_day:.0f} 条，接近理想值 390 条")
        print(f"  结论: 1分钟K线数据量正确!")
    elif avg_per_day > 0:
        print(f"\n⚠️ 平均每日 {avg_per_day:.0f} 条，与理想值 390 条有差距")
        if avg_per_day < 380:
            print(f"  可能原因: 数据不完整、部分时段缺失")
        else:
            print(f"  可能原因: 包含额外时段数据")
    else:
        print(f"\n❌ 未找到 period=1 的有效数据")
    
    print(f"\n完成!")

if __name__ == "__main__":
    verify_1min_count()