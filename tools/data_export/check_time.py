#!/usr/bin/env python3
"""
检查并修正时间转换问题
A股交易时间: 09:30-11:30, 13:00-15:00
"""

import struct
from datetime import datetime, timezone, timedelta

# 测试不同的时间转换公式
EXCEL_BASE = 25569  # 1970-01-01 Excel天数

def method1(excel_days):
    """原方法: unix_ts = (excel - 25569) * 86400 + 28800"""
    unix_ts = (excel_days - EXCEL_BASE) * 86400 + 28800
    return datetime.fromtimestamp(unix_ts)

def method2(excel_days):
    """方法2: unix_ts = (excel - 25569) * 86400 (UTC)"""
    unix_ts = (excel_days - EXCEL_BASE) * 86400
    return datetime.fromtimestamp(unix_ts)

def method3(excel_days):
    """方法3: 考虑Excel 1900日期bug"""
    # Excel有bug，认为1900-02-29存在，所以需要调整
    unix_ts = (excel_days - EXCEL_BASE - 1) * 86400
    return datetime.fromtimestamp(unix_ts)

def method4(excel_days):
    """方法4: 北京时间直接转换"""
    unix_ts = (excel_days - EXCEL_BASE) * 86400
    # 如果存储的是北京时间戳，需要减8小时得到UTC
    dt_utc = datetime.utcfromtimestamp(unix_ts)
    dt_beijing = dt_utc + timedelta(hours=8)
    return dt_beijing

# 测试数据
test_excel_values = [
    46045.399305555555,  # 第一条记录
    46045.40277777778,
    46045.40625,
]

print("=== 时间转换测试 ===")
print("\n测试Excel值: 46045.399305555555")

for i, excel_val in enumerate(test_excel_values):
    print(f"\n记录 {i+1}: Excel = {excel_val}")
    print(f"  方法1 (原): {method1(excel_val)}")
    print(f"  方法2 (UTC): {method2(excel_val)}")
    print(f"  方法3 (Excel bug): {method3(excel_val)}")
    print(f"  方法4 (北京): {method4(excel_val)}")

# 分析原始数据中的时间模式
print("\n=== 分析原始hex数据 ===")

# 从第一条记录的hex分析
raw_hex = "c7711cc7ac7be640"
raw_bytes = bytes.fromhex(raw_hex)
excel_raw = struct.unpack('<d', raw_bytes)[0]
print(f"原始hex: {raw_hex}")
print(f"解析double: {excel_raw}")

# 反向分析：如果时间是 2026-01-24 09:35:00 (北京时间)
target_dt = datetime(2026, 1, 24, 9, 35, 0)
target_unix = target_dt.timestamp()
target_excel_utc = target_unix / 86400 + EXCEL_BASE
target_excel_beijing = (target_unix - 28800) / 86400 + EXCEL_BASE

print(f"\n目标时间: 2026-01-24 09:35:00")
print(f"  Unix timestamp: {target_unix}")
print(f"  Excel (UTC): {target_excel_utc}")
print(f"  Excel (北京偏移): {target_excel_beijing}")

# 检查当前数据的实际时间含义
print("\n=== 当前数据时间分析 ===")
current_excel = 46045.399305555555
current_unix_method1 = (current_excel - EXCEL_BASE) * 86400 + 28800
current_unix_method2 = (current_excel - EXCEL_BASE) * 86400

dt1 = datetime.fromtimestamp(current_unix_method1)
dt2 = datetime.fromtimestamp(current_unix_method2)

print(f"当前Excel值: {current_excel}")
print(f"  方法1结果: {dt1} (凌晨)")
print(f"  方法2结果: {dt2} (应该是北京时间)")

# 正确的转换应该是:
# 如果数据存储时已经考虑了北京时间偏移
# 那么读取时应该: unix_ts = (excel - 25569) * 86400
# 显示时转换为北京时间

print("\n=== 正确转换 ===")
# 检查46045是什么日期
days_from_base = current_excel - EXCEL_BASE
seconds = days_from_base * 86400
dt_correct = datetime.utcfromtimestamp(seconds)
dt_beijing = dt_correct + timedelta(hours=8)
print(f"Excel {current_excel} 对应:")
print(f"  UTC时间: {dt_correct}")
print(f"  北京时间: {dt_beijing}")