#!/usr/bin/env python3
"""
基于源码分析的1分钟K线数据计算（仅统计昨日记录）
"""

import struct, csv
from pathlib import Path
from datetime import datetime, timedelta, timezone

# 调试开关（关闭调试，仅进行统计）
DEBUG = False

# 导出目录（仅用于错误日志）
EXPORT_DIR = Path.cwd() / "export"
EXPORT_DIR.mkdir(parents=True, exist_ok=True)

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

# ------------------- 工具函数 -------------------
EXCEL_BASE = 25569  # Excel 日期基准（1970‑01‑01 对应的序号）
BEIJING_TZ = timezone(timedelta(hours=8))

def excel_to_beijing(excel_date: float) -> datetime:
    """将 Excel 序号（UTC）转换为 北京时间（UTC+8）。"""
    unix_ts = (excel_date - EXCEL_BASE) * 86400
    dt_utc = datetime.fromtimestamp(unix_ts, tz=timezone.utc)
    return dt_utc.astimezone(BEIJING_TZ)

# ------------------- 主逻辑 -------------------
if not HAS_PYMEM:
    err_path = EXPORT_DIR / "error.txt"
    with open(err_path, "w", encoding="utf-8") as f:
        f.write("pymem 未安装，无法读取内存。请先安装 pymem 包。\n")
    raise SystemExit(1)

TARGET_PROCESS = "isky.exe"

# 初始化进程，捕获错误以便写入日志
try:
    pm = pymem.Pymem(TARGET_PROCESS)
except Exception as e:
    err_path = EXPORT_DIR / "error.txt"
    with open(err_path, "w", encoding="utf-8") as f:
        f.write(f"无法打开进程 {TARGET_PROCESS}: {e}\n")
    raise SystemExit(1)

# 请根据实际逆向结果修改链表头指针的偏移
head_addr = pm.read_int(pm.base_address + 0x00C90B34)  # 示例偏移，需要自行替换

MAX_NODES = 50  # 限制遍历节点数量，提升速度
visited = set()
node = head_addr
all_records = []
period_values = set()

while node and node not in visited and len(visited) < MAX_NODES:
    visited.add(node)
    try:
        period = pm.read_int(node)
        count = pm.read_int(node + 4)
        data_ptr = pm.read_int(node + 8)
        next_ptr = pm.read_int(node + 12)
    except Exception as e:
        err_path = EXPORT_DIR / "error.txt"
        with open(err_path, "a", encoding="utf-8") as f:
            f.write(f"读取节点 {hex(node)} 失败: {e}\n")
        break

    period_values.add(period)

    for i in range(count):
        base = data_ptr + i * 5 * 8
        try:
            excel_dt = pm.read_double(base)
            o = pm.read_double(base + 8)
            h = pm.read_double(base + 16)
            l = pm.read_double(base + 24)
            c = pm.read_double(base + 32)
            v = 0  # 如有 volume 字段请自行调整
        except Exception:
            continue
        all_records.append({
            "excel_dt": excel_dt,
            "o": o,
            "h": h,
            "l": l,
            "c": c,
            "v": v,
            "period": period,
        })
    node = next_ptr

print(f"遍历到的缓冲区数量: {len(visited)}")
print(f"出现的 period 值集合: {sorted(period_values)}")

# 过滤昨日（北京时区）记录，仅保留 period 为 0 或 1
now = datetime.now(BEIJING_TZ)
yesterday_date = (now - timedelta(days=1)).date()

yesterday_records = []
for rec in all_records:
    if rec["period"] not in (0, 1):
        continue
    beijing_dt = excel_to_beijing(rec["excel_dt"]).date()
    if beijing_dt != yesterday_date:
        continue
    yesterday_records.append(rec)

count_yesterday = len(yesterday_records)
print(f"昨日（{yesterday_date}）记录数: {count_yesterday}")

# 如需进一步统计，可在此处添加均值、最大最小等计算
if count_yesterday > 0:
    opens = [r["o"] for r in yesterday_records]
    highs = [r["h"] for r in yesterday_records]
    lows = [r["l"] for r in yesterday_records]
    closes = [r["c"] for r in yesterday_records]
    print(f"Open 均值: {sum(opens)/count_yesterday:.2f}, High 均值: {sum(highs)/count_yesterday:.2f}, Low 均值: {sum(lows)/count_yesterday:.2f}, Close 均值: {sum(closes)/count_yesterday:.2f}")