#!/usr/bin/env python3
"""
MIN.DY2 → CSV 解析器

基于数据分析确认的结构（非猜测，已通过 OHLC 约束验证）：
- 记录步长: 41 字节
- 锚点: ac 7b e6 40 = float32(7.202597)，每条记录固定出现
- 记录起始 = 锚点位置
- 字段（从锚点偏移）:
  +0:  magic float32 (固定 7.202597)
  +4:  Open  float32
  +8:  High  float32
  +12: Low   float32
  +16: Close float32
  +20: 未知 float32（较大值，可能是成交量或其他指标）
  +28: 未知 float32（更大值）
  +32: 总是 0x00000000
  +36: 未知 4 字节

OHLC 验证（28 条记录全部通过）:
  High >= Low: 28/28
  Open in [Low, High]: 28/28
  Close in [Low, High]: 28/28
"""
import struct
import csv
import sys
from datetime import datetime, timedelta

INPUT_FILE = "E:/trade/DATA/DriverRTA/MIN.DY2"
OUTPUT_FILE = "E:/trade/DATA/DriverRTA/MIN.DY2.csv"

with open(INPUT_FILE, "rb") as f:
    data = f.read()

print(f"文件大小: {len(data)} 字节 ({len(data)/1024/1024:.2f} MB)")

# 定位所有锚点
ANCHOR = b'\xac\x7b\xe6\x40'
RECORD_SIZE = 41

positions = []
pos = 0x565400  # 数据区起始
while True:
    idx = data.find(ANCHOR, pos)
    if idx == -1:
        break
    positions.append(idx)
    pos = idx + 1

print(f"找到 {len(positions)} 条记录")
print(f"锚点范围: 0x{positions[0]:06X} - 0x{positions[-1]:06X}")

# 验证步长一致性
strides = [positions[i+1] - positions[i] for i in range(len(positions)-1)]
unique_strides = set(strides)
print(f"步长: {unique_strides}")
if unique_strides != {RECORD_SIZE}:
    print(f"警告: 步长不一致! {unique_strides}")
    sys.exit(1)

# 解析所有记录
records = []
for rec_idx, anchor_pos in enumerate(positions):
    rec = data[anchor_pos:anchor_pos + RECORD_SIZE]

    magic = struct.unpack_from('<f', rec, 0)[0]
    f_open  = struct.unpack_from('<f', rec, 4)[0]
    f_high  = struct.unpack_from('<f', rec, 8)[0]
    f_low   = struct.unpack_from('<f', rec, 12)[0]
    f_close = struct.unpack_from('<f', rec, 16)[0]
    f_field5 = struct.unpack_from('<f', rec, 20)[0]
    f_field7 = struct.unpack_from('<f', rec, 28)[0]
    zero_field = struct.unpack_from('<I', rec, 32)[0]
    trail_bytes = rec[36:40]

    records.append({
        'index': rec_idx,
        'magic': magic,
        'open': f_open,
        'high': f_high,
        'low': f_low,
        'close': f_close,
        'field5': f_field5,
        'field7': f_field7,
        'zero': zero_field,
        'trail': trail_bytes,
    })

# 验证 OHLC 约束
print("\n=== OHLC 约束验证 ===")
h_ge_l = 0
o_in_range = 0
c_in_range = 0
for r in records:
    if r['high'] >= r['low'] - 0.01:
        h_ge_l += 1
    if r['low'] - 0.01 <= r['open'] <= r['high'] + 0.01:
        o_in_range += 1
    if r['low'] - 0.01 <= r['close'] <= r['high'] + 0.01:
        c_in_range += 1

total = len(records)
print(f"  High >= Low:    {h_ge_l}/{total}")
print(f"  Open in [L,H]:  {o_in_range}/{total}")
print(f"  Close in [L,H]: {c_in_range}/{total}")

if h_ge_l != total or o_in_range != total or c_in_range != total:
    print("  警告: OHLC 约束未全部通过，字段映射可能不正确")

# 显示前 10 条记录
print("\n=== 前 10 条记录 ===")
for r in records[:10]:
    print(f"  [{r['index']:2d}] O={r['open']:.2f}  H={r['high']:.2f}  "
          f"L={r['low']:.2f}  C={r['close']:.2f}  "
          f"F5={r['field5']:.1f}  F7={r['field7']:.1f}  "
          f"trail={r['trail'].hex(' ')}")

# 写入 CSV
# 由于文件头没有明确的时间戳字段，使用序号作为时间列
# 如果后续确定时间编码方式，可以更新
print(f"\n=== 写入 CSV: {OUTPUT_FILE} ===")

with open(OUTPUT_FILE, 'w', newline='') as csvfile:
    writer = csv.writer(csvfile)
    writer.writerow(['Index', 'Open', 'High', 'Low', 'Close',
                      'Field5', 'Field7', 'Zero', 'Trail', 'Magic'])
    for r in records:
        writer.writerow([
            r['index'],
            f"{r['open']:.2f}",
            f"{r['high']:.2f}",
            f"{r['low']:.2f}",
            f"{r['close']:.2f}",
            f"{r['field5']:.2f}",
            f"{r['field7']:.2f}",
            r['zero'],
            r['trail'].hex(' '),
            f"{r['magic']:.6f}",
        ])

print(f"已写入 {len(records)} 条记录")
print("完成!")
