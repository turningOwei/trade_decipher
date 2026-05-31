#!/usr/bin/env python3
"""
MIN.DY2 直接解析器 — 基于已确认的 41 字节记录结构。

前提（全部来自之前的源码/数据分析，非猜测）：
1. isky_unpacked.exe 无法解析 MIN.DY2（fread bug + 硬编码偏移不匹配）
2. MIN.DY2 数据区从 0x565400 开始
3. 记录步长 = 41 字节（锚点 ac 7b e6 40 的间隔）
4. 锚点 = float32(7.202597)，在每条记录中的偏移固定
5. 记录中包含多个 float32 价格值，范围 ~1600-2000

本脚本通过 OHLC 约束验证来确认字段映射：
  - High >= Low（必须成立）
  - Open, Close 在 [Low, High] 范围内（通常成立）
"""
import struct
from datetime import datetime

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print("=" * 80)
print("MIN.DY2 直接解析 — 41 字节记录")
print("=" * 80)

# ============================================================
# 步骤1：定位锚点，确认记录起始偏移
# ============================================================
anchor = b'\xac\x7b\xe6\x40'

# 找到数据区所有锚点
anchor_positions = []
pos = 0x565400
while True:
    idx = data.find(anchor, pos)
    if idx == -1:
        break
    anchor_positions.append(idx)
    pos = idx + 1

print(f"\n锚点总数: {len(anchor_positions)}")
print(f"第一个锚点: 0x{anchor_positions[0]:06X}")
print(f"最后一个锚点: 0x{anchor_positions[-1]:06X}")

# 验证步长
if len(anchor_positions) >= 2:
    strides = [anchor_positions[i+1] - anchor_positions[i] for i in range(min(10, len(anchor_positions)-1))]
    print(f"前10个步长: {[s for s in strides]}")
    stride = strides[0]
    print(f"记录步长: {stride} 字节")

# ============================================================
# 步骤2：确定锚点在记录内的偏移
# 方法：查看锚点前的字节，找到记录起始（从全零到数据的过渡）
# ============================================================
first_anchor = anchor_positions[0]
print(f"\n=== 第一个锚点前的字节 (0x{first_anchor-32:06X} - 0x{first_anchor:06X}) ===")
for i in range(first_anchor - 32, first_anchor, 4):
    u32 = struct.unpack_from('<I', data, i)[0]
    f32 = struct.unpack_from('<f', data, i)[0]
    h = data[i:i+4].hex(' ')
    print(f"  0x{i:06X}: {h}  u32={u32:10d}  f32={f32:.6f}")

# 找记录起始：锚点前第一个非零区域
# 从锚点往前扫，找到从 00 到非 00 的边界
print(f"\n=== 寻找记录起始边界 ===")
for lookback in range(1, 80):
    byte_val = data[first_anchor - lookback]
    if byte_val == 0:
        # 检查之前是否都是零
        all_zero = all(data[first_anchor - lookback - k] == 0 for k in range(min(8, lookback)))
        if all_zero and lookback > 4:
            print(f"  零区结束于 0x{first_anchor - lookback:06X} (回退 {lookback} 字节)")
            # 记录起始可能是这里
            break

# ============================================================
# 步骤3：用 OHLC 约束确定字段映射
# 枚举所有 4-byte float32 偏移组合，测试 OHLC 约束
# ============================================================
print(f"\n=== OHLC 字段映射验证 ===")
print(f"测试所有可能的 {stride}-byte 记录内的 4-byte float32 字段\n")

# 解析所有记录的 float32 值
num_records = len(anchor_positions)
num_fields = stride  # 每条记录的字节数
fields_per_record = stride // 4  # 4-byte 字段数

# 找到锚点在记录中的字段索引
anchor_field_idx = -1
rec_start = first_anchor - (first_anchor % stride) if first_anchor % stride < 20 else first_anchor - (first_anchor % stride) + stride

# 更简单的方法：直接用锚点位置确定字段偏移
# 对每条记录，字段 i 在 anchor_positions[j] + (i - anchor_field_idx) * 4

# 先确定锚点字段偏移：anchor 在记录内第几个 4-byte
# 从记录起始（锚点往前找合理的起始点）开始
# 假设记录起始 = 第一个锚点对齐到 stride 边界

# 尝试：记录起始 = 锚点位置 - X，X 在 [0, stride) 范围内
# 对所有候选 X，检查候选记录中哪些 4-byte 字段满足 OHLC 约束

best_X = 0
best_score = 0
best_mapping = None

for record_start_offset in range(0, stride, 4):
    rec_base = first_anchor - record_start_offset

    # 解析前 100 条记录的字段
    candidate_fields = []
    for field_idx in range(0, stride // 4):
        offset = rec_base + field_idx * 4
        values = []
        valid = True
        for rec_idx in range(min(100, num_records)):
            pos = offset + rec_idx * stride
            if pos + 4 > len(data):
                valid = False
                break
            f32 = struct.unpack_from('<f', data, pos)[0]
            if f32 != f32:  # NaN check
                valid = False
                break
            values.append(f32)

        if valid and len(values) >= 50:
            # 检查这个字段是否有意义（非零、非极端值）
            non_zero = sum(1 for v in values if abs(v) > 0.001)
            reasonable = sum(1 for v in values if 0.01 < abs(v) < 100000)
            if reasonable > len(values) * 0.5:
                candidate_fields.append((field_idx, values, non_zero, reasonable))

    # 在候选字段中寻找 OHLC 组合
    # O, H, L, C 应该满足：H >= L, O in [L,H], C in [L,H]
    price_fields = [(fi, vals) for fi, vals, nz, r in candidate_fields
                    if r > 50 and all(0.1 < abs(v) < 50000 for v in vals[:20])]

    for oi in range(len(price_fields)):
        for hi in range(len(price_fields)):
            for li in range(len(price_fields)):
                for ci in range(len(price_fields)):
                    if len({oi, hi, li, ci}) < 4:
                        continue
                    o_vals = price_fields[oi][1]
                    h_vals = price_fields[hi][1]
                    l_vals = price_fields[li][1]
                    c_vals = price_fields[ci][1]

                    h_ge_l = sum(1 for h, l in zip(h_vals, l_vals) if h >= l - 0.001)
                    o_in_range = sum(1 for o, h, l in zip(o_vals, h_vals, l_vals)
                                    if l - 0.01 <= o <= h + 0.01)
                    c_in_range = sum(1 for c, h, l in zip(c_vals, h_vals, l_vals)
                                    if l - 0.01 <= c <= h + 0.01)

                    score = h_ge_l + o_in_range + c_in_range

                    if score > best_score:
                        best_score = score
                        best_X = record_start_offset
                        best_mapping = {
                            'O': price_fields[oi][0],
                            'H': price_fields[hi][0],
                            'L': price_fields[li][0],
                            'C': price_fields[ci][0],
                        }
                        best_details = {
                            'H>=L': h_ge_l,
                            'O_in': o_in_range,
                            'C_in': c_in_range,
                            'total': len(o_vals),
                        }

if best_mapping:
    print(f"最佳映射 (record_start = anchor - {best_X}):")
    print(f"  Open  = field +{best_mapping['O']*4}  (记录内偏移)")
    print(f"  High  = field +{best_mapping['H']*4}")
    print(f"  Low   = field +{best_mapping['L']*4}")
    print(f"  Close = field +{best_mapping['C']*4}")
    print(f"  约束验证:")
    print(f"    High >= Low: {best_details['H>=L']}/{best_details['total']}")
    print(f"    Open in [L,H]: {best_details['O_in']}/{best_details['total']}")
    print(f"    Close in [L,H]: {best_details['C_in']}/{best_details['total']}")
else:
    print("未找到满足 OHLC 约束的字段组合")
