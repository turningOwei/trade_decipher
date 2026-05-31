# 从 isky.exe 内存导出蜡烛图数据

## 概述

isky.exe 进程内存中存储了实时蜡烛图数据的两种格式：
1. **原始格式**：45 字节/记录，AC/AD 标记，存在于多处堆区
2. **处理后格式**：41 字节/记录，含 Excel datetime，位于 0x0677xxxx 区域

## 扫描方法

### 方法一：AC/AD 标记扫描（原始格式）

.DY2 文件使用 AC/AD 标记分隔蜡烛记录，内存中保留了相同格式。

**扫描逻辑**：
1. 枚举进程所有 `MEM_COMMIT` 且非可执行的内存区域
2. 在每个区域内搜索 `AC 7B E6 40` 和 `AD 7B E6 40` 4 字节标记
3. 标记前 4 字节为 counter（`step * 0x05B05B06`）
4. 标记后 40 字节为 OHLCV 浮点数据

**原始记录结构（45 字节）**：
```
偏移 | 大小 | 类型   | 含义
-----+------+--------+---------------------------
0x00 | 4    | uint32 | counter (步长 × 95443718)
0x04 | 1    | byte   | 标记 (0xAC 或 0xAD)
0x05 | 3    | byte[] | 填充
0x08 | 4    | float  | open
0x0C | 4    | float  | high
0x10 | 4    | float  | low
0x14 | 4    | float  | close
0x18 | 4    | float  | volume
0x1C | 4    | float  | turnover
0x20 | 4    | float  | field6
0x24 | 4    | float  | field7
0x28 | 4    | float  | field8
```

**步长与时间映射**：
```python
step = round(counter / 95443718)
if step < 120:
    # 上午 09:30 ~ 11:29
    mins = 570 + step  # 09:30 = 570 minutes
else:
    # 下午 13:00 ~ 14:59（跳过午休）
    mins = 780 + (step - 120)
time_str = f"{mins//60:02d}:{mins%60:02d}"
```

**标记含义**：
- `AD 7B E6 40`：完整的 15 分钟 OHLCV 记录（开高低收量）
- `AC 7B E6 40`：仅 1 分钟收盘价更新

### 方法二：Excel 日期扫描（处理后格式）

处理后的数据以 41 字节固定步长（0x29）存储，首字段为 Excel datetime。

**扫描逻辑**：
1. 在内存区域中以 0x29（41 字节）步长扫描
2. 每个位置读取 8 字节 double 值作为 Excel date
3. 过滤范围 45000–47000（2023–2028 年）
4. 验证后续 4 个 float 字段是否为合理的 OHLC 价格（>0 且 <1 亿）

**处理后记录结构（41 字节）**：
```
偏移 | 大小 | 类型   | 含义
-----+------+--------+---------------------------
0x00 | 8    | double | Excel datetime
0x08 | 4    | float  | open
0x0C | 4    | float  | high
0x10 | 4    | float  | low
0x14 | 4    | float  | close
0x18 | 4    | float  | field5 (volume?)
0x1C | 4    | float  | field6 (turnover?)
0x20 | 4    | float  | field4 (顺序交换)
0x24 | 4    | float  | extra
0x28 | 1    | byte   | status
```

**Excel 日期转换**：
```python
def excel_date_to_datetime(excel_date):
    base = datetime.datetime(1899, 12, 30)  # Excel epoch
    days = int(excel_date)
    frac = excel_date - days
    dt = base + datetime.timedelta(days=days)
    seconds = int(frac * 86400)
    dt = dt + datetime.timedelta(seconds=seconds)
    return dt
```

### 方法三：对象字段追踪

通过已知的全局对象定位数据缓冲区。

**对象链**：
```
DAT_00C90B34 (0x00C90B34) → 容器指针
  +0x33D0 → CandleProcessor 对象地址 (0x04F3DA08)
    +0x000 → vtable 指针 (0x00A0D328)
    +0xA48 → 数据缓冲区指针
    +0xA50 → 缓冲区记录数
    +0x294 → 写位置
    +0x06C → 数据源标识
    +0x0B74 → 0x00560200 (DY2 数据起始偏移)
    +0x0B78 → 0x00000002 (股票数量)
```

**股票信息**（位于容器 +0x0094 = 0x0605A9E0）：
```
每只股票包含：
  - 数据源指针
  - 记录数
  - 周期配置
```

## VTable 调用链

```
Slot 0xB8 (0x005A9EB0) — ProcessCandleData
  ├── Slot 0x88 (0x005AA360) → 0x005B34E0 — FetchCandleRecords
  ├── Slot 0xA8 (0x005AA130) → 0x005B2B00 — LoadRawCandleData (MurmurHash)
  ├── Slot 0x98 (0x005A89E0) → Slot 0x9C — WriteCandleRecords
  └── FUN_005AF160 — MergeCandleRecords (0x29 步长合并)

Slot 0xB0 (0x00591DF0) — CopyRawRecords (0x2D 步长复制)
```

## 已知数据区域

| 内存区域 | 内容 | 数量 |
|---|---|---|
| 0x0677xxxx | 处理后蜡烛图（41 字节，Excel datetime） | 418 根 |
| 0x07E0xxxx | 原始 AC/AD 混合数据（Stock 8） | 59 条 |
| 0x0624xxxx | 原始 AD 数据（Stock 3） | 5 条 |
| 0x063Dxxxx | 原始 AD 数据（Stock 6） | 11 条 |
| 0x0627xxxx | 原始 AD 数据（Stock 4） | 2 条 |
| 0x063Bxxxx | 原始 AD 数据（Stock 5） | 1 条 |

## 完整扫描脚本

```python
# export_candles_final.py
# 完整内存扫描流程：
# 1. 枚举所有 MEM_COMMIT 非可执行区域
# 2. 搜索 AC/AD 标记（原始格式）
# 3. 以 0x29 步长扫描 Excel datetime（处理后格式）
# 4. 按地址 proximity 分组股票
# 5. 导出 CSV
```

## 数据验证

- 时间戳对应 A 股交易时段（09:30-11:30, 13:00-15:00, 部分含夜盘到 20:30）
- 15 分钟间隔：09:45, 10:00, 10:15, ..., 16:00
- 每日 17-26 根（半日/全天）
- 价格范围合理（~1600-~1960）
- OHLC 逻辑自洽：low ≤ min(open,close) ≤ max(open,close) ≤ high
