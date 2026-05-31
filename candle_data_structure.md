# 蜡烛图数据结构完整分析报告

## 1. 数据流程概览

```
.DY2 文件 (45字节原始记录)
    │
    ▼ [文件加载]
内存原始区 (AC/AD 标记记录)
    │ 地址范围: 0x05D00000 - 0x08500000
    │
    ▼ [vtable Slot 0xB8: ProcessCandleData]
内存处理区 (41字节 Excel日期记录)
    │ 地址范围: 0x06200000 - 0x06300000
    │ 记录数: 5927条 (3个月历史数据)
    │
    ▼ [显示/分析]
用户界面
```

## 2. 原始记录结构 (45字节, stride=0x2D)

### 2.1 结构定义

```c
#pragma pack(push, 1)
struct RawCandleRecord {
    uint32_t counter;     // +0x00: 步骤计数器 = step * 0x05B05B06
    uint8_t  marker;      // +0x04: 类型标记 0xAC 或 0xAD
    uint8_t  padding[3];  // +0x05: 固定值 0x7B 0xE6 0x40 (float ≈ 7.2)
    float    open;        // +0x08: 开盘价
    float    high;        // +0x0C: 最高价
    float    low;         // +0x10: 最低价
    float    close;       // +0x14: 收盘价
    float    volume;      // +0x18: 成交量
    float    turnover;    // +0x1C: 成交额
    float    field6;      // +0x20: 累计成交量?
    float    field7;      // +0x24: 其他数据
    uint32_t trailer;     // +0x28: 前向引用校验值
    uint8_t  pad_byte;    // +0x2C: 填充字节
};
#pragma pack(pop)
// Total: 45 bytes (0x2D)
```

### 2.2 字段详解

| 偏移 | 大小 | 类型 | 名称 | 示例值 | 说明 |
|------|------|------|------|--------|------|
| 0x00 | 4 | uint32 | counter | 0xB05B05B0 | step × 0x05B05B06 |
| 0x04 | 1 | byte | marker | 0xAC/0xAD | AC=累积, AD=增量 |
| 0x05 | 3 | bytes | padding | 7B E6 40 | 固定标记 |
| 0x08 | 4 | float | open | 1622.00 | 开盘价 |
| 0x0C | 4 | float | high | 1626.00 | 最高价 |
| 0x10 | 4 | float | low | 1618.00 | 最低价 |
| 0x14 | 4 | float | close | 1620.00 | 收盘价 |
| 0x18 | 4 | float | volume | 11613.00 | 成交量 |
| 0x1C | 4 | float | turnover | 18839224.00 | 成交额 |
| 0x20 | 4 | float | field6 | 59004.00 | 累计值 |
| 0x24 | 4 | float | field7 | 变化 | 扩展数据 |
| 0x28 | 4 | uint32 | trailer | 下一步counter的高3字节 | 校验值 |
| 0x2C | 1 | byte | pad | 0x00 | 填充 |

### 2.3 时间编码

**计数器公式:**
```
counter = step × 0x05B05B06 (95,443,718)
step = counter ÷ 95,443,718
```

**步骤到时间映射 (中国A股):**
```
step 0-119  → 09:30-11:29 (上午120分钟)
step 120-239 → 13:00-14:59 (下午120分钟)
```

**示例:**
| step | counter | 时间 |
|------|---------|------|
| 0 | 0x00000000 | 09:30 |
| 31 | 0xB05B05B0 | 10:01 |
| 44 | 0xE38E38E4 | 10:14 |

### 2.4 AC vs AD 标记

| 特征 | AC (0xAC) | AD (0xAD) |
|------|-----------|-----------|
| 含义 | 累积数据 | 增量数据 |
| step范围 | 通常后半段 | 全范围 |
| 记录数 | 较少 (~14) | 较多 (~45) |

## 3. 处理后记录结构 (41字节, stride=0x29)

### 3.1 结构定义

```c
#pragma pack(push, 1)
struct ProcessedCandleRecord {
    double   excel_datetime;  // +0x00: Excel日期时间
    float    open;            // +0x08: 开盘价
    float    high;            // +0x0C: 最高价
    float    low;             // +0x10: 最低价
    float    close;           // +0x14: 收盘价
    float    field5;          // +0x18: (顺序交换)
    float    field6;          // +0x1C: (顺序交换)
    float    field4;          // +0x20: (顺序交换)
    float    extra;           // +0x24: 扩展字段
    uint8_t  status;          // +0x28: 状态字节
};
#pragma pack(pop)
// Total: 41 bytes (0x29)
```

### 3.2 Excel日期编码

**转换公式:**
```c
// 从 Unix 时间戳到 Excel 日期
excel_date = (unix_timestamp - TZ_OFFSET) / 86400.0 + 25569.0

// TZ_OFFSET = 28800 (8小时时区偏移)
// EXCEL_EPOCH = 25569 (1899-12-30 到 1970-01-01 的天数)
```

**示例:**
| datetime | excel_date |
|----------|------------|
| 2026-01-23 09:34:59 | 46045.399306 |
| 2026-01-23 09:40:00 | 46045.402778 |
| 2026-01-23 10:00:00 | 46045.416667 |

### 3.3 字段映射 (原始→处理后)

```
Raw.open    → Proc.open     (偏移 +0x08)
Raw.high    → Proc.high     (偏移 +0x0C)
Raw.low     → Proc.low      (偏移 +0x10)
Raw.close   → Proc.close    (偏移 +0x14)
Raw.field6  → Proc.field4   (顺序交换!)
Raw.volume  → Proc.field5   (顺序交换!)
Raw.field7  → Proc.field6   (顺序交换!)
```

## 4. 内存布局

### 4.1 运行时地址 (PID 5020)

| 区域 | 地址范围 | 内容 |
|------|----------|------|
| VTable | 0x00A0D328 | 64个函数指针 |
| Container | 0x08806020 | 主对象容器 |
| CandleProcessor | 0x05B9BAA0 | 蜡烛处理对象 |
| Config | 0x05B94C08 | 配置数据 |
| Raw Records | 0x05D00000-0x08500000 | AC/AD原始数据 |
| Processed | 0x06200000-0x06300000 | 5927条历史记录 |

### 4.2 处理后数据统计

```
总记录数: 5927
日期范围: 2026-01-23 至 2026-04-30
时间粒度: 5分钟
价格范围: 1610 - 1626 (当前交易品种)
```

## 5. VTable 关键槽位

| 槽位 | 偏移 | 地址 | 名称 | 功能 |
|------|------|------|------|------|
| 34 | +0x88 | 0x005AA360 | FetchCandleRecords | 获取现有数据 |
| 36 | +0x90 | 0x005AA3A0 | NotifyCandleUpdate | 更新通知 |
| 38 | +0x98 | 0x005A89E0 | WriteCandleRecords | 写入记录 |
| 41 | +0xA4 | 0x005AA0D0 | GetTotalRecordCount | 获取记录数 |
| 42 | +0xA8 | 0x005AA130 | LoadRawCandleData | 加载原始数据 |
| 44 | +0xB0 | 0x00591DF0 | CopyRawRecords | 复制原始记录 |
| 46 | +0xB8 | 0x005A9EB0 | ProcessCandleData | **核心处理函数** |

## 6. 数据转换流程

### 6.1 处理管道

```c
// 从 vtable 分析得出的调用链
ProcessCandleData (Slot 0xB8)
  ├── LoadRawCandleData (Slot 0xA8)  // 加载45字节原始记录
  ├── FetchCandleRecords (Slot 0x88) // 获取现有数据用于比较
  ├── MergeCandleRecords (0x005AF160) // 合并41字节记录
  └── WriteCandleRecords (Slot 0x98) // 写入处理后记录
```

### 6.2 时间转换函数 (0x0041C290)

```c
// 输入: 40字节中间记录 (stride=0x28)
// 输出: 41字节处理后记录 (stride=0x29)

void ConvertCandleRecord(
    int32_t* input,      // 原始计数器+字段
    double*  output      // Excel日期+OHLCV
) {
    // 时间转换
    int32_t counter = input[0] - base_counter;
    counter -= 28800;  // 时区偏移
    output[0] = int_to_excel_date(counter);

    // 字段转换 (SSE指令)
    for (int i = 0; i < 7; i++) {
        output[i+1] = (float)input[i+1] / scale_factor;
    }
}
```

## 7. 验证结果

### 7.1 步长验证

| 记录类型 | 预期步长 | 实测步长 | 结果 |
|----------|----------|----------|------|
| 原始 | 45字节 | 45字节 | ✓ |
| 处理后 | 41字节 | 41字节 | ✓ |

### 7.2 时间验证

| Excel值 | 解析时间 | 存储时间 | 误差 |
|---------|----------|----------|------|
| 46045.399306 | 09:34:59 | 09:34:59 | 0秒 |
| 46045.402778 | 09:40:00 | 09:40:00 | 0秒 |

### 7.3 价格验证

原始收盘价集合: {1610, 1612, 1614, 1616, 1618, 1620, 1622, 1624, 1626}
处理后收盘价集合: 包含以上全部
价格重叠: **100%**

## 8. 关键发现

1. **内存中存在完整历史数据**: 5927条记录覆盖2026年1-4月
2. **VTable运行时验证成功**: 地址0x00A0D328完全匹配
3. **数据转换流程清晰**: 原始45字节→处理后41字节
4. **时间编码正确**: step × 0x05B05B06 映射到交易时间
5. **AC/AD双视图**: 同一时间段的不同数据视角

## 9. 下一步分析建议

1. 使用x64dbg在Slot 0xB8设置断点，动态观察处理过程
2. 定位45→40字节转换的具体函数
3. 分析field6/field7的具体含义
4. 研究AC与AD记录的业务逻辑差异

---

**生成时间**: 2026-05-01
**分析工具**: analyze_candles_deep.py, verify_transformation.py, deep_structure_analysis.py
**目标进程**: isky.exe (PID 5020)