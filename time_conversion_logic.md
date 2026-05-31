# 蜡烛图时间转换完整逻辑（从汇编反编译）

## 核心函数：0x0041C290

这是将原始蜡烛图数据转换为解析后格式的关键函数。

### 输入记录结构（0x28 = 40 字节步长，在 edi 基址）

| 偏移 | 大小 | 类型 | 含义 |
|------|------|------|------|
| +0x00 | 4 | int32 | 时间计数器（秒数，非原始文件 counter） |
| +0x04 | 4 | int32 | field0（需 SSE 转换） |
| +0x08 | 4 | int32 | field1（需 SSE 转换） |
| +0x0C | 4 | int32 | field2（需 SSE 转换） |
| +0x10 | 4 | int32 | field3（需 SSE 转换） |
| +0x14 | 4 | int32 | field4（需 SSE 转换） |
| +0x18 | 4 | int32 | field5（需 SSE 转换） |
| +0x1C | 4 | int32 | field6（需 SSE 转换） |

数据以 **int32 整数**形式存储，通过 SSE 指令 `cvtdq2ps` 转换为浮点数。

### 输出记录结构（0x29 = 41 字节步长，在 esi 基址）

| 偏移 | 大小 | 类型 | 含义 |
|------|------|------|------|
| +0x00 | 8 | double | **Excel 日期时间** |
| +0x08 | 4 | float32 | field0（转换后的浮点值） |
| +0x0C | 4 | float32 | field1 |
| +0x10 | 4 | float32 | field2 |
| +0x14 | 4 | float32 | field3 |
| +0x18 | 4 | float32 | field5（注意顺序变化） |
| +0x1C | 4 | float32 | field6 |
| +0x20 | 4 | float32 | field4（注意顺序变化） |

### 时间转换流程

```c
// 在 0x0041C4AA - 0x0041C534
eax = input_record[0] - base_counter   // 从 [0xb63140] 读取基准计数器
eax = eax - 0x7080                      // 减去 28800 秒（8 小时时区偏移）
call 0x410bd0(eax)                      // 转换为 Excel 日期
// 结果存储在 xmm0（double）

// param_5 == 3 时的特殊处理（0x0041C4E8-0x0041C527）
xmm0 = xmm0 + [0xb63550]                // 加 0.5（四舍五入）
eax = cvttsd2si(xmm0)                   // 截断取整
call 0x410bb0(eax)                      // 转回 double
```

### 转换公式

```
excel_date = int_to_date(counter - 28800)
if param_5 == 3:
    excel_date = round(excel_date)
```

其中 `int_to_date()` 通过 C 运行时 `_localtime` 系列函数实现。

### 字段转换流程

```c
// 在 0x0041C3B6-0x0041C407
// 每个字段: int32 → SSE → float32
// 除以 xmm1（缩放因子）
lea ecx, [edi + edi*4]
dec edi
movd xmm0, [edx + ecx*8 + 4]    // 读取 int32 字段
cvtdq2ps xmm0, xmm0              // int → float 转换
divss xmm0, xmm1                 // 除以缩放因子
movss [eax + 8], xmm0            // 存储到输出

// 7 个字段依次转换，存储到输出记录的不同偏移
```

### 循环结构

```c
// 0x0041C487 - 0x0041C71D
for (ecx = 0; ecx < record_count; ecx++) {
    input_ptr = edi + ecx * 0x28;   // 0x28 步长
    output_ptr = esi + ecx * 0x29;   // 0x29 步长
    
    // 时间转换
    counter = input_ptr[0] - base_counter;
    counter = counter - 0x7080;
    output_ptr[0..7] = int_to_date(counter);
    
    // 字段转换（7 个 float 字段）
    for (i = 0; i < 7; i++) {
        float_val = (float)input_ptr[1 + i] / scale_factor;
        output_ptr[offset_map[i]] = float_val;
    }
}
```

## 关键发现

### 1. 文件记录 ≠ 内存中间记录

.DY2 文件中的原始记录（45 字节，AC/AD 标记）**不是**直接传给时间转换函数的。
存在一个中间的 40 字节记录格式，其中的计数器是**秒数**（非 `step * 0x05B05B06`）。

### 2. VTable 驱动的转换流水线（已找到）

从 .DY2 文件原始格式到处理后的格式，转换通过 vtable 完成：

```
.DY2 文件 (45字节 AC/AD 记录)
  │
  ▼
[Slot 0xA8: LoadRawCandleData, 0x005AA130]
  → 委托给 0x005B2B00：哈希表查找 (MurmurHash 风格, 常量 0xCC9E2D51)
  → 哈希表位于对象 +0x310，步长 0x5C (92 字节)
  → 返回记录数量
  │
  ▼
[Slot 0xB0: CopyRawRecords, 0x00591DF0]
  → 复制 45 字节 (0x2D 步长) 原始记录到缓冲区
  → 使用 lock cmpxchg 原子锁保证线程安全
  → 返回复制的记录数
  │
  ▼
[Slot 0xB8: ProcessCandleData, 0x005A9EB0] ← 核心处理函数
  │
  ├── [Slot 0x88: FetchCandleRecords, 0x005AA360]
  │     → 委托给 0x005B34E0，获取现有数据用于比较
  │
  ├── [FUN_005af160: MergeCandleRecords]
  │     → 合并 41 字节 (0x29 步长) 处理后的记录
  │     → 按 Excel 日期时间戳排序比较
  │
  └── [Slot 0x98: WriteCandleRecords, 0x005A89E0]
        → 委托给 vtable+0x9C (slot 39)
        → 写入处理后的记录
  │
  ▼
内存 (41 字节处理后记录)
  │
  ▼
[0x0041C290: 时间转换函数]
  → 输入：40 字节记录 (0x28 步长)
  → 输出：41 字节记录 (0x29 步长)
  → 包含 SSE 浮点转换和 Excel 日期编码
```

### 3. 仍然缺失的环节

45 字节原始记录 → 40 字节中间记录的转换仍未精确定位。
这个转换可能：
- 在 0x005B2B00 (哈希表查找) 内部完成
- 在程序启动时由某个初始化函数处理
- 涉及文件 I/O 层（从 .DY2 文件读取并解析）

### 4. 函数调用链

```
0x0041C290（主转换函数）
  → 0x004110E0（记录初始化）
  → 0x00410920（Excel 日期格式验证）
  → 0x00410C40（日期字段设置）
  → 0x00410BD0（秒数 → SYSTEMTIME → double）
  → 0x0041F3A0（数据写入/缓冲）
  → 0x0041B260（SEH 异常处理）

vtable 调用链（更高层）：
Slot 0xB8 (ProcessCandleData, 0x005A9EB0)
  → Slot 0x88 (FetchCandleRecords, 0x005AA360 → 0x005B34E0)
  → Slot 0xA8 (LoadRawCandleData, 0x005AA130 → 0x005B2B00)
  → Slot 0x98 (WriteCandleRecords, 0x005A89E0 → Slot 0x9C)
  → FUN_005af160 (MergeCandleRecords)
```

## 下一步

按照用户提出的工作流程：
1. ~~找到 vtable~~ — 已完成，vtable 位于 0x00A0D328，64 个槽位
2. ~~给虚函数 slot 命名~~ — 关键槽位已命名（见 vtable_analysis.md）
3. **x64dbg 动态验证** — 在 slot 0xB8 调用处设置断点，验证 this 指针和 vtable
4. **定位 45→40 字节转换** — 追踪 0x005B2B00 或程序启动时的初始化逻辑
5. **修正结构体** — 基于 vtable 布局和对象字段引用手动构建 class 定义
