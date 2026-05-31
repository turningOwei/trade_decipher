# 精确源码分析报告 — isky_unpacked.exe 数据处理流程（V2）

> 基于 Capstone 反汇编，所有结论均有对应的指令地址支撑。**不做任何猜测**。

## 1. 入口点 (0x406339-0x406490)

### 函数签名
```
函数有4个参数: [ebp+8], [ebp+0xC], [ebp+0x10], [ebp+0x14]
推测: 文件路径 + 打开模式参数
```

### 关键指令序列

```
0x40635F: [ebp-0x1C] = 0xC9EBF8           ; 记录缓冲区指针
0x40638A: call 0x407B11                   ; 打开文件 → eax = 文件句柄
0x40638F: [0xC9EB5C] = eax                ; 存储文件句柄

; 清零多个全局变量块 (循环4次，每次0x60字节)
0x4063F9-0x40640D: memset([0xC9EBF8], 0, 0x180)
                memset([0xC9ED80], 0, 0xC)
                memset([0xC9EDB0], 0, 0xC)
                memset([0xC9EDE0], 0, 0xC)

0x40641E: call 0x404D9E(0xC9ED80, 0xC9EDB0, 0xC9EDE0)  ; 初始化3个结构

0x40642F: call 0x969D06(0x10000)          ; 分配65536字节 → eax = 缓冲指针
0x406435: [0xC9EB58] = eax                ; 存储文件数据缓冲地址

0x406443: [0xC9EB60] = 0   ; 当前位置 (position)
0x406449: [0xC9EB64] = 0   ; 数据大小 (size)
0x40644F: [0xC9EB68] = 0   ; 文件偏移 (file_offset)
0x406455: [0xC9EBF0] = 0   ; 数据偏移 (data_offset)
0x40645B: [0xC9EB78] = 0   ; 错误标志
0x406461: [0xC9EB24] = 0   ; 计数器

0x406477: call 0x4058AD(1, &local_var, edi, 1)  ; 主处理函数
```

### 关键观察
- **[0xC9EB58] 缓冲分配了但数据未初始化** — 数据在运行时通过 0x406FB2 读入
- **首次进入主循环时 position=0, size=0** — 会立即触发 0x406FB2 读取文件

## 2. 文件读取函数 (0x406FB2-0x407056)

### 完整流程

```
0x406FB2: eax = [0xC9EB60]                ; position
0x406FB7: eax -= [0xC9EB68]               ; seek_offset = position - file_offset
0x406FC1: push 1                          ; count = 1
0x406FC3: push 0                          ; whence = SEEK_SET
0x406FC4: push eax                        ; offset
0x406FC5: push [0xC9EB5C]                ; file handle
0x406FCB: call [0xC9EB88]                ; fseek(handle, offset, SEEK_SET)

0x406FD1: push 0                          ; 参数1
0x406FD2: push &0xC9EB68                  ; &bytes_read
0x406FD7: push 0x10000                    ; size = 65536
0x406FDC: push [0xC9EB58]                ; buffer
0x406FE2: push [0xC9EB5C]                ; file handle
0x406FE8: call [0xC9EAA8]                ; fread(handle, buffer, 0x10000, &bytes_read)

0x406FFF: eax = [0xC9EB68]               ; bytes_read
0x407004: cmp eax, 0                      ; 检查是否读到数据
0x407006: jne 0x407030                    ; 如果读到数据 → 更新状态
0x407008: cmp [0xCA15DC], 0              ; 检查某个全局标志
0x407010: cmp [0xC9EB24], 0              ; 检查计数器
0x407016: jle 0x407024                    ; 如果计数器 <= 0 → 错误
0x407018: [0xC9EB78] = 0xFFFFFF9B        ; 错误码 -101
0x407027: call [0xCA15DC]                ; 错误处理

; 正常路径 (读到数据):
0x407030: [0xC9EB64] = eax               ; size = bytes_read
0x407036: [0xC9EBF0] += ecx              ; data_offset += old_position
0x407041: ecx = eax - 0x20               ; ecx = bytes_read - 32
0x407044: cmp ecx, 0
0x407046: jle 0x40704E
0x407048: [0xC9EB64] = ecx               ; size = bytes_read - 32 (减去尾部安全边界)
0x40704E: [0xC9EB60] = 0                 ; position = 0 (重置位置)
```

### 读取语义
- 从文件当前位置读取最多 **0x10000 (65536) 字节**到缓冲
- 实际可用大小 = bytes_read - 0x20（减去32字节安全边界）
- position 重置为 0，主循环从缓冲开头重新扫描

## 3. 主循环 (0x4058C4-0x406081)

### 循环结构

```
0x4058C7: cmp [0xC9EB60], [0xC9EB64]     ; position < size?
0x4058D2: jl 0x4058E6                     ; 是 → 继续处理
0x4058D4: call 0x406FB2                   ; 否 → 读更多数据
0x4058D9: cmp [0xC9EB78], -0x65          ; 检查错误
0x4058E0: je 0x406076                     ; 有错误 → 退出

; 处理当前字节
0x4058E6: eax = [0xC9EB58]               ; buffer 基址
0x4058EB: edx = [0xC9EB60]               ; position
0x4058F1: cmp byte [eax+edx], 0xFF       ; 当前字节 == 0xFF?
0x4058F5: esi = eax + edx                ; esi = 当前数据指针
0x4058F8: jne 0x405BD5                    ; 不是 0xFF → 单字节推进
```

### 类型分发 (当 byte == 0xFF)

读取 `word[esi]`（0xFF位置的字，小端序）→ eax，进行精确匹配：

| word[esi] 值 | 跳转目标 | 行为 |
|-------------|---------|------|
| 0xFF | 0x405AE7 | ebx++ (跳过1字节) |
| 0x1FF | 0x405AE7 | ebx++ |
| 0xC0FF | 0x4059B9 | 记录元数据解析 |
| 0xC1FF | 0x4059B9 | 记录元数据解析 |
| 0xC2FF | 0x4059B9 | 记录元数据解析 |
| 0xC3FF | 0x4059B9 | 记录元数据解析 |
| 0xCAFF | 0x4059B9 | 记录元数据解析 |
| 0xCBFF | 0x4059B9 | 记录元数据解析 |
| 0xD0FF | 0x405AE7 | ebx+=2 (跳过2字节) |
| 0xD1FF | 0x405AE7 | ebx+=2 |
| 0xD2FF | 0x405AE7 | ebx+=2 |
| 0xD3FF | 0x405AE7 | ebx+=2 |
| 0xD4FF | 0x405AE7 | ebx+=2 |
| 0xD5FF | 0x405AE7 | ebx+=2 |
| 0xD6FF | 0x405AE7 | ebx+=2 |
| 0xD7FF | 0x405AE7 | ebx+=2 |
| 0xD8FF | 0x405AE7 | ebx+=2 |
| 0xD9FF | 0x405AE7 | ebx+=2 |
| 0xDAFF | 0x405F34 | **复杂子记录处理器** |
| 0xE0FF | 0x405DA9 | 字符串比较/股票元数据 |
| 0xE1FF | 0x405C55 | 数据处理器 |
| 0xEEFF | 0x405BE1 | 数据处理器 |
| 0xFFFF | 0x405BD5 | ebx++ (跳过1字节) |
| **其他** | 0x405B25 | **二级检查** |

### 二级检查 (0x405B25)

```
0x405B25: cmp [0xC9EFFC], 6              ; 检查全局标志
0x405B2C: jne 0x405B3F                    ; != 6 → 跳过
0x405B2E: ax = word [esi]                ; 再读 word[esi]
0x405B31: cmp ax, 0x2FF                   ; 必须 >= 0x2FF
0x405B35: jb 0x405B3F                     ; < 0x2FF → 跳过
0x405B37: cmp ax, 0xBFFF                  ; 必须 <= 0xBFFF
0x405B3B: ja 0x405B3F                     ; > 0xBFFF → 跳过
0x405B3D: ebx = 0                         ; 通过 → 继续处理
```

通过二级检查后 (0x405B4E):
```
0x405B4E: cmp word[esi], 0xC4FF          ; 检查 0xC4FF
0x405B56: je 0x405BB2                     ; → 调用 0x405164
0x405B58: cmp word[esi], 0xDBFF          ; 检查 0xDBFF
0x405B5D: je 0x405B94                     ; → 调用 0x404DDF
0x405B5F: cmp word[esi], 0xDDFF          ; 检查 0xDDFF
0x405B64: jne 0x405EF8                    ; 不匹配 → 直接推进位置
```

### 推进位置 (0x405EF8)

```
0x405EF8: eax = [0xC9EB60]               ; position
0x405EFD: eax += ebx + 2                  ; position += skip_amount + 2
0x405F01: [0xC9EB60] = eax               ; 更新位置
0x405F06: jmp 0x4058C7                    ; 回到循环开始
```

### 非 0xFF 字节 (0x405BD5)

```
0x405BD5: edx++                           ; position++
0x405BD6: [0xC9EB60] = edx               ; 更新位置
0x405BDC: jmp 0x4058C7                    ; 回到循环
```

## 4. 记录元数据解析 (0x4059B9)

处理 0xC0FF-0xC3FF, 0xCAFF, 0xCBFF 标记:

```
0x4059B9: eax >>= 8                       ; 类型 = 标记类型 >> 8 (0xC0-0xCB)
0x4059BC: cmp eax, 0xC0                   ; 检查范围
0x4059C1: jb 0x4059D4
0x4059C3: cmp eax, 0xCB
0x4059C8: ja 0x4059D4
0x4059CA: edi = [ebp+8]                   ; 输出结构体指针
0x4059CD: eax &= 0xF                      ; field_type = type & 0xF
0x4059D0: [edi] = eax                     ; 存储 field_type

0x4059D7: eax = byte [esi+4]             ; 读取字段数
0x4059DB: [edi+0x10] = eax               ; 存储字段数

0x4059DE: ax = word [esi+5]              ; 读取数据大小 (LE)
0x4059E4-0x4059EF: 字节交换 → ecx
0x4059F1: [edi+8] = ecx                   ; 存储数据大小

0x4059F6: ax = word [esi+7]              ; 读取偏移 (LE)
0x4059FD-0x405A05: 字节交换 → ecx
0x405A07: [edi+4] = ecx                   ; 存储偏移

0x405A0A: eax = byte [esi+9]             ; 读取步长参数
0x405A0E: [edi+0xC] = eax                ; 存储步长参数

0x405A11: cmp byte [esi+9], 4            ; 步长 > 4?
0x405A15: ja 0x405F0B                     ; 是 → 错误

0x405A1B-0x405A2A: 计算步长: if(步长<=4) step=0x10 else step=8
0x405A2A: [edi+0x24] = eax               ; 存储计算后的步长
```

### 记录结构 (输出, 0x28 字节)
```
[edi+0x00]: field_type (dword, type & 0xF)
[edi+0x04]: offset (dword, 字节交换后)
[edi+0x08]: data_size (dword, 字节交换后)
[edi+0x0C]: step_param (dword, byte[esi+9])
[edi+0x10]: field_count (dword, byte[esi+4])
[edi+0x24]: stride (dword, 8 或 0x10)
```

### 循环解析子字段 (0x405A33-0x405A8A)

```
循环 [byte[esi+9]] 次:
  [0xC9ED80 + i*0x60 + 0x2E] = byte[esi+0xC + i*3 - 2]  ; 字段类型码
  [0xC9ED80 + i*0x60] = byte[esi+0xC + i*3 - 1] >> 4    ; 字段数高4位
  [0xC9ED80 + i*0x60 + 2] = byte[esi+0xC + i*3 - 1] & 0xF  ; 字段数低4位
  [0xC9ED80 + i*0x60 + 4] = byte[esi+0xC + i*3]          ; 步长参数
```

## 5. 0xDAFF 复杂处理器 (0x405F34-0x406076)

这是唯一**写入记录到 [0xC9EBF8] 缓冲区**的路径。

```
0x405F34: test edi, edi
0x405F36: jne 0x406076                    ; edi != 0 → 跳过

0x405F3C: edx += ebx
0x405F3E: cmp edx, [0xC9EB64]            ; 边界检查
0x405F46: call 0x406FB2                   ; 如果不够 → 读更多数据

0x405F4B: eax = [0xC9EB58]               ; 缓冲基址
0x405F50: ecx = [0xC9EB60]               ; position
0x405F56: cmp byte [eax+ecx+4], 4        ; 检查子记录数量
0x405F5B: ebx = eax + ecx                ; ebx = 数据指针

0x405F64: edi = [ebp+0xC]                ; 输出缓冲
0x405F67: cl = [ebx+4]                    ; 子记录数量
0x405F6C: [edi] = cl                      ; 写入数量
0x405F6E: eax = [0xC9EE10]               ; 计数器
0x405F85: [0xC9EAB0] = 1 或 0             ; 输出选择

0x405FB4: call 0x40624E                   ; 解析子记录

; 构建记录指针:
0x405FEC: esi = ([0xC9EAB8] - 1) * 96 + 0xC9EBF8
          ; 记录偏移 = (记录数-1) * 96

; 查找匹配记录:
0x405FF5-0x406007: 循环在 [esi+0x30] 查找匹配值
  不匹配: esi -= 0x60 (向前跳一条记录)

; 写入记录:
0x40600D: call 0x406294                   ; 写入记录字段
0x406015: al = [esi+0x30]
0x40601C: [ecx+edi+1] = al
0x406035: [esi+0x0C] = cx                 ; 写入字符串1
0x406039: [esi+0x14] = ax                 ; 写入字符串2

; 推进位置:
0x406068: eax = [0xC9EB60]
0x40606D: eax += ecx + 2                  ; ecx = [ebp-0xC] = 跳过的字节数
0x406071: [0xC9EB60] = eax
```

### 记录结构 (80 字节, 位于 [0xC9EBF8])
```
record = base + (record_index) * 96
  +0x00: dword  (未知)
  +0x0C: word   (代码/标识符)
  +0x14: word   (名称)
  +0x30: dword  (缩放因子/匹配值)
  +0x38: double (价格值)
  +0x48: double (转换后的累加值) ← 显示函数主要读取
```

## 6. 数据转换函数 (0x5FD700)

这是将原始记录转为显示就绪值的函数。

### 完整流程

```
Phase 1: 紧凑化记录
  循环 [context+0xE8] 次:
    拷贝 80 字节记录向前移动

Phase 2: 清零累加器
  [context+0xC0] = 0.0 (double)

Phase 3: 逐条记录转换
  循环 ebx 次:
    esi = [context+0xCC]               ; 记录基址
    eax = [record+8] - 1               ; 字段索引 - 1

    跳转表分发 (0x5FD7F8):
      索引 0: xmm0 = [record+0x38]     ; 直接读取 double
      索引 1: xmm0 = [record+0x30] + 0xA0B788  ; 值 + 常量
      索引 2: xmm0 = 0xA0B788 - [record+0x30]  ; 常量 - 值
      索引 3: xmm0 = [record+0x38] × [record+0x30] ; 值 × 缩放

    [context+0xC0] += xmm0             ; 累加
    [record+0x48] = xmm0               ; 存储转换结果
```

## 7. 显示函数 (0x5FD010)

### 调用链
```
0x600AF0 (UI 请求) → 0x600730 (准备数据) → 0x5FD010 (显示)
```

### 双层跳转表
1. **第一层** (0x5FD658): 基于字段索引 (0-63) → 7种索引分组 (2^n-1)
2. **第二层** (0x5FD6B8): 基于类型标志 [0xC954C0] → 5种格式化类型

### 格式化输出
```
"%.2f"     → 价格数值
"%d"       → 整数 (成交量)
"%02d:%02d %4d" → 时间 (MM:DD YYYY 或 HH:MM YYYY)
"%+.2f"    → 带符号变化
```

### sprintf 调用链
```
显示函数 → 0x437A10 (sprintf封装) → 0x96E74E (实际sprintf)
```

## 8. 完整数据流

```
文件 (MIN.DY2 或其他 .DY2)
  ↓
0x406339 (入口): 打开文件, 分配 0x10000 缓冲 → [0xC9EB58]
  ↓
0x4058AD (主循环):
  ├→ 0x406FB2: fseek + fread, 读 0x10000 字节到 [0xC9EB58]
  ├→ 扫描 0xFF 标记
  ├→ 类型分发:
  │   ├→ 0xC0FF-0xC3FF/0xCAFF/0xCBFF: 解析记录元数据 → [edi+0..0x28]
  │   ├→ 0xDAFF: 解析子记录 → 写入 [0xC9EBF8] 缓冲区 (80字节/记录)
  │   ├→ 0xE0FF: 字符串比较 (JPEG魔数) → 提取股票元数据
  │   ├→ 0xE1FF: 数据处理器 (0x405C55)
  │   ├→ 0xEEFF: 数据处理器 (0x405BE1)
  │   └→ 其他: 单字节推进, 不提取数据
  └→ 推进位置: [0xC9EB60] += ebx + 2
  ↓
0x600AF0 (UI 请求): 打开文件 → 0x600730
  ↓
0x5FD700 (数据转换): 原始记录 → double 累加值 → [record+0x48]
  ↓
0x5FD010 (显示函数): 读取 [record+0x48], 格式化输出
  ↓
0x437A10 (sprintf) → 0x472DE0 (输出到UI)
```

## 9. 关键全局变量

| 地址 | 用途 |
|------|------|
| 0xC9EB58 | 文件数据缓冲 (65536字节) |
| 0xC9EB5C | 文件句柄 |
| 0xC9EB60 | 当前位置 (缓冲内偏移) |
| 0xC9EB64 | 数据大小 (缓冲内有效字节数) |
| 0xC9EB68 | 文件偏移 (已读文件的字节数) |
| 0xC9EBF0 | 数据偏移 (累计偏移) |
| 0xC9EBF8 | 记录存储缓冲区 (0x180字节, 3条记录×96字节) |
| 0xC9EB78 | 错误标志 |
| 0xC9EB84 | 类型标志 |
| 0xC9EAB0 | 输出选择 |
| 0xC9EAB8 | 记录数 |
| 0xC9EE10 | 计数器 |
| 0xCA15DC | 错误处理标志 |

## 10. 仍未解决的问题

1. **MIN.DY2 的 0xFF 字节分布**: 文件中有 2898 个 0xFF 字节,
   但 word[esi] 值大多不在代码 dispatch 的精确匹配列表中 (0xC0FF, 0xDAFF 等)。
   需要确定这些 0xFF 是**真正的标记**还是**数据中的巧合字节**。

2. **OHLCV 字段映射**: 尚未确定哪个字段索引对应 Open/High/Low/Close/Volume

3. **0x587730 函数**: 是格式字符串解析器 (%E, %O 处理),
   不是 string→double 转换器。调用 0x985C66 做实际解析。

4. **0x40624E 和 0x406294**: 0xDAFF 处理器调用的子函数,
   分别做偏移计算和记录字段写入。
