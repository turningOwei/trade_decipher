# 完整源码分析报告 — isky_unpacked.exe 数据处理流程

## 1. 入口点 (0x406339)

```
0x406339: SEH setup (fs:[0])
0x40638A: call 0x407B11          ; 文件打开
0x40638F: [0xC9EB5C] = eax       ; 文件句柄
0x4063A8: call 0x9650A0           ; 内存分配
0x4063F9-0x40640D: 循环清零多个全局变量块
0x40641E: call 0x404D9E           ; 初始化
0x40642F: call 0x969D06           ; 分配 0x10000 字节 → [0xC9EB58] (文件数据缓冲)
0x406443-0x406470: 初始化全局变量
  [0xC9EB60] = 0   ; 当前位置
  [0xC9EB64] = 0   ; 数据大小
  [0xC9EBF0] = 0   ; 数据偏移
  [0xC9EB78] = 0   ; 错误标志
  [0xC9EB24] = 0   ; 计数器
0x406477: call 0x4058AD           ; 主处理函数
```

## 2. 主处理函数 (0x4058AD → 0x406081)

### 参数
- `push 1` → 调用 `0x4058AD` (参数1 = 模式)

### 完整流程

**初始化**:
```
0x4058AD: prologue (push ebp; mov ebp,esp; sub esp,0x7C)
0x4058B6: [ebp-8] = 0xFFFFFFD5    ; 错误默认值
0x4058BD: [ebp-0x10] = 1
```

**主循环** (0x4058C4):
```
0x4058C7: cmp [0xC9EB60], [0xC9EB64]  ; position < size?
0x4058D2: jl continue
0x4058D4: call 0x406FB2               ; cleanup (exit)

continue:
0x4058E6: eax = [0xC9EB58]            ; buffer base
0x4058EB: edx = [0xC9EB60]            ; current position
0x4058F1: cmp byte ptr [eax+edx], 0xFF ; check for record marker
0x4058F5: lea esi, [eax+edx]          ; esi = pointer to current data
```

**标记类型分发**:
如果字节为 0xFF → 读取 `[esi+2]` 处的字，字节交换 → `ecx`（标记类型）

| 标记类型 | 行为 |
|----------|------|
| 0xC0FF ~ 0xC3FF | 跳转到 0x4061DD → 解析记录元数据 |
| 0x00FF, 0x01FF | 跳过 (ebx += 2) |
| 0xD0FF, 0xD1FF, 0xD2FF, 0xD3FF, 0xD4FF~0xD9FF | 跳过 (ebx += 2) |
| 0xCAFF, 0xCBFF | 跳过 |
| 0xDAFF | 复杂处理器 (0x405F34) |
| 0xFFFF | 跳过 (ebx++) |

**类型-1 处理** (当 `[ebp-0x10] == edi`):
```
call 0x406084(type=1, ...)  ; 设置参数
```

**类型-6 处理**:
```
call 0x4060CF(esi, data_ptr, size)  ; 解析记录元数据
call 0x406084(type=6, ...)          ; 设置参数
```

**字符串比较** (0x405DA9):
```
call 0x966897([esi+4], 0xAB25A0, 4)  ; 与 JPEG 魔数比较
如果匹配 → 跳过
如果不匹配 → 提取股票元数据:
  [0xC9EB48] = word[esi+0xC] 字节交换
  [0xC9EB4C] = word[esi+0xE] 字节交换
  [0xC9EB50] = byte[esi+0xB]
  → call 0x406084(type=0x13, size=0x18, data=[0xC9EBF0]+[0xC9EB60]+0x12)
```

**类型分发** (基于 [esi+9] 字节):
- 0x10 → call 0x406084(type=0x10, data=[0xC9EBF0]+[0xC9EB60]+0xA)
- 0x11 → call 0x406084(type=0x11, size=8, data=[0xC9EBF0]+[0xC9EB60]+0x30C)
- 0x13 → call 0x406084(type=0x13, size=0x18, data=[0xC9EBF0]+[0xC9EB60]+0xC)

**循环推进**:
```
0x405EF8/0x405F01: [0xC9EB60] += ebx + 2  ; 跳过已处理数据
0x405F06: jmp 0x4058C7                    ; 回到循环
```

## 3. 函数 0x4060CF (记录解析器)

```
参数: [ebp+8]=buffer, [ebp+0xC]=size, [ebp+0x10]=output_struct
```

1. `call 0x9650A0` — memset 输出结构体 (0x28 字节)
2. `[esi] = -1` — 初始错误值
3. 循环扫描数据找 0xFF 标记
4. 字节交换 `[eax+2]` → 标记类型
5. 标记类型分发 (同主函数)
6. 对于 0xC0~0xC3:
   - `[esi]` = field_type & 0xF
   - `[esi+0x10]` = 字段数
   - `[esi+8]` = 数据大小 (字节交换)
   - `[esi+4]` = 偏移 (字节交换)
   - `[esi+0xC]` = 步长参数
   - `[esi+0x24]` = 计算步长 (8 或 0x10)

## 4. 函数 0x406084 (参数设置器)

```
设置 7 个全局变量:
  [0xC9EB84-87] = type flags
  [0xC9EB80] = parameter
  [0xC9ED78] = parameter
  [0xC9EB94] = parameter
```

## 5. 0xDAFF 复杂处理器 (0x405F34)

这是主循环中最长的处理分支。

### 完整流程

```
0x405F34: test edi, edi
0x405F36: jne 0x406076          ; edi != 0 → 跳过

; 边界检查
0x405F3C: edx += ebx
0x405F3E: cmp edx, [0xC9EB64]   ; 检查是否超出数据范围
0x405F4B: eax = [0xC9EB58]      ; 文件缓冲
0x405F50: ecx = [0xC9EB60]      ; 当前位置
0x405F56: cmp byte [eax+ecx+4], 4
0x405F5B: ebx = eax + ecx       ; ebx = 数据指针

; 设置输出标志
0x405F64: edi = [ebp+0xC]       ; edi = 输出缓冲
0x405F67: cl = [ebx+4]          ; 子记录数量
0x405F6C: [edi] = cl            ; 写入数量
0x405F6E: eax = [0xC9EE10]      ; 计数器
0x405F85: [0xC9EAB0] = 1 或 0   ; 输出选择

; 解析子记录
0x405FB4: call 0x40624E         ; 解析函数

; 构建记录指针
0x405FCC: eax = ebx + 5         ; 子记录数据起始
0x405FDC: eax = [0xC9EAB8] - 1  ; 记录数 - 1
0x405FE6: esi = eax * 3 * 32    ; esi = (记录数-1) * 96
0x405FEC: esi += 0xC9EBF8       ; esi = 记录缓冲区基址 + 偏移

; 查找匹配记录
0x405FF5-0x406007: 循环在 [esi+0x30] 中查找匹配值
  如果不匹配: esi -= 0x60 (向前跳一条记录)

; 写入记录数据
0x40600D: call 0x406294         ; 写入记录字段
0x406015: al = [esi+0x30]       ; 读取匹配值
0x40601C: [ecx+edi+1] = al      ; 写入输出缓冲
0x406035: [esi+0xC] = cx        ; 写入字符串1
0x406039: [esi+0x14] = ax       ; 写入字符串2
```

### 关键操作

1. **计算记录偏移**: `(记录数-1) * 96` → 这就是为什么显示函数用 `索引 * 96` 定位记录
2. **写入 0xC9EBF8 缓冲**: 从文件数据中提取子记录，写入全局记录缓冲
3. **记录结构** (80 字节 = 0x50):
   - `[esi]` = dword (未知)
   - `[esi+0xC]` = word (字符串1)
   - `[esi+0x14]` = word (字符串2)
   - `[esi+0x30]` = dword (匹配值/缩放因子)

## 6. 数据转换函数 (0x5FD700) — 关键发现！

**这是将原始记录转为显示就绪值的函数。**

### 完整流程

```
0x5FD700: prologue (push ebx, esi, edi)
0x5FD707: cmp [ecx+0xE8], 0      ; 检查记录数
0x5FD70D: jle 0x5FD760            ; 如果 <= 0 → 跳过

; Phase 1: 紧凑化记录 (向前移动)
0x5FD70F: edi = 0, esi = 0
循环 [ecx+0xE8] 次:
  0x5FD713: movups [edi+eax], [edx+eax]       ; 拷贝 80 字节
  0x5FD724: edi += 0x50, edx += 0x50

; Phase 2: 清除累加器
0x5FD760: [ecx+0xE8] = ebx         ; 更新记录数
0x5FD76B: [ecx+0xC0] = 0.0         ; 清零 double 累加器

; Phase 3: 逐条记录转换
循环 ebx 次:
  0x5FD780: esi = [ecx+0xCC]       ; 记录基址
  0x5FD786: eax = [edx+esi+8] - 1  ; 字段索引 - 1

  ; 跳转表分发 (0x5FD7F8)
  ; 基于字段索引执行不同转换:

  ; 条目 0 (0x5FD79E):
  ;   xmm0 = [edx+esi+0x38]       ; 直接读取 double 值

  ; 条目 1 (0x5FD7A6):
  ;   xmm0 = [edx+esi+0x30]       ; 读取值
  ;   addsd xmm0, [0xA0B788]      ; + 常量

  ; 条目 2 (0x5FD7B6):
  ;   xmm0 = [0xA0B788]           ; 常量
  ;   subsd xmm0, [edx+esi+0x30]  ; 常量 - 值

  ; 条目 3 (0x5FD7C4):
  ;   xmm0 = [edx+esi+0x38]       ; 读取值
  ;   mulsd xmm0, [edx+esi+0x30]  ; × 缩放因子

  0x5FD7CA: addsd xmm0, [ecx+0xC0]  ; 累加
  0x5FD7D2: movsd [ecx+0xC0], xmm0  ; 保存累加结果
  0x5FD7E3: movsd [edx+esi+0x48], xmm0  ; 存储转换结果
```

### 跳转表 (0x5FD7F8)

| 条目 | 地址 | 转换操作 |
|------|------|---------|
| 0 | 0x5FD79E | xmm0 = [record+0x38] (直接值) |
| 1 | 0x5FD7A6 | xmm0 = [record+0x30] + 常量 |
| 2 | 0x5FD7B6 | xmm0 = 常量 - [record+0x30] |
| 3 | 0x5FD7C4 | xmm0 = [record+0x38] × [record+0x30] |

### 关键常量
- `0xA0B788` = double 常量 (偏移/基线值)

### 转换后记录结构 (80 字节)

```
record (80 bytes):
  +0x00-0x07: ?
  +0x08:      dword 字段索引 (switch 值)
  +0x0C:      word/string (代码)
  +0x14:      word/string (名称)
  +0x20:      dword (整数, 成交量?)
  +0x28:      double (价格值 1)
  +0x30:      double (缩放因子)
  +0x38:      double (价格值 2)
  +0x48:      double (转换后的累加值) ← 显示函数主要读取这个!
```

## 7. 显示函数 (0x5FD010)

### 调用链

```
0x600AF0 (UI 请求函数)
  ↓ 打开文件 (message 0x147)
  ↓ call 0x600730
      ↓ 准备数据
      ↓ call 0x5FD010
```

### 参数
- `ecx` = 显示上下文对象
- 数据通过 `[edi+0xCC]` + 计算偏移定位

### 第一层跳转表 (0x5FD658, 基于字段索引)

```
0x5FD09A: cmp eax, 0x3F     ; 字段索引 0-63
0x5FD0A0: movzx eax, [eax + 0x5FD678]   ; 查找跳转表条目
0x5FD0A7: jmp [eax*4 + 0x5FD658]
```

跳转表条目:
| 条目 | 地址 | 对应记录索引 |
|------|------|-------------|
| 0 | 0x5FD0AE | 索引 0 |
| 1 | 0x5FD0DB | 索引 1 |
| 2 | 0x5FD0E7 | 索引 3 |
| 3 | 0x5FD19A | 索引 7 |
| 4 | 0x5FD26D | 索引 15 |
| 5 | 0x5FD297 | 索引 31 |
| 6 | 0x5FD2CF | 索引 63 |
| 7 | 0x5FD320 | 默认 (所有其他索引) |

### 第二层跳转表 (0x5FD6B8, 基于类型标志 [0xC954C0])

| 条目 | 地址 | 处理 |
|------|------|------|
| 0 | 0x5FD385 | 类型1: 直接转换 |
| 1 | 0x5FD3A2 | 类型2: fmul 缩放 |
| 2 | 0x5FD3C5 | 类型4: 字符串拷贝 + fdiv 100.0 |
| 3 | 0x5FD440 | 类型8: 类似类型4 |
| 4 | 0x5FD4AF | 类型16: 复杂字符串处理 |

## 8. 时间格式函数 (0x47260A - 0x4726F4)

```
0x472613: movzx eax, word ptr [ebp+2]     ; 参数1 (word)
0x47261F: add ecx, eax
0x472621: movzx eax, word ptr [ebp+6]     ; 参数2 (word)
0x472625: imul ecx, ecx, 0x64             ; ecx *= 100
0x472628: add ecx, eax                    ; ecx += param2
0x47262A: eax = [ebp-0x20]
0x47262D: eax = [eax+0x718]
0x472633: movzx eax, byte ptr [eax+0x14]  ; 读取标志
0x472637: sub eax, esi
0x472639: je 0x47265E                     ; 标志匹配 → 跳过

; 格式化时间
0x472640: push ecx                        ; %4d (日期值)
0x472645: push word ptr [ebp+0xA]         ; %02d
0x472646: push word ptr [ebp+8]           ; %02d
0x47264E: push 0xA1B07C                   ; "%02d:%02d %4d"
0x472654: call 0x437A10                   ; sprintf
```

## 9. sprintf 封装函数 (0x437A10)

```
参数: ecx=string_buf, eax=fmt_string_ptr
流程:
  0x437A20: call 0x4131E0    ; 获取 CString 对象
  0x437A3D: call 0x96E74E    ; 实际 sprintf 调用
```

## 10. 完整数据流

```
MIN.DY2 文件 (E:\trade\DATA\DriverRTA\MIN.DY2)
  ↓
0x406339 (入口): 打开文件, 分配 0x10000 字节缓冲 → [0xC9EB58]
  ↓
0x4058AD (主循环): 扫描 0xFF 标记, 解析记录元数据
  ├→ 0x4060CF: 解析字段类型/大小/偏移
  ├→ 0x406084: 设置全局标志
  └→ 0x405F34 (0xDAFF): 提取子记录 → 写入 [0xC9EBF8] 缓冲区
      ↓ 构建记录结构: (记录数-1) * 96 + 0xC9EBF8
      ↓ 写入字段: [esi+0xC], [esi+0x14], [esi+0x30]
  ↓
0x600AF0 (UI 请求): 打开文件 → call 0x600730
  ↓
0x600730 (显示调用者): 准备数据 → call 0x5FD010
  ↓
0x5FD700 (数据转换): 原始记录 → 显示就绪值
  ├→ 紧凑化记录 (向前移动)
  ├→ 清零累加器 [ecx+0xC0]
  └→ 逐条转换 (基于字段索引):
      索引 0: 直接读取 [record+0x38]
      索引 1: [record+0x30] + 常量
      索引 2: 常量 - [record+0x30]
      索引 3: [record+0x38] × [record+0x30]
      → 累加到 [ecx+0xC0]
      → 存储到 [record+0x48]
  ↓
0x5FD010 (显示函数): 读取转换后的记录
  ├→ 第一层跳转: 基于字段索引 (0x5FD658)
  └→ 第二层跳转: 基于类型标志 (0x5FD6B8)
      ↓
      格式化:
        "%.2f"    → 价格数值
        "%d"      → 整数 (成交量)
        "%02d:%02d %4d" → 时间
        "%+.2f"   → 带符号变化
  ↓
0x437A10 (sprintf) → 0x472DE0 (输出)
```

## 11. 关键发现

1. **0x408xxx 提取函数是死代码**: 零引用
2. **主处理不做数据转换**: 只做标记解析和参数设置
3. **0xDAFF 处理器 (0x405F34) 写入记录**: 从文件提取子记录，写入 [0xC9EBF8] 缓冲
4. **0x5FD700 是数据转换函数**: 将原始记录转为 double 累加值
5. **显示函数处理的是转换后的 double 值**: 存储在 [record+0x48]
6. **记录大小**: 80 字节 (0x50), 每条记录的偏移 = 索引 * 96
7. **跳转表模式**: 二叉树 — 索引 2^n-1 特殊处理
8. **缩放**: fmul/fdiv 使用 0xA0B788 (常量) 和 0xA124D0 (100.0)

## 12. 仍未解决的问题

1. **0x587730 函数**: 显示函数调用的字符串→double 转换器,
   但在 0x587730-0x587800 范围内未找到 RET, 可能是内联代码或更大的函数
2. **0x40624E 和 0x406294**: 0xDAFF 处理器调用的函数,
   同样未找到 RET, 可能是 0x406084 内部的标签
3. **OHLCV 字段映射**: 尚未确定哪个字段索引对应 Open/High/Low/Close/Volume
4. **原始 float32 数据位置**: MIN.DY2 文件分析提到 float32 LE,
   但显示函数处理的是 double — 转换发生在文件加载阶段还是 0x587730?
