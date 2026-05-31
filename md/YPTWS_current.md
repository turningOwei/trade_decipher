# YPTWS 当日1分钟K线数据导出指南

## 1. 项目背景

### 1.1 目标软件
- **软件名称**: 神农臻品倚天行情分析端 V5.70.151
- **进程名**: isky.exe
- **目标目录**: `E:\trade`

### 1.2 数据来源
从isky.exe进程内存中实时读取K线数据，基于Ghidra反编译源码分析的内存结构。

### 1.3 为什么需要深度扫描
YPTWS品种的当日数据不在常规的Node[1]缓冲区中，而是存储在Node[3]缓冲区。常规导出脚本`export_today_complete.py`只读取Node[1]，会遗漏YPTWS的当日数据。

---

## 2. 关键内存地址

### 2.1 全局对象指针
| 地址 | 说明 |
|------|------|
| `0x00C90B34` | 主对象指针(DAT_00c90b34)，程序启动后固定指向主对象 |

### 2.2 品种对象偏移
| 偏移 | 说明 |
|------|------|
| `+0x60` | 品种数量 |
| `+0x94` | 品种对象指针数组地址 |
| `+0x1FC` | K线数据管理器指针 |
| `+0x1F8` | 数据缓冲区(备用) |

### 2.3 K线管理器结构
| 偏移 | 说明 |
|------|------|
| `+0x08` | iVar1 - 数据链表管理对象 |
| `iVar1 + 0x0C` | 链表头节点地址 |

### 2.4 节点(Node)结构
| 偏移 | 说明 |
|------|------|
| `+0x00` | 下一个节点指针 |
| `+0x08` | meta对象指针 |

### 2.5 Meta对象结构
| 偏移 | 说明 |
|------|------|
| `+0x14` | 周期(1字节): 1=1分钟, 5=5分钟 |
| `+0x18` | 数据条数(4字节) |
| `+0x24` | 数据缓冲区指针(4字节) |

### 2.6 K线记录结构(41字节)
| 偏移 | 类型 | 说明 |
|------|------|------|
| `+0x00` | double(8字节) | Excel时间戳 |
| `+0x08` | float(4字节) | 开盘价 |
| `+0x12` | float(4字节) | 最高价 |
| `+0x16` | float(4字节) | 最低价 |
| `+0x20` | float(4字节) | 收盘价 |
| `+0x24` | float(4字节) | 成交量 |
| `+0x28` | 13字节 | 未使用/填充 |

---

## 3. 静态地址发现过程(逆向工程)

### 3.1 工具与方法

| 工具 | 版本 | 用途 |
|------|------|------|
| Ghidra | 12.0.4 | 反编译isy.exe，生成C伪代码 |
| pymem | - | Python内存读取库，验证地址 |

**反编译命令**:
```bash
# Ghidra headless模式反编译
ghidra_run headless /path/to/project -process isky_unpacked.exe \
  -postScript DecompileAllFunctions.java
```

生成的文件:
- `decompiled_all.c` - 37MB, 130万行完整反编译代码
- `decompiled_ghidra.c` - 17KB, 529行关键函数

### 3.2 第一步: 定位全局对象指针 `0x00C90B34`

**发现位置**: 反编译源码第310007行

```c
DAT_00c90b34 = param_1;  // 关键赋值语句
```

**分析逻辑**:
1. 搜索所有全局变量赋值语句
2. 找到形如 `DAT_00xxxxxx = param_1` 的模式
3. `param_1` 在程序初始化函数中被赋值，说明这是主对象入口
4. Ghidra命名规则: `DAT_00xxxxxx` 表示静态地址 `0x00xxxxxx`

**验证方法**:
```python
# 用pymem读取该地址，验证是否为有效指针
pm = pymem.Pymem("isky.exe")
main_obj = struct.unpack('<I', pm.read_bytes(0x00c90b34, 4))[0]
print(f"主对象地址: 0x{main_obj:08X}")  # 应输出有效地址如 0x04XXXXXX
```

### 3.3 第二步: 定位品种列表偏移 `+0x60` 和 `+0x94`

**发现位置**: 反编译源码第22730行

```c
if (*DAT_00b63570 <= iVar6) {
    iVar11 = 0;
}
else {
    iVar11 = *(int *)(*(int *)(DAT_00c90b34 + 0x94) + iVar6 * 4);
}
```

**分析逻辑**:
1. 搜索 `DAT_00c90b34` 的所有引用
2. 找到形如 `DAT_00c90b34 + offset` 的偏移访问
3. `+ 0x94` 后再 `+ iVar6 * 4` → 这是数组访问模式，iVar6是索引
4. 第22700行发现品种数量检查: `*DAT_00b63570` 和 `DAT_00c90b34 + 0x60`

**指针链推导**:
```
DAT_00c90b34 (主对象)
    │
    ├─ +0x60 → 品种数量 (int)
    │
    └─ +0x94 → 品种列表指针数组
           │
           └─ [索引 * 4] → 第N个品种对象地址
```

### 3.4 第三步: 定位K线管理器偏移 `+0x1FC`

**发现位置**: 反编译源码第305574-305575行

```c
if ((*(int *)(param_2 + 0x1fc) != 0) &&
   (iVar1 = *(int *)(*(int *)(param_2 + 0x1fc) + 8), iVar1 != 0))
```

**分析逻辑**:
1. `param_2` 经追踪确认是品种对象
2. `+ 0x1fc` 处有指针，非空检查说明是重要数据
3. 该指针指向的对象 `+8` 处又有指针(iVar1)
4. 这是典型的"管理器→子管理器"二级结构

**追踪param_2来源**:
向上回溯函数调用链，发现param_2来自品种列表遍历。

### 3.5 第四步: 定位链表头偏移 `iVar1 + 0xC`

**发现位置**: 反编译源码第305580行

```c
puVar2 = *(undefined4 **)(iVar1 + 0xc);  // 链表头
```

**分析逻辑**:
1. `iVar1` 是上一步找到的数据链表管理对象
2. `+ 0xc` = 偏移12字节处存储链表头指针
3. 后续代码遍历 `puVar2` → `*puVar2` (下一节点) → 链表结构确认

### 3.6 第五步: 定位Meta对象偏移

**发现位置**: 反编译源码第305583-305586行

```c
if (puVar2 != (undefined4 *)0x0) {
  iVar1 = puVar2[2];                    // 偏移+8，meta指针
  local_20 = (undefined4 *)*puVar2;     // 偏移+0，下一节点
  local_29 = *(byte *)(iVar1 + 0x14);   // meta+0x14，周期类型
}
```

**分析逻辑**:
- `puVar2[2]` = 偏移+8 = meta对象指针
- `*puVar2` = 偏移+0 = 下一节点指针
- `iVar1 + 0x14` = meta对象偏移20字节处是周期类型(1字节)

**节点结构推导**:
```
链表节点 (Node):
    +0x00: 下一节点指针
    +0x04: (未知)
    +0x08: meta对象指针

Meta对象:
    +0x14: 周期类型 (byte): 1=1分钟, 5=5分钟
    +0x18: 数据条数 (int)
    +0x24: 数据缓冲区指针
```

### 3.7 第六步: 定位数据缓冲区偏移 `+0x24`

**发现位置**: 反编译源码第305765行

```c
pdVar7 = (double *)(iVar5 * 0x29 + *(int *)(param_2 + 0x1c));
```

**分析逻辑**:
1. `iVar5 * 0x29` = 索引 × 41字节 → stride=41确认
2. `param_2 + 0x1c` 这里是meta对象的另一个偏移
3. 通过内存扫描对比，确认meta+0x24是缓冲区指针

**内存扫描验证**:
```python
# 直接扫描内存中符合K线格式的数据块
for addr in range(0x04000000, 0x20000000, 0x1000):
    try:
        data = pm.read_bytes(addr, 41)
        excel = struct.unpack('<d', data[0:8])[0]
        if 45000 < excel < 50000:  # 2025-2026年的Excel时间
            print(f"疑似K线数据块: 0x{addr:08X}")
    except:
        pass
```

### 3.8 第七步: 验证K线记录结构(41字节)

**发现位置**: 反编译源码第21193-21214行

```c
// 时间写入
*(double *)(puVar10 - 3) = dVar16;    // 偏移0

// OHLC复制
puVar10[-1] = puVar15[-1];            // 偏移8, open
*puVar10 = *puVar15;                  // 偏移12, high
puVar10[1] = puVar15[1];              // 偏移16, low
puVar10[2] = *puVar1;                 // 偏移20, close

// 标记位
*(undefined1 *)(puVar10 + 7) = 0;     // 偏移40, flag
```

**结构确认**:
| 偏移 | 源码行 | 内容 |
|------|--------|------|
| 0-7 | 21200 | double时间戳 |
| 8-11 | 21204 | float开盘价 |
| 12-15 | 21205 | float最高价 |
| 16-19 | 21206 | float最低价 |
| 20-23 | 21209 | float收盘价 |
| 24-27 | 301589 | float成交量 |
| 40 | 21214 | byte标志位 |

### 3.9 时间转换公式破解

**发现位置**: 反编译源码第21198-21199行

```c
dVar16 = ((double)(puVar15[-2] + 0x7080) +
         (double)(&DAT_00a0d2d0)[-(puVar15[-2] + 0x7080 >> 0x1f)]) / dVar3 + dVar4;
```

**常量解析**:
- `0x7080` = 28800 = UTC+8秒数偏移(北京时间)
- `DAT_00a0b7b0` (dVar3) = 86400 = 一天秒数
- `DAT_00a0d2b0` (dVar4) = 25569 = Excel基准日期(1899-12-30)

**正向公式**(源码实现):
```c
excel_time = (unix_utc + 28800) / 86400 + 25569
```

**反向公式**(Python):
```python
def excel_to_beijing(excel_days):
    unix_utc = (excel_days - 25569) * 86400 - 28800
    dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
    return dt_utc + timedelta(hours=8)
```

### 3.10 完整指针链总结

```
静态地址 DAT_00c90b34 (0x00C90B34)
    │
    ├─ +0x60 → 品种数量 (int)
    │
    └─ +0x94 → 品种列表指针数组
           │
           └─ [索引 * 4] → 品种对象
                  │
                  └─ +0x1FC → K线数据管理器
                         │
                         └─ +0x08 → iVar1 (链表管理对象)
                                │
                                └─ +0x0C → 链表头节点 (Node)
                                       │
                                       ├─ +0x00 → 下一节点
                                       │
                                       └─ +0x08 → Meta对象
                                              │
                                              ├─ +0x14 → 周期类型 (1字节)
                                              ├─ +0x18 → 数据条数 (4字节)
                                              └─ +0x24 → 数据缓冲区指针
                                                     │
                                                     └─ [索引 * 41] → K线记录
                                                            ├─ +0x00 → 时间 (double)
                                                            ├─ +0x08 → 开盘 (float)
                                                            ├─ +0x12 → 最高 (float)
                                                            ├─ +0x16 → 最低 (float)
                                                            ├─ +0x20 → 收盘 (float)
                                                            └─ +0x24 → 成交量 (float)
```

### 3.11 关键源码行索引

| 发现内容 | 源码行号 | 关键代码片段 |
|----------|----------|--------------|
| 主对象指针赋值 | 310007 | `DAT_00c90b34 = param_1` |
| 品种列表访问 | 22730 | `*(int *)(DAT_00c90b34 + 0x94) + iVar6 * 4` |
| K线管理器检查 | 305574 | `*(int *)(param_2 + 0x1fc)` |
| 链表头获取 | 305580 | `puVar2 = *(undefined4 **)(iVar1 + 0xc)` |
| Meta周期读取 | 305586 | `*(byte *)(iVar1 + 0x14)` |
| 时间转换公式 | 21198 | `(unix + 28800) / 86400 + 25569` |
| K线数据写入 | 21204 | `puVar10[-1] = puVar15[-1]` (open) |

---

## 4. 代码调用顺序

### 3.1 快速导出流程(推荐)

```bash
# 步骤1: 运行深度扫描脚本
cd tools/data_export
python deep_scan_all_buffers.py
```

脚本会自动：
1. 连接isky.exe进程
2. 遍历所有品种，找到YPTWS
3. 深度扫描+0x1FC链表的**所有节点**(Node[1], Node[2], Node[3]...)
4. 找到包含当日数据的缓冲区
5. 导出CSV到 `data/memory-data/` 目录

### 3.2 手动导入数据库(可选)

```bash
# 步骤2: 导入MySQL数据库
python -c "
import csv
import pymysql

conn = pymysql.connect(
    host='8.145.45.155',
    port=3306,
    user='appuser',
    password='yuhesen@2026bruecelee',
    database='trade',
    charset='utf8mb4'
)

csv_file = 'F:/vscodeWorkspace/trade_decipher/data/memory-data/isky_1min_2026-05-31_YPTWS_deep_scan.csv'
records = []
with open(csv_file, 'r', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        records.append(('YPTWS', row['datetime'], float(row['open']), float(row['high']), float(row['low']), float(row['close']), int(row['volume'])))

with conn.cursor() as cursor:
    cursor.executemany('INSERT IGNORE INTO kline_1min (variety, datetime, open, high, low, close, volume) VALUES (%s, %s, %s, %s, %s, %s, %s)', records)
    print(f'插入 {cursor.rowcount} 条')
conn.commit()
conn.close()
"
```

---

## 4. 详细步骤说明

### 4.1 步骤1: 修改目标日期

打开 `tools/data_export/deep_scan_all_buffers.py`，修改目标日期：

```python
TARGET_DATE = "2026-05-31"  # 改为当天日期
```

### 4.2 步骤2: 运行扫描脚本

```bash
cd f:/vscodeWorkspace/trade_decipher/tools/data_export
python deep_scan_all_buffers.py
```

### 4.3 步骤3: 查看输出结果

脚本会输出详细扫描信息：

```
============================================================
品种 'YPTWS' @ 0x09658298
============================================================
  +0x1FC (K线管理器): 0x03147014

+0x1FC链表扫描 (0x03147014):
  iVar1 (+8): 0x06AE4040
  链表头 (+0xc): 0x05EECB58

  Node[1] @ 0x05EECB58
    buffer: 0x1323E020
    日期分布: {'2026-03-03': 390, '2026-03-04': 390, ...}  # 历史数据
    2026-05-31: 0条

  Node[2] @ 0x05EECB64
    buffer: 0x068E46E8
    日期分布: {'2026-05-27': 78, '2026-05-28': 78, ...}
    2026-05-31: 24条  # 近几日数据(5分钟周期)

  Node[3] @ 0x05EECB70
    buffer: 0x060ADFA8
    日期分布: {'2026-05-31': 121}
    2026-05-31: 121条  # ★ 当日1分钟数据在这里!
    *** 收集到数据! ***
```

### 4.4 步骤4: 查看导出文件

```bash
# CSV文件位置
data/memory-data/isky_1min_2026-05-31_YPTWS_deep_scan.csv
```

---

## 5. 关键代码片段

### 5.1 内存读取核心函数

```python
import struct
import pymem

EXCEL_BASE = 25569  # Excel时间基准(1899-12-30)
BEIJING_OFFSET = 28800  # UTC+8秒数偏移

def read_ptr(pm, addr):
    """读取4字节指针"""
    return struct.unpack('<I', pm.read_bytes(addr, 4))[0]

def read_int(pm, addr):
    """读取4字节整数"""
    return struct.unpack('<i', pm.read_bytes(addr, 4))[0]

def excel_to_beijing(excel):
    """Excel时间戳转换为北京时间"""
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
    return dt_utc + timedelta(hours=8)
```

### 5.2 品种对象遍历

```python
pm = pymem.Pymem("isky.exe")

# 读取主对象
main_obj = read_ptr(pm, 0x00c90b34)
variety_count = read_int(pm, main_obj + 0x60)
variety_list = read_ptr(pm, main_obj + 0x94)

# 遍历品种
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip()

    if name != 'YPTWS':
        continue

    # 处理YPTWS...
```

### 5.3 链表节点遍历(关键)

```python
ptr_1fc = read_ptr(pm, variety + 0x1fc)  # K线管理器
iVar1 = read_ptr(pm, ptr_1fc + 8)         # 链表管理对象
head = read_ptr(pm, iVar1 + 0xc)          # 链表头

# 遍历所有节点!!!
visited = set()
node = head
node_count = 0

while node != 0 and node not in visited and len(visited) < 50:
    visited.add(node)
    next_node = read_ptr(pm, node)        # 下一个节点
    meta = read_ptr(pm, node + 8)         # meta对象

    if meta != 0:
        period = pm.read_bytes(meta + 0x14, 1)[0]  # 周期
        count = read_int(pm, meta + 0x18)           # 条数
        buffer = read_ptr(pm, meta + 0x24)          # 缓冲区

        # 读取缓冲区数据...
        if buffer != 0 and buffer < 0x7fffffff:
            data = pm.read_bytes(buffer, 0x80000)
            # 解析K线记录...

    node = next_node  # 移动到下一个节点
```

### 5.4 K线记录解析

```python
def parse_kline_41(data, offset):
    """解析41字节K线记录"""
    excel = struct.unpack('<d', data[offset:offset+8])[0]
    if excel < EXCEL_BASE or excel > 50000:
        return None

    dt = excel_to_beijing(excel)
    if dt is None:
        return None

    o = struct.unpack('<f', data[offset+8:offset+12])[0]
    h = struct.unpack('<f', data[offset+12:offset+16])[0]
    l = struct.unpack('<f', data[offset+16:offset+20])[0]
    c = struct.unpack('<f', data[offset+20:offset+24])[0]
    v = struct.unpack('<f', data[offset+24:offset+28])[0]

    if o > 0 and c > 0 and o < 100000 and h >= l:
        return {
            'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
            'open': round(o, 2),
            'high': round(h, 2),
            'low': round(l, 2),
            'close': round(c, 2),
            'volume': int(v) if v > 0 else 0,
        }
    return None

# 批量解析
stride = 41
for j in range(0, len(data) - stride, stride):
    rec = parse_kline_41(data, j)
    if rec and rec['datetime'].startswith(TARGET_DATE):
        records.append(rec)
```

### 5.5 数据过滤逻辑(关键)

从内存读取的原始数据需要经过严格过滤才能入库，否则会出现数据异常。

#### 过滤条件总览

| 过滤类型 | 条件 | 原因 |
|----------|------|------|
| 整数分钟 | `seconds == '00'` | 排除tick级数据碎片 |
| 开盘第一分钟 | `minute not in ['09:30', '13:30']` | 开盘时刻拿不到有效1分钟K线 |
| 价格有效 | `0 < price < 10000` | 排除无效/异常价格 |
| 价格逻辑 | `high >= low` | 确保最高价不低于最低价 |
| 成交量有效 | `volume < 1e9` | 排除内存残留的异常数据 |

#### 详细过滤代码

```python
import csv

csv_file = 'isky_1min_2026-05-31_YPTWS_deep_scan.csv'
records = []
filtered_out = []

with open(csv_file, 'r', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        time_str = row['datetime'].split()[1]
        seconds = time_str.split(':')[2]
        minute = time_str[:5]  # HH:MM
        
        # 条件1: 只保留整数分钟的数据
        if seconds != '00':
            filtered_out.append((row['datetime'], '非整数秒', seconds))
            continue
        
        # 条件2: 排除开盘第一分钟(09:30, 13:30)
        # 原因：开盘时刻拿不到有效的1分钟K线数据
        if minute in ['09:30', '13:30']:
            filtered_out.append((row['datetime'], '开盘第一分钟', minute))
            continue
        
        o, h, l, c = float(row['open']), float(row['high']), float(row['low']), float(row['close'])
        v = float(row['volume'])
        
        # 条件3: 价格有效性检查
        if o <= 0 or o >= 10000 or c <= 0 or c >= 10000:
            filtered_out.append((row['datetime'], '价格异常', o, c))
            continue
        
        # 条件4: 价格逻辑检查
        if h < l:
            filtered_out.append((row['datetime'], '最高<最低', h, l))
            continue
        
        # 条件5: 成交量异常检查
        if v >= 1e9:
            filtered_out.append((row['datetime'], '成交量异常', v))
            continue
        
        # 所有条件通过，加入有效记录
        records.append(('YPTWS', row['datetime'], o, h, l, c, int(v)))

print(f'有效记录: {len(records)}条')
print(f'过滤掉: {len(filtered_out)}条')
```

#### 过滤示例数据

**被过滤的典型数据**:

| 时间 | 原因 | 说明 |
|------|------|------|
| `09:30:00` | 开盘第一分钟 | 集合竞价结束，无有效K线 |
| `13:30:00` | 开盘第一分钟 | 下午开盘，无有效K线 |
| `15:58:01` | 非整数秒 | tick数据碎片 |
| `15:58:14` | 非整数秒 | tick数据碎片 |
| `15:58:xx` | 价格异常 | H=3095886 (内存垃圾) |
| `15:58:xx` | 成交量异常 | V=5465815040 (内存垃圾) |

#### 有效交易时段定义

| 时段 | 有效时间范围 | 分钟数 |
|------|--------------|--------|
| 上午 | 09:31 - 11:30 | 120分钟 |
| 下午 | 13:31 - 16:00 | 150分钟 |
| **合计** | - | **270分钟** |

**开盘第一分钟说明**:
- 09:30是集合竞价结束时刻，第一根K线还未形成
- 13:30下午开盘同样情况
- 这两个时间点拿不到有效的1分钟K线数据，需排除

---

## 6. YPTWS数据存储特点

### 6.1 Node分布规律

| Node | 周期 | 数据范围 | 说明 |
|------|------|----------|------|
| Node[1] | 1分钟 | 历史数据(3月初) | 历史存档数据 |
| Node[2] | 5分钟 | 近5日数据 | 5分钟周期数据 |
| Node[3] | 1分钟 | 当日数据 | **当日实时数据** |

### 6.2 与ZXLRP的区别

ZXLRP品种的当日数据直接存储在Node[1]中，而YPTWS需要遍历到Node[3]才能找到当日数据。

这就是为什么常规脚本`export_today_complete.py`只能导出ZXLRP的当日数据，而遗漏了YPTWS。

---

## 7. 数据库表结构

```sql
CREATE TABLE IF NOT EXISTS kline_1min (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    variety VARCHAR(10) NOT NULL,
    datetime DATETIME NOT NULL,
    open DECIMAL(10,2) NOT NULL,
    high DECIMAL(10,2) NOT NULL,
    low DECIMAL(10,2) NOT NULL,
    close DECIMAL(10,2) NOT NULL,
    volume INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_variety_datetime (variety, datetime)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

---

## 8. 常见问题

### Q1: 脚本报错 "需要安装 pymem"
```bash
pip install pymem
```

### Q2: 找不到isky.exe进程
确保神农臻品倚天行情分析端正在运行。

### Q3: 导出的数据为0条
检查TARGET_DATE是否正确设置为当天日期。

### Q4: 数据不完整(只有上午数据)
这是正常的，下午交易时段的数据需要在下午运行脚本才能获取。

---

## 9. 快速复用命令

```bash
# 1. 修改日期
# 编辑 tools/data_export/deep_scan_all_buffers.py 第26行
# TARGET_DATE = "2026-05-31"

# 2. 运行导出
cd f:/vscodeWorkspace/trade_decipher/tools/data_export
python deep_scan_all_buffers.py

# 3. 导入数据库(可选)
# 见第3.2节

# 4. 查看结果
# data/memory-data/isky_1min_<日期>_YPTWS_deep_scan.csv
```

---

## 10. 输出文件示例

```csv
datetime,open,high,low,close,volume
2026-05-31 09:30:00,1774.0,1774.0,1774.0,1774.0,0
2026-05-31 09:31:00,1774.0,1776.0,1770.0,1772.0,11176
2026-05-31 09:32:00,1772.0,1776.0,1770.0,1774.0,8355
...
2026-05-31 11:30:00,1784.0,1788.0,1782.0,1786.0,16649
```

---

## 11. 相关文件

| 文件 | 路径 | 说明 |
|------|------|------|
| 深度扫描脚本 | `tools/data_export/deep_scan_all_buffers.py` | 主脚本 |
| 常规导出脚本 | `tools/data_export/export_today_complete.py` | 仅Node[1] |
| 导出CSV | `data/memory-data/isky_1min_<日期>_YPTWS_deep_scan.csv` | 输出文件 |
| 数据库配置 | `.env` | MySQL连接信息 |
| README | `README.md` | 项目整体说明 |

---

*最后更新: 2026-05-31*