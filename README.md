# 神农臻品倚天行情分析端 - K线数据导出完整指南

## 项目概述

从isky.exe进程内存中导出K线数据，基于Ghidra反编译源码分析内存结构。

**目标软件**: 神农臻品倚天行情分析端 V5.70.151  
**目标目录**: `E:\trade`  
**分析方法**: Ghidra 12.0.4 反编译 + pymem 内存读取

---

## 1. 导出成果验证

### 1.1 导出文件

| 文件 | 路径 | 记录数 | 周期 | 时间范围 |
|------|------|--------|------|----------|
| isky_1min_0430.csv | export/ | 2000 | 1分钟 | 2026-04-25 ~ 04-30 |
| isky_candles_source.csv | export/ | 5927 | 5分钟 | 2026-01-23 ~ 04-30 |

### 1.2 数据正确性验证

**时间间隔分布** (isky_1min_0430.csv):
```
{1: 1984} → 确认1分钟周期
```

**04/30 20:26-20:30 数据** (与肉眼观察一致):
```
2026-04-30 20:26: O=1810 H=1812 L=1806 C=1808 V=7436
2026-04-30 20:27: O=1808 H=1810 L=1804 C=1806 V=11048
2026-04-30 20:28: O=1806 H=1808 L=1802 C=1804 V=10991
2026-04-30 20:29: O=1804 H=1808 L=1802 C=1806 V=4404
2026-04-30 20:30: O=1806 H=1810 L=1804 C=1808 V=24546
```

---

## 2. 源码分析过程

### 2.1 反编译源码文件

| 文件 | 路径 | 大小 | 内容 |
|------|------|------|------|
| decompiled_all.c | tools/ghidra/scripts/ | 37MB (130万行) | isky.exe完整反编译 |
| decompiled_ghidra.c | tools/ghidra/scripts/ | 17KB (529行) | 关键函数反编译 |

**生成方法**:
```bash
# Ghidra headless decompilation
ghidra_run headless /path/to/project -process isky_unpacked.exe \
  -postScript DecompileAllFunctions.java
```

### 2.2 第一步: 定位全局对象指针

**源码行310007** (赋值语句):
```c
DAT_00c90b34 = param_1;
```

- 虚拟地址: `0x00C90B34`
- 存储内容: 主对象指针
- 这是全局变量，程序启动后固定指向主对象

### 2.3 第二步: 定位品种列表

**源码行22730** (品种数量检查):
```c
if (*DAT_00b63570 <= iVar6) {
    iVar11 = 0;
}
else {
    iVar11 = *(int *)(*(int *)(DAT_00c90b34 + 0x94) + iVar6 * 4);
}
```

解析:
- `DAT_00c90b34 + 0x94` = 品种对象指针数组地址
- `*(int *)(DAT_00c90b34 + 0x94) + iVar6 * 4` = 第iVar6个品种对象地址
- `DAT_00c90b34 + 0x60` = 品种数量 (行22700)

### 2.4 第三步: 定位K线数据管理器

**源码行305574-305575** (检查数据管理器):
```c
if ((*(int *)(param_2 + 0x1fc) != 0) &&
   (iVar1 = *(int *)(*(int *)(param_2 + 0x1fc) + 8), iVar1 != 0))
```

解析:
- `param_2` = 品种对象
- `品种对象 + 0x1fc` = K线数据管理器指针
- `*(品种对象 + 0x1fc)` = K线数据管理器地址
- `K线数据管理器 + 8` = iVar1 (数据链表管理对象)

### 2.5 第四步: 定位数据链表头

**源码行305580**:
```c
puVar2 = *(undefined4 **)(iVar1 + 0xc);
```

解析:
- `iVar1 + 0xC` = 数据链表头指针
- `puVar2` = 链表头节点地址

### 2.6 第五步: 遍历链表节点

**源码行305583-305586**:
```c
if (puVar2 != (undefined4 *)0x0) {
  iVar1 = puVar2[2];                    // 偏移+8，meta指针
  local_20 = (undefined4 *)*puVar2;     // 偏移+0，下一节点
  local_29 = *(byte *)(iVar1 + 0x14);   // meta+0x14，周期类型
}
```

**链表节点结构**:
| 偏移 | 内容 | 类型 |
|------|------|------|
| 0x0 | 下一节点指针 | uint32 |
| 0x4 | 未知 | uint32 |
| 0x8 | meta指针 | uint32 |

### 2.7 第六步: 定位数据缓冲区

**源码行305765** (FUN_0059b050数据写入):
```c
pdVar7 = (double *)(iVar5 * 0x29 + *(int *)(param_2 + 0x1c));
```

通过内存扫描确认meta结构:
| 偏移 | 内容 | 类型 |
|------|------|------|
| 0x14 | 周期类型标识 | byte |
| 0x18 | 状态标识 | int |
| 0x24 | 数据缓冲区基址 | pointer |

**周期类型值**:
- 0 = 日K或其他
- 1 = 1分钟K线
- 2 = 5分钟K线

---

## 3. 完整指针链

```
读取流程:
DAT_00c90b34 (0x00C90B34)
    │
    ├─ +0x60 → 品种数量 (int)
    │
    └─ +0x94 → 品种列表指针
           │
           ├─ [0] → 品种对象[0]
           │      └─ +0x1fc → K线管理器
           │             └─ +0x8 → iVar1
           │                    └─ +0xC → 链表头
           │                           └─ +0x8 → meta
           │                                  ├─ +0x14 → 周期类型
           │                                  └─ +0x24 → 数据缓冲区
           │
           └─ [1] → 品种对象[1] ...
```

---

## 4. K线数据结构

### 4.1 结构定义 (41字节, stride=0x29)

**源码行21193-21214** (FUN_0041b490):

```c
// 时间转换
dVar16 = ((double)(puVar15[-2] + 0x7080) + ...) / dVar3 + dVar4;
*(double *)(puVar10 - 3) = dVar16;    // 偏移0

// OHLC数据复制
puVar10[-1] = puVar15[-1];            // 偏移8, open
*puVar10 = *puVar15;                  // 偏移12, high
puVar10[1] = puVar15[1];              // 偏移16, low
puVar10[2] = *puVar1;                 // 偏移20, close

// 其他字段
*(undefined1 *)(puVar10 + 7) = 0;     // 偏移40, flag
```

| 偏移 | 类型 | 字段 | 大小 | 源码依据 |
|------|------|------|------|----------|
| 0-7 | double | datetime | 8 | 行21200 |
| 8-11 | float | open | 4 | 行21204 |
| 12-15 | float | high | 4 | 行21205 |
| 16-19 | float | low | 4 | 行21206 |
| 20-23 | float | close | 4 | 行21209 |
| 24-27 | float | volume | 4 | 行301589 |
| 28-31 | float | unknown | 4 | - |
| 32-35 | float | unknown | 4 | - |
| 36-39 | float | unused | 4 | - |
| 40 | byte | flag | 1 | 行21214 |

### 4.2 时间转换公式详解

**源码行21198-21199**:
```c
dVar16 = ((double)(puVar15[-2] + 0x7080) +
         (double)(&DAT_00a0d2d0)[-(puVar15[-2] + 0x7080 >> 0x1f)]) / dVar3 + dVar4;
```

**参数解析**:
- `puVar15[-2]` = UTC unix时间戳
- `0x7080` = 28800 (UTC+8北京时间秒数偏移)
- `DAT_00a0b7b0` = 86400 (一天秒数, dVar3)
- `DAT_00a0d2b0` = 25569 (Excel基准日期, dVar4)

**正向公式** (源码实现):
```
excel_time = (unix_utc + 28800) / 86400 + 25569
```

**反向转换** (Python):
```python
from datetime import datetime, timedelta, timezone

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel_days):
    # 反推UTC时间戳 (必须减去28800)
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    # UTC转北京时间
    dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
    return dt_utc + timedelta(hours=8)
```

**错误修正**: 之前错误方式是 `(excel-25569)*86400` 后直接+8小时，导致多加了8小时。

---

## 5. 导出逻辑详解

### 5.1 数据过滤规则

**问题发现**: 导出数据包含5月1号的无效占位数据

**问题现象**:
```
2026-05-01 09:30: O=963.55 H=963.55 L=963.55 C=963.55 V=0
2026-05-01 09:31: O=963.55 H=963.55 L=963.55 C=963.55 V=0
...
```

**问题分析**:
- 品种[0]缓冲区 (0x05D68898) 存储实时占位数据
- OHLC四个值完全相同
- Volume = 0
- 时间为未来日期 (5月1号，而当前是4月30)
- 这是程序预分配的占位空间，非真实交易数据

**过滤规则**:
```python
def is_valid_record(o, h, l, c, v):
    """
    判断是否为有效K线数据
    
    无效数据特征:
    1. OHLC全部相同 (真实K线不可能O=H=L=C)
    2. Volume = 0 (真实交易必有成交量)
    """
    if o <= 0 or c <= 0 or o > 10000:
        return False  # 价格异常
    if h < l:
        return False  # 最高价低于最低价
    if o == h and h == l and l == c and v <= 0:
        return False  # 占位数据
    return True
```

**过滤效果**:
| 缓冲区 | 过滤前 | 过滤后 |
|--------|--------|--------|
| 0x05D68898 (品种[0]) | 56条 | 0条 |
| 0x062C5058 (品种[1]) | 2000条 | 2000条 |
| 0x084CF020 (品种[1]) | 25575条 | 12787条 |

### 5.2 内存读取限制

**Windows API限制**:

`ReadProcessMemory` 函数有限制:
- 不能跨页边界读取
- 大块内存可能部分不可读
- 错误代码299: "仅完成部分读/写操作"

**实际测试**:
```python
# 测试不同读取大小
buffer = 0x062C5058
sizes = [0x10000, 0x20000, 0x50000, 0x80000, 0x100000]

for size in sizes:
    try:
        data = pm.read_bytes(buffer, size)
        print(f"{size:#x}: 成功")
    except:
        print(f"{size:#x}: 失败 (Error 299)")

# 结果:
# 0x10000 (64KB):  成功
# 0x20000 (128KB): 成功
# 0x50000 (320KB): 成功
# 0x80000 (512KB): 成功
# 0x100000 (1MB):  失败
```

**解决方案**:
```python
MAX_READ_SIZE = 0x80000  # 512KB安全上限

def safe_read_buffer(pm, buffer_addr):
    """安全读取缓冲区数据"""
    try:
        data = pm.read_bytes(buffer_addr, MAX_READ_SIZE)
        return data
    except pymem.exception.MemoryReadError:
        # 分块读取
        chunks = []
        offset = 0
        chunk_size = 0x10000  # 64KB
        while offset < 0x80000:
            try:
                chunk = pm.read_bytes(buffer_addr + offset, chunk_size)
                chunks.append(chunk)
                offset += chunk_size
            except:
                break
        return b''.join(chunks)
```

**数据量计算**:
```
512KB = 524288 bytes
每条记录 = 41 bytes
最多读取 = 524288 / 41 ≈ 12800 条记录
```

### 5.3 链表遍历完整逻辑

**链表结构图**:
```
链表头 (head)
    │
    ├─ node[0]
    │   ├─ +0: next → node[1]
    │   ├─ +4: unknown
    │   └─ +8: meta → meta[0]
    │           ├─ +0x14: period=1
    │           └─ +0x24: buffer=0x062C5058
    │
    ├─ node[1]
    │   ├─ +0: next → node[2]
    │   └─ +8: meta → meta[1]
    │           └─ +0x24: buffer=0x084CF020
    │
    ├─ node[2] ...
    │
    └─ node[N]
        └─ +0: next → 0 (终止)
```

**遍历代码**:
```python
def traverse_data_chain(pm, head_ptr):
    """
    遍历数据链表，返回所有有效缓冲区
    
    参数:
        pm: pymem实例
        head_ptr: 链表头节点地址
    
    返回:
        list: [{'buffer': addr, 'period': type, 'meta': addr}, ...]
    """
    buffers = []
    visited = set()  # 防止循环
    node = head_ptr
    max_nodes = 50   # 安全上限
    
    while node != 0 and node not in visited and len(visited) < max_nodes:
        visited.add(node)
        
        try:
            # 读取节点内容
            next_node = struct.unpack('<I', pm.read_bytes(node, 4))[0]
            unknown = struct.unpack('<I', pm.read_bytes(node + 4, 4))[0]
            meta = struct.unpack('<I', pm.read_bytes(node + 8, 4))[0]
            
            if meta != 0 and meta < 0x7fffffff:
                # 读取meta信息
                period = pm.read_bytes(meta + 0x14, 1)[0]
                status = struct.unpack('<i', pm.read_bytes(meta + 0x18, 4))[0]
                buffer = struct.unpack('<I', pm.read_bytes(meta + 0x24, 4))[0]
                
                if buffer != 0 and buffer < 0x7fffffff:
                    buffers.append({
                        'buffer': buffer,
                        'period': period,
                        'status': status,
                        'meta': meta,
                        'node': node,
                    })
            
            node = next_node
            
        except Exception as e:
            break
    
    return buffers
```

**实际遍历结果**:
```
品种[1] 链表遍历:
节点 0x05DC2EA0: meta=0x05DF1848, buffer=0x05D76F70 (占位数据)
节点 0x05DC2EAC: meta=0x05DF2A28, buffer=0x0621BFD0 (5分钟)
节点 0x05DC2EB8: meta=0x05DF21E8, buffer=0x05D0E890 (历史)
节点 0x05DC2ED0: meta=0x05DF1588, buffer=0x05D1AFD8 (历史)
...
节点 0x05DC2EE8: meta=0x05CF8100, buffer=0x084CF020 (大缓冲区)
```

### 5.4 K线数据解析详解

**数据结构解析**:
```python
def parse_kline_record(data, offset):
    """
    解析单条K线记录 (41字节)
    
    数据结构:
    - 偏移0-7:  datetime (double, Excel格式)
    - 偏移8-11: open (float)
    - 偏移12-15: high (float)
    - 偏移16-19: low (float)
    - 偏移20-23: close (float)
    - 偏移24-27: volume (float)
    - 偏移40: flag (byte)
    """
    stride = 41
    i = offset * stride
    
    # 1. 时间解析
    excel = struct.unpack('<d', data[i:i+8])[0]
    
    # 验证Excel值范围
    EXCEL_BASE = 25569  # 1970-01-01
    EXCEL_MAX = 50000   # 2149年，远超过合理范围
    if excel < EXCEL_BASE or excel > EXCEL_MAX:
        return None
    
    # 转换为北京时间
    dt = excel_to_beijing(excel)
    if dt is None:
        return None
    
    # 2. OHLC解析
    open_price = struct.unpack('<f', data[i+8:i+12])[0]
    high_price = struct.unpack('<f', data[i+12:i+16])[0]
    low_price = struct.unpack('<f', data[i+16:i+20])[0]
    close_price = struct.unpack('<f', data[i+20:i+24])[0]
    
    # 3. Volume解析
    volume = struct.unpack('<f', data[i+24:i+28])[0]
    
    # 4. 数据验证
    if not is_valid_record(open_price, high_price, low_price, close_price, volume):
        return None
    
    return {
        'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
        'open': round(open_price, 2),
        'high': round(high_price, 2),
        'low': round(low_price, 2),
        'close': round(close_price, 2),
        'volume': int(volume) if volume > 0 else 0,
    }
```

**时间转换实现**:
```python
from datetime import datetime, timedelta, timezone

EXCEL_BASE = 25569    # Excel基准: 1970-01-01
BEIJING_OFFSET = 28800  # UTC+8 = 8小时 = 28800秒
SECONDS_PER_DAY = 86400

def excel_to_beijing(excel_days):
    """
    Excel时间转北京时间
    
    源码公式 (行21198-21199):
    excel = (unix_utc + 28800) / 86400 + 25569
    
    反推公式:
    unix_utc = (excel - 25569) * 86400 - 28800
    
    步骤:
    1. (excel - 25569) 得到天数
    2. 天数 * 86400 得到秒数 (已包含北京时间偏移)
    3. 减去 28800 得到真正的UTC时间戳
    4. UTC时间戳 + 8小时 得到北京时间
    """
    # 反推UTC时间戳
    unix_utc = (excel_days - EXCEL_BASE) * SECONDS_PER_DAY - BEIJING_OFFSET
    
    # 验证时间戳范围
    MIN_TIMESTAMP = 0          # 1970-01-01
    MAX_TIMESTAMP = 4102444800 # 2100-01-01
    
    if unix_utc < MIN_TIMESTAMP or unix_utc > MAX_TIMESTAMP:
        return None
    
    try:
        # UTC时间
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        # 北京时间 = UTC + 8小时
        dt_beijing = dt_utc + timedelta(hours=8)
        return dt_beijing.replace(tzinfo=None)
    except (OSError, OverflowError, ValueError):
        return None
```

**为什么减去28800**:

源码中的时间转换:
```c
// 源码: unix_utc + 28800 被加入公式
excel = (unix_utc + 28800) / 86400 + 25569
```

反推时必须减去这个28800:
```
如果直接用 (excel-25569)*86400:
得到的是 unix_utc + 28800 (已含北京时间偏移)
再 +8小时会多加8小时!

正确做法:
unix_utc = (excel-25569)*86400 - 28800  (得到真正的UTC)
然后 +8小时得到北京时间
```

### 5.5 完整导出脚本流程图

```
启动
  │
  ├─ 1. 连接进程
  │     pm = Pymem("isky.exe")
  │     ├─ 检查进程是否存在
  │     └─ 获取进程句柄
  │
  ├─ 2. 读取主对象
  │     main_obj = read(0x00C90B34)
  │     ├─ 验证地址有效性
  │     └─ 错误则退出
  │
  ├─ 3. 读取品种信息
  │     count = read(main_obj + 0x60)
  │     list_ptr = read(main_obj + 0x94)
  │     ├─ 验证count为正整数
  │     └─ 验证list_ptr有效
  │
  ├─ 4. 遍历品种 (for i in range(count))
  │     │
  │     ├─ 读取品种对象
  │     │   variety = read(list_ptr + i*4)
  │     │
  │     ├─ 读取K线管理器
  │     │   ptr_1fc = read(variety + 0x1fc)
  │     │   ├─ 为0则跳过此品种
  │     │   └
  │     ├─ 读取iVar1
  │     │   iVar1 = read(ptr_1fc + 8)
  │     │   ├─ 为0则跳过
  │     │   └
  │     ├─ 读取链表头
  │     │   head = read(iVar1 + 0xC)
  │     │   ├─ 为0则跳过
  │     │   └
  │     └─ 5. 遍历链表 (while node != 0)
  │         │
  │         ├─ 读取节点
  │         │   next = read(node + 0)
  │         │   meta = read(node + 8)
  │         │   ├─ meta为0则跳过
  │         │   └
  │         ├─ 读取meta
  │         │   period = read(meta + 0x14)
  │         │   buffer = read(meta + 0x24)
  │         │   ├─ buffer为0则跳过
  │         │   └
  │         ├─ 6. 读取数据缓冲区
  │         │   data = read(buffer, 0x80000)
  │         │   ├─ 失败则跳过
  │         │   └
  │         ├─ 7. 解析K线数据 (for each 41 bytes)
  │         │   │
  │         │   ├─ datetime解析
  │         │   │   excel_to_beijing()
  │         │   │   ├─ 无效则跳过
  │         │   │   └
  │         │   ├─ OHLCV解析
  │         │   │   float unpack
  │         │   │   └
  │         │   ├─ 数据过滤
  │         │   │   is_valid_record()
  │         │   │   ├─ 占位数据跳过
  │         │   │   └
  │         │   └─ 添加到records列表
  │         │
  │         └─ node = next (下一个节点)
  │
  ├─ 8. 数据去重排序
  │     unique = dedupe(records)
  │     unique.sort(by datetime)
  │
  ├─ 9. 导出CSV
  │     write_csv(unique, "isky_1min.csv")
  │
  └─ 10. 关闭进程
        pm.close_process()
```

### 5.6 数据验证方法

**时间间隔验证**:
```python
def verify_time_interval(records):
    """验证数据周期是否正确"""
    intervals = {}
    prev = None
    for r in records:
        if prev:
            t1 = datetime.strptime(prev['datetime'], '%Y-%m-%d %H:%M:%S')
            t2 = datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S')
            diff = int((t2 - t1).total_seconds() / 60)
            if 0 < diff <= 10:
                intervals[diff] = intervals.get(diff, 0) + 1
        prev = r
    
    # 判断周期类型
    if intervals.get(1, 0) > 100:
        return "1分钟K线 ✓"
    elif intervals.get(5, 0) > 10:
        return "5分钟K线 ✓"
    else:
        return "数据异常 ✗"
```

**价格合理性验证**:
```python
def verify_price(records):
    """验证价格数据合理性"""
    issues = []
    for r in records:
        # 最高价应 >= 最低价
        if r['high'] < r['low']:
            issues.append(f"{r['datetime']}: H<L")
        # 开盘价应在最高最低之间
        if r['open'] < r['low'] or r['open'] > r['high']:
            issues.append(f"{r['datetime']}: O异常")
        # 收盘价应在最高最低之间
        if r['close'] < r['low'] or r['close'] > r['high']:
            issues.append(f"{r['datetime']}: C异常")
    
    return issues if issues else "价格数据正常 ✓"
```

---

### 5.7 1分钟K线数据导出完整脚本

**脚本路径**: `tools/data_export/export_1min_final.py`

```python
#!/usr/bin/env python3
"""
基于源码分析的1分钟K线数据导出

指针链 (源码行305574-305586, 293809):
DAT_00c90b34 → 主对象
主对象 + 0x94 → 品种列表
品种对象 + 0x1fc → K线数据管理器
K线数据管理器 + 0x8 → iVar1
iVar1 + 0xC → 链表头
链表节点 + 0x8 → meta
meta + 0x24 → 数据缓冲区

K线数据结构 (41字节):
- +0-7: datetime (double, Excel格式)
- +8-11: open (float)
- +12-15: high (float)
- +16-19: low (float)
- +20-23: close (float)
- +24-27: volume (float)
- +40: flag (byte)
"""

import struct
import csv
from pathlib import Path
from datetime import datetime, timedelta, timezone

try:
    import pymem
    HAS_PYMEM = True
except ImportError:
    HAS_PYMEM = False

EXCEL_BASE = 25569
BEIJING_OFFSET = 28800

def excel_to_beijing(excel_days):
    """正确转换Excel时间为北京时间"""
    unix_utc = (excel_days - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

def read_ptr(pm, addr):
    try:
        return struct.unpack('<I', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_int(pm, addr):
    try:
        return struct.unpack('<i', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_byte(pm, addr):
    try:
        return pm.read_bytes(addr, 1)[0]
    except:
        return 0

def traverse_data_chain(pm, head_ptr):
    """遍历数据链表，返回所有数据缓冲区信息"""
    buffers = []
    visited = set()
    node = head_ptr

    while node != 0 and node not in visited and len(visited) < 50:
        visited.add(node)

        next_node = read_ptr(pm, node)
        meta = read_ptr(pm, node + 8)

        if meta != 0:
            period = read_byte(pm, meta + 0x14)
            buffer = read_ptr(pm, meta + 0x24)

            if buffer != 0 and buffer < 0x7fffffff:
                buffers.append({
                    'buffer': buffer,
                    'period': period,
                    'meta': meta,
                    'node': node,
                })

        node = next_node

    return buffers

def read_kline_data(pm, buffer_addr, max_size=0x80000):
    """读取K线数据缓冲区"""
    stride = 41
    records = []

    try:
        data = pm.read_bytes(buffer_addr, max_size)

        for i in range(0, len(data) - stride, stride):
            excel = struct.unpack('<d', data[i:i+8])[0]
            if excel < EXCEL_BASE or excel > 50000:
                continue

            dt = excel_to_beijing(excel)
            if dt is None:
                continue

            o = struct.unpack('<f', data[i+8:i+12])[0]
            h = struct.unpack('<f', data[i+12:i+16])[0]
            l = struct.unpack('<f', data[i+16:i+20])[0]
            c = struct.unpack('<f', data[i+20:i+24])[0]
            v = struct.unpack('<f', data[i+24:i+28])[0]

            if o <= 0 or c <= 0 or o > 10000:
                continue
            if h < l:
                continue

            # 过滤无效占位数据：OHLC全部相同且Volume=0
            if o == h and h == l and l == c and v <= 0:
                continue

            records.append({
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            })
    except:
        pass

    return records

def export_1min_data():
    if not HAS_PYMEM:
        print("需要 pymem 库")
        return

    pm = pymem.Pymem("isky.exe")
    print(f"进程ID: {pm.process_id}")

    # 从 DAT_00c90b34 读取主对象指针
    dat_addr = 0x00c90b34
    main_obj = read_ptr(pm, dat_addr)
    print(f"DAT_00c90b34 → 主对象: 0x{main_obj:08X}")

    if main_obj == 0:
        print("无法找到主对象")
        pm.close_process()
        return

    # 读取品种列表
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    print(f"品种数量: {variety_count}")
    print(f"品种列表: 0x{variety_list:08X}")

    all_1min_records = []

    # 遍历每个品种
    for i in range(min(variety_count, 10)):
        variety = read_ptr(pm, variety_list + i * 4)
        if variety == 0:
            continue

        ptr_1fc = read_ptr(pm, variety + 0x1fc)
        if ptr_1fc == 0:
            continue

        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if iVar1 == 0:
            continue

        head = read_ptr(pm, iVar1 + 0xc)
        if head == 0:
            continue

        print(f"品种[{i}] 0x{variety:08X}: 链表头 0x{head:08X}")

        # 遍历链表获取所有缓冲区
        buffers = traverse_data_chain(pm, head)

        for buf_info in buffers:
            buffer = buf_info['buffer']
            records = read_kline_data(pm, buffer)

            if records:
                # 分析时间间隔判断数据周期
                records.sort(key=lambda x: x['datetime'])
                intervals = {}
                prev = None
                for r in records:
                    if prev:
                        try:
                            t1 = datetime.strptime(prev['datetime'], '%Y-%m-%d %H:%M:%S')
                            t2 = datetime.strptime(r['datetime'], '%Y-%m-%d %H:%M:%S')
                            diff = int((t2 - t1).total_seconds() / 60)
                            if diff > 0 and diff <= 10:
                                intervals[diff] = intervals.get(diff, 0) + 1
                        except:
                            pass
                    prev = r

                # 确认是1分钟数据
                if 1 in intervals and intervals.get(1, 0) > 5:
                    print(f"  缓冲区 0x{buffer:08X}: {len(records)} 条1分钟记录")
                    all_1min_records.extend(records)

    pm.close_process()

    # 去重并排序
    seen = set()
    unique = []
    for r in all_1min_records:
        key = (r['datetime'], r['open'], r['close'])
        if key not in seen:
            seen.add(key)
            unique.append(r)

    unique.sort(key=lambda x: x['datetime'])

    # 导出CSV
    output_path = Path("e:/vsCodeWorkspace/trade_decipher/export")
    csv_file = output_path / "isky_1min_candles.csv"

    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['datetime', 'open', 'high', 'low', 'close', 'volume']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in unique:
            writer.writerow({k: r[k] for k in fieldnames})

    print(f"\n=== 导出完成 ===")
    print(f"文件: {csv_file}")
    print(f"记录数: {len(unique)}")

    if unique:
        dates = [r['datetime'] for r in unique]
        print(f"时间范围: {min(dates)} ~ {max(dates)}")

        # 显示最近的04/30数据
        print("\n04/30 20:26-20:35 数据:")
        for r in unique:
            if '2026-04-30 20:' in r['datetime']:
                m = int(r['datetime'].split(':')[1])
                if 26 <= m <= 35:
                    print(f"  {r['datetime']} O:{r['open']} H:{r['high']} L:{r['low']} C:{r['close']} V:{r['volume']}")

if __name__ == "__main__":
    export_1min_data()
```

**脚本关键特性**:

| 特性 | 说明 | 源码依据 |
|------|------|----------|
| VA地址 | 0x00C90B34直接读取 | 行310007 |
| 指针链 | 6级指针追踪 | 行305574-305586 |
| 数据结构 | 41字节stride | 行21204-21209 |
| 时间转换 | Excel→北京时间 | 行21198-21199 |
| 数据过滤 | OHLC相同+V=0排除 | 实测发现 |
| 内存限制 | 0x80000字节上限 | Windows API |
| 周期识别 | 时间间隔分布判断 | 数据验证 |

**运行方式**:
```bash
# 确保isky.exe正在运行且显示1分钟K线
python tools/data_export/export_1min_final.py
```

**输出结果**:
```
进程ID: 12345
DAT_00c90b34 → 主对象: 0x05DC2D00
品种数量: 8
品种列表: 0x05DC2E00
品种[1] 0x05D68800: 链表头 0x05DC2EA0
  缓冲区 0x062C5058: 2000 条1分钟记录

=== 导出完成 ===
文件: e:/vsCodeWorkspace/trade_decipher/export/isky_1min_candles.csv
记录数: 2000
时间范围: 2026-04-25 09:30:00 ~ 2026-04-30 20:30:00

04/30 20:26-20:35 数据:
  2026-04-30 20:26:00 O:1810 H:1812 L:1806 C:1808 V:7436
  2026-04-30 20:27:00 O:1808 H:1810 L:1804 C:1806 V:11048
  ...
```

---

### 5.8 导出数据到MySQL数据库

**脚本路径**: `tools/data_export/export_1min_to_mysql.py`

#### 5.8.1 数据库配置

配置文件 `.env`:
```env
# MySQL数据库配置
MYSQL_HOST=8.145.45.155
MYSQL_PORT=3306
MYSQL_USER=appuser
MYSQL_PASSWORD=your_password
MYSQL_DATABASE=trade
```

#### 5.8.2 数据表结构

```sql
CREATE TABLE IF NOT EXISTS trade (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    datetime DATETIME NOT NULL,
    open DECIMAL(10,2) NOT NULL,
    high DECIMAL(10,2) NOT NULL,
    low DECIMAL(10,2) NOT NULL,
    close DECIMAL(10,2) NOT NULL,
    volume INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_datetime (datetime)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

#### 5.8.3 批量插入逻辑

**关键特性**:
- 批量插入，每批100条
- 先查询已有日期，重复跳过
- `INSERT IGNORE` 忽略重复异常
- 失败时降级为单条插入

```python
def insert_records(conn, records):
    """批量插入K线数据，100条一批，日期重复跳过"""
    if not records:
        return 0, 0

    # 去重
    seen = set()
    unique = []
    for r in records:
        key = r['datetime']
        if key not in seen:
            seen.add(key)
            unique.append(r)

    unique.sort(key=lambda x: x['datetime'])

    # 先查询已有日期，避免重复插入
    with conn.cursor() as cursor:
        cursor.execute("SELECT datetime FROM trade")
        existing_dates = set(row[0].strftime('%Y-%m-%d %H:%M:%S')
                             if hasattr(row[0], 'strftime') else str(row[0])
                             for row in cursor.fetchall())

    # 过滤已存在的日期
    new_records = [r for r in unique if r['datetime'] not in existing_dates]
    skipped = len(unique) - len(new_records)

    if not new_records:
        return 0, skipped

    # 批量插入，100条一批
    batch_size = 100
    inserted = 0
    total_batches = (len(new_records) + batch_size - 1) // batch_size

    with conn.cursor() as cursor:
        for batch_idx in range(total_batches):
            start = batch_idx * batch_size
            end = min(start + batch_size, len(new_records))
            batch = new_records[start:end]

            try:
                values = [
                    (r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume'])
                    for r in batch
                ]
                cursor.executemany("""
                    INSERT IGNORE INTO trade (datetime, open, high, low, close, volume)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, values)
                inserted += len(batch)
            except Exception as e:
                # 单条插入作为备选
                for r in batch:
                    try:
                        cursor.execute("""
                            INSERT IGNORE INTO trade (datetime, open, high, low, close, volume)
                            VALUES (%s, %s, %s, %s, %s, %s)
                        """, (r['datetime'], r['open'], r['high'], r['low'], r['close'], r['volume']))
                        inserted += 1
                    except:
                        pass

            conn.commit()

    return inserted, skipped
```

#### 5.8.4 依赖安装

```bash
pip install pymysql python-dotenv pymem
```

#### 5.8.5 运行方式

```bash
# 确保isky.exe正在运行且显示1分钟K线
python tools/data_export/export_1min_to_mysql.py
```

#### 5.8.6 输出结果示例

```
连接MySQL数据库...
表 trade 创建成功
进程ID: 5020
DAT_00c90b34 → 主对象: 0x08806020
品种数量: 2
品种列表: 0x05C99728
品种[0] 0x09BBA028: 链表头 0x05DC2B70
品种[1] 0x09BBA298: 链表头 0x05DC2EA0
  缓冲区 0x062C5058: 2000 条1分钟记录
  缓冲区 0x084CF020: 12787 条1分钟记录

写入MySQL数据库...
批次 1/148: 插入 100 条
批次 2/148: 插入 100 条
...
批次 148/148: 插入 87 条

=== 导出完成 ===
新写入记录: 14787 条
跳过重复记录: 0 条
时间范围: 2026-01-23 09:31:00 ~ 2026-04-30 20:30:00
```

---

## 6. 新环境使用指南

### 6.1 前提条件

1. 安装Python 3.x和依赖:
   ```bash
   pip install pymem
   ```

2. isky.exe必须正在运行

3. 切换到1分钟K线视图 (否则只加载5分钟数据)

### 6.2 地址计算

**VA地址直接使用**:
- DAT_00c90b34 VA = 0x00C90B34
- 不需要计算RVA，直接读取即可

**验证公式**:
```
isky.exe 基址: 0x00400000 (PE头固定)
模块大小: 0x0099A000
VA上限: 0x00D9A000

检查: 0x00C90B34 < 0x00D9A000 ✓
```

### 6.3 偏移量稳定性

编译后固定，不同机器不变:

| 偏移 | 说明 | 验证条件 |
|------|------|----------|
| +0x60 | 品种数量 | 正整数(1-100) |
| +0x94 | 品种列表 | 有效指针地址 |
| +0x1fc | K线管理器 | 非零 |
| +0x8 | iVar1 | 非零 |
| +0xC | 链表头 | 非零 |
| +0x14 | 周期类型 | 0/1/2 |
| +0x24 | 缓冲区 | 非零 |

### 6.4 验证流程代码

```python
import pymem, struct

pm = pymem.Pymem("isky.exe")

# 验证每一步
main_obj = struct.unpack('<I', pm.read_bytes(0x00C90B34, 4))[0]
print(f"主对象: 0x{main_obj:08X}")  # 应为有效地址

count = struct.unpack('<i', pm.read_bytes(main_obj + 0x60, 4))[0]
print(f"品种数量: {count}")  # 应为正整数

list_ptr = struct.unpack('<I', pm.read_bytes(main_obj + 0x94, 4))[0]
print(f"品种列表: 0x{list_ptr:08X}")  # 应为有效地址

variety = struct.unpack('<I', pm.read_bytes(list_ptr, 4))[0]
ptr_1fc = struct.unpack('<I', pm.read_bytes(variety + 0x1fc, 4))[0]
print(f"K线管理器: 0x{ptr_1fc:08X}")  # 应非零

iVar1 = struct.unpack('<I', pm.read_bytes(ptr_1fc + 8, 4))[0]
head = struct.unpack('<I', pm.read_bytes(iVar1 + 0xC, 4))[0]
print(f"链表头: 0x{head:08X}")  # 应非零

meta = struct.unpack('<I', pm.read_bytes(head + 8, 4))[0]
buffer = struct.unpack('<I', pm.read_bytes(meta + 0x24, 4))[0]
print(f"数据缓冲区: 0x{buffer:08X}")  # 应非零

pm.close_process()
```

### 6.5 数据周期验证

```python
from datetime import datetime

records.sort(key=lambda x: x['datetime'])
intervals = {}
for i in range(1, len(records)):
    t1 = datetime.strptime(records[i-1]['datetime'], '%Y-%m-%d %H:%M:%S')
    t2 = datetime.strptime(records[i]['datetime'], '%Y-%m-%d %H:%M:%S')
    diff = int((t2 - t1).total_seconds() / 60)
    if 0 < diff <= 10:
        intervals[diff] = intervals.get(diff, 0) + 1

print(f"时间间隔分布: {intervals}")
# 1分钟数据: {1: N} 且 N > 100
# 5分钟数据: {5: N} 且 N > 10
```

---

## 7. 关键函数索引

| 函数VA | 源码行 | 功能说明 |
|--------|--------|----------|
| 0x41B490 | 21049-21227 | K线数据加载处理 |
| 0x41CEB0 | 21540-21594 | 数据回调函数 |
| 0x594FC0 | 301460-301643 | K线数据格式转换 |
| 0x59B050 | 305690-305826 | K线数据写入缓冲区 |
| 0x59AE60 | 305540-305665 | 周期类型判断 |

| 功能 | 源码行 | 内容 |
|------|--------|------|
| 主对象赋值 | 310007 | `DAT_00c90b34 = param_1` |
| 品种列表读取 | 22734 | `*(int *)(DAT_00c90b34 + 0x94)` |
| 时间转换 | 21198-21199 | Excel公式 |
| OHLC复制 | 21204-21209 | 数据结构填充 |

---

## 8. 全局变量地址

| 符号 | VA地址 | 值 | 说明 |
|------|--------|-----|------|
| DAT_00c90b34 | 0x00C90B34 | 指针 | 主对象 |
| DAT_00a0b7b0 | 0x00A0B7B0 | 86400 | 一天秒数 |
| DAT_00a0d2b0 | 0x00A0D2B0 | 25569 | Excel基准 |
| DAT_00a0d2d0 | 0x00A0D2D0 | 常量 | 时间计算用 |

---

## 9. 工具清单

| 工具 | 路径 | 功能 |
|------|------|------|
| export_1min_final.py | tools/data_export/ | 1分钟K线导出 |
| scan_exact.py | tools/data_export/ | 内存扫描验证 |
| decompiled_all.c | tools/ghidra/scripts/ | 完整反编译源码 |

---

## 10. 其他分析记录

### 10.1 加密分析
- 算法: DES (SSLeay 0.8.2)
- 密钥来源: SAVEKEY (20字符A-P编码)
- 服务器: 101.245.71.27:6666

### 10.2 文件格式
- ivar.dat: 品种定义文件
- DAY.DY2: 日K数据文件
- .1min/.5min/.day: 周期数据文件

---

## 11. 待完成

- [ ] DES密钥解码逻辑分析
- [ ] TCP协议格式分析
- [ ] 实时数据订阅功能



## 说明
- 获取蜡烛图数据