# 5分钟K线数据内存存储分析

## 概述

本文档详细分析isky.exe程序中5分钟K线数据的内存存储机制，包括：
- 动态查找内存地址的方法
- 数据定位的完整指针链路
- 所有相关函数的详细分析
- 数据提取的完整流程

---

## 动态查找内存地址

### 重要说明

**内存地址在每次程序启动时可能发生变化**，因为：
1. Windows使用动态内存分配，堆地址每次不同
2. ASLR (地址空间布局随机化) 机制
3. 程序状态不同，对象分配位置不同

### 静态地址 vs 动态地址

| 类型 | 地址 | 说明 |
|------|------|------|
| **静态地址** | 0x00c90b34 | 主对象指针存储位置，始终不变 |
| **静态地址** | 0x00c90c3c | 配置对象指针，始终不变 |
| **动态地址** | main_obj值 | 主对象实际地址，每次启动不同 |
| **动态地址** | variety_list | 品种列表地址，动态分配 |
| **动态地址** | buffer指针 | 数据缓冲区地址，动态分配 |

### 查找流程（Python实现）

```python
import pymem
import struct

pm = pymem.Pymem("isky.exe")

# 1. 从静态地址读取主对象指针
def read_ptr(pm, addr):
    return struct.unpack('<I', pm.read_bytes(addr, 4))[0]

main_obj = read_ptr(pm, 0x00c90b34)  # 静态地址
print(f"主对象地址: 0x{main_obj:08X}")  # 动态值

# 2. 从主对象读取品种数量和列表
variety_count = struct.unpack('<i', pm.read_bytes(main_obj + 0x60, 4))[0]
variety_list = read_ptr(pm, main_obj + 0x94)
print(f"品种数量: {variety_count}")
print(f"品种列表地址: 0x{variety_list:08X}")  # 动态值

# 3. 遍历品种列表
for i in range(variety_count):
    variety = read_ptr(pm, variety_list + i * 4)  # 动态地址
    name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore')
    print(f"品种 '{name}' 地址: 0x{variety:08X}")

    # 4. 定位K线管理器
    ptr_1fc = read_ptr(pm, variety + 0x1fc)  # 动态地址
    iVar1 = read_ptr(pm, ptr_1fc + 8)
    head = read_ptr(pm, iVar1 + 0x0c)

    # 5. 遍历链表找到5分钟数据
    node = head
    while node != 0:
        meta = read_ptr(pm, node + 8)
        count_val = struct.unpack('<i', pm.read_bytes(meta + 0x18, 4))[0]

        if count_val == 5:  # 5分钟数据节点
            buffer = read_ptr(pm, meta + 0x24)  # 动态地址
            print(f"  5分钟数据缓冲区: 0x{buffer:08X}")
            break

        node = read_ptr(pm, node)
```

### 验证地址有效性

```python
def is_valid_ptr(addr):
    """验证指针地址是否有效"""
    return addr != 0 and addr < 0x80000000

def safe_read(pm, addr, size, chunk_size=0x10000):
    """安全分块读取内存"""
    if not is_valid_ptr(addr):
        return bytes()

    data = bytearray()
    for offset in range(0, size, chunk_size):
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            data.extend(chunk)
        except:
            break  # 读取失败则停止
    return bytes(data)
```

---

## 数据定位路径

### 完整指针链路

```
静态地址 DAT_00c90b34 (主对象指针存储位置)
    ↓ read_ptr()
动态值 main_obj (主对象实际地址)
    ↓
+0x60 → variety_count (品种数量, int)
+0x94 → variety_list (品种列表指针, ptr)
    ↓
variety_list + index*4 → variety (品种对象指针, 动态)
    ↓
variety + 0x08 → 品种名称 (6字节, GBK编码)
variety + 0x1FC → ptr_1fc (K线管理器, 动态)
    ↓
ptr_1fc + 0x08 → iVar1 (链表管理对象, 动态)
    ↓
iVar1 + 0x0C → head (链表头节点, 动态)
    ↓
链表遍历 node → node + 8 → meta (元数据, 动态)
    ↓
meta + 0x18 → count (数据间隔标识)
meta + 0x24 → buffer (数据缓冲区, 动态)
    ↓
buffer + offset → K线数据 (41字节stride)
```

### 内存地址示例（某次运行）

| 层级 | 偏移/地址 | 值 | 说明 |
|------|----------|-----|------|
| 静态 | 0x00c90b34 | - | 主对象指针存储位置 |
| 动态 | read结果 | 0x08206020 | main_obj实际地址 |
| 动态 | main_obj+0x60 | 2 | 品种数量 |
| 动态 | main_obj+0x94 | 动态 | 品种列表指针 |
| 动态 | variety+0x1FC | 0x05F87C14 | K线管理器 |
| 动态 | ptr_1fc+0x08 | 0x05FFB370 | iVar1 |
| 动态 | iVar1+0x0C | 0x032DD700 | 链表头 |
| 动态 | meta+0x24 | 0x069049F0 | 5分钟缓冲区 |

---

## Node链表结构

### 链表节点结构 (每个节点12字节)

```
偏移    字段              类型      说明
+0x00   next_node         ptr       下一个节点指针
+0x04   未使用/其他       -         可能是prev或其他
+0x08   meta              ptr       元数据对象指针
```

### 链表遍历代码

```c
// 遍历链表的逻辑
node = head;
visited = set();

while (node != 0 && node not in visited) {
    visited.add(node);

    next_node = *(int *)(node + 0x00);  // 下一个节点
    meta = *(int *)(node + 0x08);        // 元数据指针

    // 处理当前节点...

    node = next_node;  // 移到下一个节点
}
```

### Meta元数据结构

```
偏移    字段              类型      说明
+0x00   VTable            ptr       虚函数表指针
+0x04   未使用            -         
+0x08   未使用            -         
+0x0C   未使用            -         
+0x10   未使用            -         
+0x14   period            byte      周期类型(始终为1)
+0x15   未使用            -         
+0x16   未使用            -         
+0x17   未使用            -         
+0x18   count             int       数据间隔标识
+0x1C   其他              -         
+0x20   未使用            -         
+0x24   buffer            ptr       数据缓冲区指针
+0x28   其他              -         
...
```

### count字段含义对照表

| count值 | 数据类型 | 每天记录数 | 存储节点 | 用途 |
|---------|---------|-----------|---------|------|
| -1 | 实时1分钟 | ~391条 | Node[1] | 当天实时数据 |
| 1 | 历史1分钟 | ~390条 | Node[2] | 历史1分钟数据 |
| 5 | 5分钟聚合 | ~78条 | Node[3] | **本文档重点** |
| 10 | 10分钟聚合 | ~39条 | Node[4] | 中周期分析 |
| 15 | 15分钟聚合 | ~26条 | 其他 | 中周期分析 |
| 60 | 60分钟聚合 | ~7条 | 其他 | 长周期分析 |

**关键发现**：
- `meta+0x14`的period字段**始终为1**
- 实际数据间隔由`meta+0x18`的count字段决定
- count值乘以1分钟即为实际数据间隔

---

## K线数据格式 (41字节stride)

### 内存布局详解

```
偏移    字段              类型      大小    说明
+0x00   时间戳            double    8字节   Excel日期格式
+0x08   开盘价            float     4字节   单位: 元
+0x0C   最高价            float     4字节   单位: 元
+0x10   最低价            float     4字节   单位: 元
+0x14   收盘价            float     4字节   单位: 元
+0x18   成交量            float     4字节   单位: 手
+0x1C   持仓量?           float     4字节   可能是持仓
+0x20   未使用            -         4字节   
+0x24   未使用            -         4字节   
+0x28   其他标记          byte      1字节   
总计: 41字节 (0x29)
```

### 数据写入逻辑（FUN_0059b050）

```c
// 写入一条K线记录到缓冲区
pdVar7 = (double *)(iVar5 * 0x29 + *(int *)(param_2 + 0x1c));  // 计算偏移

*pdVar7 = local_38;                    // +0x00: 时间戳 (double)
*(float *)(pdVar7 + 1) = local_34;     // +0x08: 开盘价 (float)
*(float *)(pdVar7 + 2) = local_34;     // +0x10: 最高价/最低价
*(float *)((int)pdVar7 + 0x14) = fStack_1c;  // +0x14: 收盘价
*(float *)(pdVar7 + 3) = fStack_18;    // +0x18: 成交量
*(float *)((int)pdVar7 + 0x1c) = fStack_14;  // +0x1C: 其他
pdVar7[4] = CONCAT44(uStack_c, local_10);     // +0x20: 其他
*(undefined1 *)(pdVar7 + 5) = local_8;         // +0x28: 标记
```

### 时间戳转换公式

```python
EXCEL_BASE = 25569  # Excel基准日期(1899-12-30)
BEIJING_OFFSET = 28800  # UTC+8小时对应的秒数

def excel_to_beijing(excel):
    """
    Excel日期格式转换为北京时间

    Excel日期: 天数从1899-12-30开始计算
    Unix时间戳: 秒数从1970-01-01开始计算

    转换公式:
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    """
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None
```

### 时间戳验证范围

```python
# 有效时间戳范围检查
EXCEL_BASE = 25569  # 1899-12-30
MIN_VALID = EXCEL_BASE  # 最小有效值
MAX_VALID = 50000   # 约2136年，防止无效数据

if excel < MIN_VALID or excel > MAX_VALID:
    # 无效时间戳，跳过
    continue
```

---

## 缓冲区容量分析

### Node[2] (1分钟历史数据)

| 参数 | 值 | 计算方式 |
|------|-----|---------|
| 总记录数 | ~12,787条 | 实际扫描统计 |
| 每天记录 | ~390条 | 交易日分钟数 |
| 有效天数 | ~33个交易日 | 12787 / 390 ≈ 33 |
| 缓冲区大小 | ~524KB | 12787 * 41字节 |

**问题**：33天滚动覆盖，历史数据会丢失

### Node[3] (5分钟聚合数据)

| 参数 | 值 | 计算方式 |
|------|-----|---------|
| 总记录数 | ~7,806条 | 实际扫描统计 |
| 每天记录 | ~78条 | 交易时段分钟数/5 |
| 有效天数 | ~100个交易日 | 7806 / 78 ≈ 100 |
| 缓冲区大小 | ~320KB | 7806 * 41字节 |

**优势**：容量大，可保留更长时间历史数据

### 缓冲区分配函数 FUN_005b2200

```c
void FUN_005b2200(int param_1, int param_2, int param_3) {
    // param_1: 显示对象基址
    // param_2: 需要的记录数量
    // param_3: 索引/类型

    piVar2 = (int *)(param_1 + 0xa34 + param_3 * 0x10);

    if (piVar2[2] < param_2) {  // 当前容量不足
        iVar3 = (param_2 + 1) * 0x2d;  // 计算分配大小 (45字节每条)

        if (piVar2[1] != 0) {
            FID_conflict__free(piVar2[1]);  // 释放旧缓冲区
        }

        piVar2[1] = FUN_00601a16(iVar3);  // 分配新缓冲区
        *piVar2 = iVar3;                   // 记录大小
        piVar2[2] = param_2;               // 记录容量
    }

    piVar2[3] = (*DAT_00a0a674)();  // 记录时间戳
}
```

### 缓冲区分配结构

```
显示对象 + 0xa34 + index*0x10:
+0x00: 分配大小
+0x04: 缓冲区指针
+0x08: 记录容量
+0x0C: 时间戳
```

---

## 相关函数详细分析

### FUN_0058b330 (网络数据接收)

**地址**: VA 0x58B330

**功能**: 接收网络实时K线数据，构造数据包并调用路由函数

```c
void __thiscall FUN_0058b330(
    int param_1,      // 数据包信息
    char param_2,     // 数据类型标志
    undefined4 param_3,
    undefined4 param_4,
    undefined4 param_5
) {
    // 1. 构造数据包结构
    _memset(local_74, 0, 0x60);  // 清空96字节缓冲区

    local_72 = *(ushort *)(param_1 + 0x58);  // 品种索引
    local_70 = param_2;                       // 数据类型

    // 2. 分配数据结构内存
    iVar2 = FUN_006019d9(0xb8);  // 分配184字节
    if (iVar2 != 0) {
        iVar2 = FUN_005144b0(uVar1);  // 初始化
    }

    // 3. 调用VTable函数处理数据包
    (**(code **)(**(int **)(DAT_00c90b34 + 0x33d0) + 0xe8))
        (local_74, iVar2 + 8, 0, 1);

    // 4. 设置数据包属性
    *(undefined4 *)(iVar2 + 0xb0) = 0xffffffff;  // 标记
    *(undefined4 *)(iVar2 + 0xb4) = param_4;     // 其他参数

    // 5. 调用数据路由函数
    if (local_70 == '\0') {
        // 获取品种指针
        uVar4 = *(undefined4 *)(*(int *)(DAT_00c90b34 + 0x94) + local_72 * 4);
        // 路由到对应缓冲区
        FUN_0059b050(uVar4, iVar2 + 8);
    }
}
```

**数据包结构 (0xB8 = 184字节)**:

```
+0x08: K线数据开始位置
+0x50: 时间戳字段
+0xB0: 标记字段 (-1表示特殊)
+0xB4: 其他参数
```

---

### FUN_0059b050 (数据路由)

**地址**: VA 0x59B050

**功能**: 根据数据类型将K线数据路由到正确的缓冲区

```c
void FUN_0059b050(undefined4 param_1, int param_2) {
    // param_1: 品种对象指针
    // param_2: 数据包指针

    cVar2 = *(char *)(param_2 + 0xc);  // 读取数据类型

    if (cVar2 == '\0') {
        // 类型0: 新增K线记录
        FUN_005bc9b0();
        iVar5 = FUN_005b4640(&local_30, param_1);

        // 写入缓冲区
        iVar5 = *(int *)(param_2 + 0x14);  // 当前记录位置
        pdVar7 = (double *)(iVar5 * 0x29 + *(int *)(param_2 + 0x1c));

        // 写入各字段...
        *(int *)(param_2 + 0x14) = *(int *)(param_2 + 0x14) + 1;  // 记录数+1
    }
    else if (cVar2 == '\x01') {
        // 类型1: 更新现有K线
        iVar5 = *(int *)(param_2 + 0x10);

        if (iVar5 == 0 || iVar5 == -4) {
            FUN_00596a40(param_1, param_2);  // 更新K线
        }
        else if (iVar5 == -1) {
            FUN_00596cf0(param_1, param_2);  // 删除/重置K线
        }
        else if (iVar5 > 0) {
            FUN_005966c0(param_1, param_2);  // 批量处理
        }
    }
    else if (cVar2 == '\x02') {
        // 类型2: 批量数据写入
        FUN_005966c0(param_1, param_2);
    }
}
```

**数据类型说明**:

| param_2+0xc值 | 类型 | 处理函数 |
|---------------|------|---------|
| 0x00 | 新增K线 | 直接写入 |
| 0x01 | 更新K线 | FUN_00596a40 |
| 0x02 | 批量数据 | FUN_005966c0 |

---

### FUN_005966c0 (批量数据写入)

**地址**: VA 0x5966C0

**功能**: 批量写入多条K线数据到缓冲区

```c
undefined4 FUN_005966c0(int param_1, int param_2) {
    // param_1: 品种对象
    // param_2: 数据包

    // 读取品种信息
    fVar2 = *(float *)(param_1 + 0xe0);   // 价格因子?
    local_34 = *(float *)(param_1 + 0xa8); // 开盘价
    local_38 = *(float *)(param_1 + 0xdc); // 成交量因子?

    // 检查是否需要扩容
    if (*(float *)(param_2 + 0x30) < local_38) {
        local_18 = *(double *)(param_2 + 0x28) + local_18;

        if (local_18 <= local_10) {
            // 计算缓冲区位置
            iVar6 = *(int *)(param_2 + 0x14);
            pdVar10 = (double *)(iVar6 * 0x29 + *(int *)(param_2 + 0x1c));

            // 写入数据
            *pdVar10 = local_20;              // 时间戳
            *(float *)(pdVar10 + 1) = local_34;  // 开盘价
            *(float *)((int)pdVar10 + 0xc) = local_34;  // 最高价
            *(float *)(pdVar10 + 2) = local_34;  // 最低价
            *(float *)((int)pdVar10 + 0x14) = local_34;  // 收盘价
            *(float *)((int)pdVar10 + 0x1c) = fVar2 - *(float *)(param_2 + 0x34);  // 成交量差值
            *(float *)(pdVar10 + 3) = local_38 - fVar4;  // 其他
            *(undefined4 *)(pdVar10 + 4) = uVar3;  // 其他

            *(int *)(param_2 + 0x14) = *(int *)(param_2 + 0x14) + 1;  // 记录数+1
            *(double *)(param_2 + 0x28) = *pdVar10;  // 更新时间戳

            return 1;
        }
    }

    // 更新现有记录
    iVar8 = *(int *)(param_2 + 0x1c);
    iVar6 = iVar6 * 0x29;

    // 更新最高价
    if (local_34 < *(float *)(iVar8 + iVar6 - 0x1d)) {
        *(float *)(iVar8 + iVar6 - 0x1d) = local_34;
    }

    // 更新最低价
    if (local_34 < *(float *)(iVar8 + iVar6 - 0x19)) {
        *(float *)(iVar8 + iVar6 - 0x19) = local_34;
    }

    // 累加成交量
    *(float *)(iVar8 + iVar6 - 0xd) =
        (fStack_14 - *(float *)(param_2 + 0x34)) + *(float *)(iVar8 + iVar6 - 0xd);

    return 0;
}
```

---

### FUN_00596a40 (K线更新)

**地址**: VA 0x596A40

**功能**: 更新现有K线记录的价格和成交量

```c
bool FUN_00596a40(int param_1, int param_2) {
    // 获取品种信息和数据包信息

    iVar1 = *(int *)(param_2 + 0x1c);  // 缓冲区地址
    iVar2 = *(int *)(param_2 + 0x14);  // 当前记录索引

    iVar2 = iVar2 * 0x29;  // 计算偏移 (stride=41)

    // 更新最高价
    pfVar1 = (float *)(iVar1 + iVar2 - 0x1d);
    if (local_34 < *pfVar1 || local_34 == *pfVar1) {
        if (local_34 < *(float *)(iVar1 + iVar2 - 0x19)) {
            *(float *)(iVar1 + iVar2 - 0x19) = local_34;  // 更新最低价
        }
    } else {
        *(float *)(iVar1 + iVar2 - 0x1d) = local_34;  // 更新最高价
    }

    // 更新收盘价
    *(float *)(iVar1 + iVar2 - 0x15) = local_34;

    // 累加成交量
    *(float *)(iVar1 + iVar2 - 0xd) =
        (fStack_14 - *(float *)(param_2 + 0x34)) + *(float *)(iVar1 + iVar2 - 0xd);

    // 保存其他数据
    *(undefined4 *)(iVar1 + iVar2 - 9) = local_10;

    // 检查是否超过时间限制
    if ((*(int *)(DAT_00c90b34 + 0x4c) < *(int *)(param_2 + 0x3c)) ||
        (*(uint *)(DAT_00c90b34 + 0x48) < *(uint *)(param_2 + 0x38))) {
        return true;
    }

    return false;
}
```

---

### FUN_00514500 (缓冲区初始化)

**地址**: VA 0x514500

**功能**: 初始化K线数据缓冲区结构

```c
undefined4 * FUN_00514500(undefined4 *param_1, uint param_2, undefined4 param_3) {
    // param_1: 目标结构指针
    // param_2: 记录容量
    // param_3: 周期类型

    FUN_0057cd90(1);

    param_1[0x2c] = param_3;  // 周期类型存储
    param_1[7] = param_2;     // 记录容量

    // 设置VTable
    *param_1 = &PTR_FUN_00a37440;
    param_1[2] = &PTR_LAB_00a37448;
    param_1[0x1c] = &PTR_LAB_00a37474;

    // 分配缓冲区内存
    // 大小 = param_2 * 0x29 (记录数 * 41字节)
    uVar2 = FUN_00601a16(param_2 * 0x29);
    param_1[9] = uVar2;  // 缓冲区指针存储位置

    return param_1;
}
```

**初始化后的结构**:

```
param_1结构:
+0x00: VTable指针
+0x1C: 另一个VTable
+0x1C*4=0x28: 其他
+0x07*4=0x1C: 实际是+0x1C
+0x09*4=0x24: buffer指针
+0x2C*4=0xB0: period (周期类型)
```

---

### FUN_005a9eb0 (数据加载回调)

**地址**: VA 0x5A9EB0

**功能**: 数据加载完成后的处理回调

```c
void __thiscall FUN_005a9eb0(
    int *param_1,     // 显示对象
    int param_2,      // 品种索引
    double *param_3,  // 参数
    int param_4,      // 模式
    int param_5,      // 数量
    int param_6,      // 标志
    undefined4 param_7
) {
    if (param_5 == 0) {
        // 简单模式，直接调用
        if (param_6 != 0) {
            (**(code **)(*DAT_00c90b34 + 0x90))(param_5, 0, 0, param_2, 0);
        }
    }
    else if (param_4 == 1) {
        // 模式1: 先Fetch再比较
        (**(code **)(*param_1 + 0x88))(param_2, param_5, local_40, 1, ...);
        // 检查是否匹配
        if (local_40[0] == *local_48) {
            // 匹配，直接处理
        }
    }

    // 调用Load函数获取数据
    iVar2 = (**(code **)(*param_1 + 0xa8))(param_5, param_2);

    // 分配显示缓冲区
    FUN_005b2200(param_4 + iVar2 * 2, 1);

    // 调用Fetch函数读取数据
    iVar3 = param_1[0x292];  // 显示缓冲区偏移0xA48
    local_50 = (**(code **)(*param_1 + 0x88))(param_2, param_5, iVar3, iVar2, ...);

    // 调用Store函数存储数据
    if (0 < (int)local_48) {
        (**(code **)(*param_1 + 0x98))(param_2, param_5, local_44, local_48, local_4c);
    }

    // 调用显示更新
    if (param_6 != 0) {
        (**(code **)(*DAT_00c90b34 + 0x90))(param_5, local_44, local_48, param_2, 0);
    }
}
```

**VTable函数指针**:

```
param_1对象VTable:
+0x88: Fetch (读取数据)
+0x98: Store (存储数据)
+0xA8: Load (加载数据)
+0xB8: Process (处理数据)
+0xE8: 构造数据包
```

---

### FUN_005b2200 (显示缓冲区分配)

**地址**: VA 0x5B2200

**功能**: 为图表显示分配数据缓冲区

```c
void __thiscall FUN_005b2200(int param_1, int param_2, int param_3) {
    // param_1: 显示对象基址
    // param_2: 需要的记录数
    // param_3: 类型索引

    // 计算缓冲区信息结构位置
    piVar2 = (int *)(param_1 + 0xa34 + param_3 * 0x10);

    // 检查是否需要扩容
    if (piVar2[2] < param_2) {
        // 计算新的分配大小
        // 每条记录45字节 (比实际41字节多4字节)
        iVar3 = (param_2 + 1) * 0x2d;

        // 释放旧缓冲区
        if (piVar2[1] != 0) {
            FID_conflict__free(piVar2[1]);
        }

        // 分配新缓冲区
        iVar1 = FUN_00601a16(iVar3);  // 内存分配函数
        piVar2[1] = iVar1;  // 缓冲区指针
        *piVar2 = iVar3;     // 分配大小
        piVar2[2] = param_2; // 记录容量
    }

    // 记录时间戳
    iVar3 = (*DAT_00a0a674)();
    piVar2[3] = iVar3;
}
```

**缓冲区信息结构** (每个16字节):

```
param_1 + 0xa34 + index * 0x10:
+0x00 (piVar2[0]): 分配大小
+0x04 (piVar2[1]): 缓冲区指针
+0x08 (piVar2[2]): 记录容量
+0x0C (piVar2[3]): 时间戳
```

---

## 数据存储生命周期

### 完整数据流程图

```
┌─────────────────────────────────────────────────────────────┐
│                    网络数据接收                               │
│                  FUN_0058b330                                │
│  ┌─────────────────────────────────────────┐                │
│  │ 接收实时K线数据包                        │                │
│  │ 构造184字节(0xB8)数据结构               │                │
│  └─────────────────────────────────────────┘                │
└───────────────────────────┬─────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                    数据路由                                  │
│                  FUN_0059b050                                │
│  ┌─────────────────────────────────────────┐                │
│  │ 检查param_2+0xc数据类型                  │                │
│  │ ├─ 0x00: 新增K线                        │                │
│  │ ├─ 0x01: 更新K线 → FUN_00596a40         │                │
│  │ └─ 0x02: 批量数据 → FUN_005966c0        │                │
│  └─────────────────────────────────────────┘                │
└───────────────────────────┬─────────────────────────────────┘
                            ↓
          ┌─────────────────┼─────────────────┐
          ↓                 ↓                 ↓
┌───────────────┐   ┌───────────────┐   ┌───────────────┐
│ Node[1]       │   │ Node[2]       │   │ Node[3]       │
│ count=-1      │   │ count=1       │   │ count=5       │
│ 实时1分钟     │   │ 历史1分钟     │   │ 5分钟聚合     │
│ 容量~400条    │   │ 容量~12800条  │   │ 容量~7800条   │
│ 当天数据      │   │ ~33交易日     │   │ ~100交易日    │
└───────────────┘   └───────────────┘   └───────────────┘
          │                 │                 │
          │   滚动覆盖       │   滚动覆盖       │
          │   新数据替换旧数据│   新数据替换旧数据│
          ↓                 ↓                 ↓
┌─────────────────────────────────────────────────────────────┐
│                    内存缓冲区                                │
│  ┌─────────────────────────────────────────┐                │
│  │ 41字节stride的K线记录数组               │                │
│  │ [时间戳][开][高][低][收][量][其他]      │                │
│  └─────────────────────────────────────────┘                │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                    数据导出                                  │
│  ┌─────────────────────────────────────────┐                │
│  │ Python脚本扫描内存                       │                │
│  │ 解析41字节格式                           │                │
│  │ 转换时间戳和价格                         │                │
│  │ 导出CSV/导入数据库                       │                │
│  └─────────────────────────────────────────┘                │
└─────────────────────────────────────────────────────────────┘
```

### 数据来源与去向

| 来源 | 函数 |去向 |
|------|------|------|
| 网络实时数据 | FUN_0058b330 | Node[1]实时缓冲区 |
| 网络批量数据 | FUN_005966c0 | Node[2-6]历史缓冲区 |
| 数据更新 | FUN_00596a40 | 更新现有K线记录 |
| UI显示请求 | FUN_005a9eb0 | 显示缓冲区(param_1[0x292]) |

---

## 5分钟数据提取完整流程

### Python完整实现

```python
#!/usr/bin/env python3
"""
5分钟K线数据提取完整实现
"""

import struct
from datetime import datetime, timezone, timedelta
from collections import Counter
import csv

try:
    import pymem
except ImportError:
    print("需要安装: pip install pymem")
    exit(1)

# ============ 常量定义 ============
EXCEL_BASE = 25569
BEIJING_OFFSET = 28800
STRIDE = 41  # 每条记录41字节

# ============ 工具函数 ============
def read_ptr(pm, addr):
    """读取4字节指针"""
    try:
        return struct.unpack('<I', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def read_int(pm, addr):
    """读取4字节整数"""
    try:
        return struct.unpack('<i', pm.read_bytes(addr, 4))[0]
    except:
        return 0

def is_valid_addr(addr):
    """验证地址有效性"""
    return addr != 0 and addr < 0x80000000

def safe_read(pm, addr, size, chunk_size=0x10000):
    """安全分块读取内存"""
    if not is_valid_addr(addr):
        return bytes()

    data = bytearray()
    for offset in range(0, size, chunk_size):
        try:
            chunk = pm.read_bytes(addr + offset, min(chunk_size, size - offset))
            data.extend(chunk)
        except:
            break
    return bytes(data)

def excel_to_beijing(excel):
    """Excel时间戳转换"""
    unix_utc = (excel - EXCEL_BASE) * 86400 - BEIJING_OFFSET
    try:
        dt_utc = datetime.fromtimestamp(unix_utc, tz=timezone.utc)
        return dt_utc + timedelta(hours=8)
    except:
        return None

# ============ 数据提取函数 ============
def parse_kline_record(data, offset):
    """解析单条K线记录"""
    try:
        # 时间戳
        excel = struct.unpack('<d', data[offset:offset+8])[0]
        if excel < EXCEL_BASE or excel > 50000:
            return None

        dt = excel_to_beijing(excel)
        if dt is None:
            return None

        # OHLCV
        o = struct.unpack('<f', data[offset+8:offset+12])[0]
        h = struct.unpack('<f', data[offset+12:offset+16])[0]
        l = struct.unpack('<f', data[offset+16:offset+20])[0]
        c = struct.unpack('<f', data[offset+20:offset+24])[0]
        v = struct.unpack('<f', data[offset+24:offset+28])[0]

        # 验证数据有效性
        if o > 0 and c > 0 and o < 100000 and h >= l:
            return {
                'datetime': dt.strftime('%Y-%m-%d %H:%M:%S'),
                'open': round(o, 2),
                'high': round(h, 2),
                'low': round(l, 2),
                'close': round(c, 2),
                'volume': int(v) if v > 0 else 0,
            }
    except:
        pass
    return None

def find_5min_buffer(pm):
    """查找5分钟数据缓冲区"""
    # 步骤1: 从静态地址读取主对象
    main_obj = read_ptr(pm, 0x00c90b34)
    if not is_valid_addr(main_obj):
        print("主对象地址无效")
        return None, None, None

    # 步骤2: 读取品种数量和列表
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)

    # 步骤3: 遍历品种
    for i in range(variety_count):
        variety = read_ptr(pm, variety_list + i * 4)
        if not is_valid_addr(varity):
            continue

        # 读取品种名称
        name = pm.read_bytes(variety + 8, 6).decode('gbk', errors='ignore').strip('\x00')

        # 步骤4: 定位K线管理器
        ptr_1fc = read_ptr(pm, variety + 0x1fc)
        if not is_valid_addr(ptr_1fc):
            continue

        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if not is_valid_addr(iVar1):
            continue

        head = read_ptr(pm, iVar1 + 0x0c)
        if not is_valid_addr(head):
            continue

        # 步骤5: 遍历链表找count=5节点
        visited = set()
        node = head

        while node != 0 and node not in visited and len(visited) < 30:
            visited.add(node)

            meta = read_ptr(pm, node + 8)
            if not is_valid_addr(meta):
                break

            count_val = read_int(pm, meta + 0x18)

            if count_val == 5:  # 找到5分钟数据节点
                buffer = read_ptr(pm, meta + 0x24)
                return variety, name, buffer

            node = read_ptr(pm, node)

    return None, None, None

def extract_5min_data(pm, buffer, target_date=None):
    """提取5分钟K线数据"""
    if not is_valid_addr(buffer):
        return []

    # 读取缓冲区数据
    data = safe_read(pm, buffer, 0x80000)

    if len(data) < STRIDE:
        return []

    records = []

    for j in range(0, len(data) - STRIDE, STRIDE):
        rec = parse_kline_record(data, j)
        if rec is None:
            continue

        # 过滤目标日期
        if target_date is None or rec['datetime'].startswith(target_date):
            records.append(rec)

    return records

# ============ 主程序 ============
def main():
    pm = pymem.Pymem("isky.exe")
    print(f"PID: {pm.process_id}")

    # 查找5分钟缓冲区
    variety, name, buffer = find_5min_buffer(pm)

    if buffer is None:
        print("未找到5分钟数据缓冲区")
        pm.close_process()
        return

    print(f"品种: {name}")
    print(f"缓冲区地址: 0x{buffer:08X}")

    # 提取数据
    records = extract_5min_data(pm, buffer)

    print(f"提取记录数: {len(records)}")

    # 去重
    records.sort(key=lambda x: x['datetime'])
    seen = set()
    unique = [r for r in records if r['datetime'] not in seen and not seen.add(r['datetime'])]

    print(f"去重后: {len(unique)}")

    # 统计日期分布
    by_date = Counter(r['datetime'].split()[0] for r in unique)
    print(f"日期分布: {dict(sorted(by_date.items())[-10:])}")

    pm.close_process()

    # 导出CSV
    if unique:
        csv_file = "trade_5min_export.csv"
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['datetime', 'open', 'high', 'low', 'close', 'volume'])
            writer.writeheader()
            writer.writerows(unique)
        print(f"导出: {csv_file}")

if __name__ == "__main__":
    main()
```

---

## 注意事项

### 内存读取安全

| 问题 | 解决方案 |
|------|---------|
| GetLastError 299 | 使用分块读取，chunk_size=0x10000 |
| 地址无效 | 验证 addr != 0 && addr < 0x80000000 |
| 缓冲区溢出 | 限制读取大小，不超过实际缓冲区 |

### 数据过滤规则

| 字段 | 有效范围 | 说明 |
|------|---------|------|
| 时间戳 | EXCEL_BASE ~ 50000 | 约1899年~2136年 |
| 价格 | 0 ~ 100000 | 合理价格范围 |
| 高低价关系 | high >= low | 必须满足 |

### 缓冲区限制

| Node类型 | 有效天数 | 原因 |
|---------|---------|------|
| Node[2] (1分钟) | ~33交易日 | 每天记录多，容量有限 |
| Node[3] (5分钟) | ~100交易日 | 每天记录少，容量大 |

---

## 相关文件

| 文件 | 说明 |
|------|------|
| `tools/data_export/export_5min_to_db.py` | 5分钟数据导出脚本 |
| `tools/data_export/deep_node_inspect.py` | Node结构深度分析 |
| `tools/data_export/scan_all_chain_heads.py` | 链表头扫描脚本 |
| `tools/ghidra/scripts/decompiled_all.c` | 反编译源码 (37MB) |
| `data/memory-data/trade_5min_apr_may.csv` | 导出的5分钟数据 |

---

## 版本信息

- 分析日期: 2026-05-28
- 目标程序: isky.exe
- 数据品种: YPTWS
- 数据周期: 5分钟