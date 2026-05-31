# isky.exe 加密与蜡烛图数据处理完整分析

## 1. 核心函数地址映射

| 函数名 | 虚函数表槽位 | 虚地址 | 描述 |
|--------|-------------|--------|------|
| ProcessCandleData | 0xB8 | 0x005A9EB0 | 主蜡烛图处理流水线 |
| FetchCandleRecords | 0x88 | 0x005AA360 | 获取蜡烛图记录 |
| LoadRawCandleData | 0xA8 | 0x005AA130 | 加载原始蜡烛数据 |
| CopyRawRecords | 0xB0 | 0x00591DF0 | 复制原始记录 |
| WriteCandleRecords | 0x98 | 0x005A89E0 | 写入处理后的记录 |
| MergeCandleRecords | - | 0x005AF160 | 合并蜡烛记录 |
| AllocBuffer | - | 0x005B2200 | 缓冲区分配 |
| HashLookup | - | 0x005B2B00 | 哈希查找 |
| ConvertCandleTime | - | 0x0041C290 | 时间转换 |

## 2. ProcessCandleData 详细分析 (VA 0x5A9EB0)

### 2.1 函数签名
```c
void __thiscall ProcessCandleData(
    int *this,           // 对象指针 (ecx)
    int param_2,         // 股票代码/ID
    double *param_3,     // 输出数据指针
    int param_4,         // 记录数量
    int param_5,         // 数据缓冲区
    int param_6,         // 标志位
    undefined4 param_7   // 额外参数
)
```

### 2.2 核心流程
```c
// 1. 获取记录数量
iVar2 = (**(code **)(*this + 0xa8))(param_5, param_2);  // LoadRawCandleData

// 2. 分配缓冲区
FUN_005b2200(param_4 + iVar2 * 2, 1);  // AllocBuffer

// 3. 获取原始数据
local_50 = (**(code **)(*this + 0x88))(param_2, param_5, ...);  // FetchCandleRecords

// 4. 合并记录 (使用 stride 0x29 = 41字节)
local_48 = FUN_005af160(local_44, iVar3, &local_50, local_48, param_4, param_7);

// 5. 写入处理后的数据
(**(code **)(*this + 0x98))(param_2, param_5, local_44, local_48, local_4c);  // WriteCandleRecords
```

### 2.3 关键发现
- **stride = 0x29 (41字节)** - 处理后记录大小
- 虚函数表调用链: +0xA8 → +0x88 → +0x98
- 全局容器指针: DAT_00c90b34 (用于 +0x90 回调)

## 3. 数据结构

### 3.1 原始蜡烛记录 (45字节)
```c
struct RawCandleRecord {
    uint8_t  marker;      // 0xAC 或 0xAD
    uint8_t  unknown[4];
    uint32_t step_counter; // step × 0x05B05B06 (95443718)
    float    open;
    float    high;
    float    low;
    float    close;
    double   volume;
    uint8_t  padding[12];
};  // 总计 45字节
```

### 3.2 处理后蜡烛记录 (41字节)
```c
struct ProcessedCandleRecord {
    double   datetime;    // Excel时间格式: (unix_ts - 28800) / 86400 + 25569
    float    open;
    float    high;
    float    low;
    float    close;
    double   volume;
    uint8_t  flag;
};  // 总计 41字节 (0x29)
```

### 3.3 时间转换公式
```
Excel_datetime = (unix_timestamp - 28800) / 86400 + 25569
```
其中:
- 28800 = 8小时 (北京时间偏移)
- 86400 = 1天的秒数
- 25569 = Excel日期基准 (1970-01-01)

## 4. 加密系统分析

### 4.1 加密DLL加载 (VA 0x89703B)
```c
// 加载 encrypt4.dll 或 encrypt8.dll
undefined4 FUN_0089703b(int param_1, short param_2) {
    // param_2: 加密位数 (-8, 8, 128, 192, 256)
    
    if (*(int *)(param_1 + 0x381) == 0) {
        iVar3 = FUN_008a4181(param_1, 0x32);  // 创建加密上下文
        
        // 加载DLL
        pcVar5 = "encrypt4.dll";
        if (param_2 == 8) {
            pcVar5 = "encrypt8.dll";
        }
        iVar4 = LoadLibrary(pcVar5);
        
        // 解析导出函数
        GetProcAddress(iVar4, "code4encryptInitLow");      // 偏移 0xC
        GetProcAddress(iVar4, "code4encryptFileSet");      // 偏移 0x1E
        GetProcAddress(iVar4, "code4encryptFileGetLow");   // 偏移 0x1A
        GetProcAddress(iVar4, "code4encryptFileInitUndoLow"); // 偏移 0x16
        GetProcAddress(iVar4, "code4setEncryptFileLow");   // 偏移 0x22
        GetProcAddress(iVar4, "encrypt4encryptFileHook");  // 偏移 0x26
        GetProcAddress(iVar4, "encrypt4decryptHook");      // 偏移 0x10
        GetProcAddress(iVar4, "file4preprocess");          // 偏移 0x2A
        GetProcAddress(iVar4, "file4preprocessDone");      // 偏移 0x2E
    }
}
```

### 4.2 A-P 编码算法 (VA 0x5B6350)
```c
// 编码: 将字节转换为A-P字符对
void FUN_005b6350(undefined4 section, undefined4 key, int data, int len) {
    for (int i = 0; i < len; i++) {
        // 低位 nibble → 'A'-'P'
        *(byte *)(output + i * 2) = (data[i] & 0xF) + 0x41;
        // 高位 nibble → 'A'-'P'
        *(byte *)(output + i * 2 + 1) = (data[i] >> 4 & 0xF) + 0x41;
    }
}

// 示例: 字节 0x12 → "CB" (低位2='C', 高位1='B')
```

### 4.3 A-P 解码算法 (VA 0x5B63C0)
```c
// 解码: 将A-P字符对转换为字节
int FUN_005b63c0(undefined4 section, undefined4 key, int output, int max_len) {
    for (int i = 0; i < encoded_len; i += 2) {
        // 第二字符 × 16 + 第一字符 - 81
        output[i/2] = encoded[i+1] * 16 + encoded[i] - 81;
    }
    return encoded_len / 2;
}
```

### 4.4 密钥存储结构
| 配置项 | 大小 | 编码 | 描述 |
|--------|------|------|------|
| SAVEKEY | 10字节 | A-P编码 | 存储的加密密钥 (实际5字节) |
| SYSINFONEW2 | 264字节 | A-P编码 | 系统信息 (用于密钥派生) |
| TEST_PASSWORD | - | 明文 | 默认密码 "wintrader" |
| JSD_DECRYPT | 4字节 | 整数 | 解密标志 (默认1) |
| JSD_PORT | 4字节 | 整数 | TCP端口 (默认0x5151=20817) |

### 4.5 密钥验证流程
```c
// 1. 初始化密钥缓冲区
local_3c[10] = {0};

// 2. 获取系统信息
FUN_005b63c0("ICONFIG", "SYSINFONEW2", acStack_24c, 0x108);

// 3. 格式化密钥
FUN_005b40a0(abStack_30, &DAT_00a101d4, config_value);

// 4. 读取存储密钥
iVar7 = FUN_005b63c0("ICONFIG", "SAVEKEY", local_3c, 10);

// 5. 比较密钥
if (strcmp(abStack_30, local_3c) == 0) {
    // 密钥有效
}
```

## 5. DES 加密特征

### 5.1 SSLeay 0.8.2 使用
- 在地址 0x006B24A4 发现字符串 "DES part of SSLeay"
- DES S-box 位于 0x0063CB65
- 使用1997年的开源加密库

### 5.2 加密相关字符串
```
0x00A9AAC8: "code4setEncryptFileLow"
0x00A9AAE0: "encrypt4encryptFileHook"
0x00A9AAF8: "encrypt4decryptHook"
```

## 6. 虚函数表结构 (VA 0x00A0D328)

### 6.1 已识别的槽位
| 槽位 | 偏移 | 函数地址 | 功能 |
|------|------|----------|------|
| 0x88 | +0x88 | 0x005AA360 | FetchCandleRecords |
| 0xA8 | +0xA8 | 0x005AA130 | LoadRawCandleData |
| 0x98 | +0x98 | 0x005A89E0 | WriteCandleRecords |
| 0xB8 | +0xB8 | 0x005A9EB0 | ProcessCandleData |
| 0xB0 | +0xB0 | 0x00591DF0 | CopyRawRecords |
| 0x90 | +0x90 | (全局回调) | DAT_00c90b34 |

## 7. 配置文件位置

配置存储在 Windows 注册表或 INI 文件:
- Section: "ICONFIG"
- Keys: SAVEKEY, SYSINFONEW2, PASSWORD, JSD_DECRYPT, JSD_PORT

## 8. TCP 协议参数

| 参数 | 值 | 描述 |
|------|-----|------|
| JSD_PORT | 20817 (0x5151) | 默认TCP端口 |
| 加密方式 | DES | SSLeay库实现 |
| 密钥长度 | 5字节 | 从SAVEKEY解码 |

---

## 附录: 关键代码引用

### A. MergeCandleRecords (VA 0x5AF160)
```c
int FUN_005af160(double *dest, double *src, int *count, double *input, ...) {
    // 使用 stride 0x29 (41字节) 合并记录
    pdVar14 = (double *)(iVar13 * 0x29 + (int)input);
    pdVar12 = (double *)(iVar10 * 0x29 + (int)src);
    // ... 合并逻辑
}
```

### B. AllocBuffer (VA 0x5B2200)
```c
void FUN_005b2200(int param_1, int param_2, int param_3) {
    // 分配大小 = (param_2 + 1) × 0x2d (45字节)
    iVar3 = (param_2 + 1) * 0x2d;
    piVar2[1] = malloc(iVar3);
}
```

---

*分析完成时间: 2026-05-01*
*工具: Ghidra 反编译器*