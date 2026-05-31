# isky.exe 逆向工程分析总结

## 分析完成状态

| 任务 | 状态 | 结果 |
|------|------|------|
| ProcessCandleData 函数分析 | ✅ 完成 | VA 0x5A9EB0, 41字节 stride |
| 加密函数分析 | ✅ 完成 | encrypt4.dll, DES加密 |
| A-P 编码算法 | ✅ 完成 | VA 0x5B6350/0x5B63C0 |
| 密钥存储结构 | ✅ 完成 | SAVEKEY, SYSINFONEW2 |
| VTable 结构 | ✅ 完成 | 64槽位, VA 0x00A0D328 |
| TCP 流量解密验证 | ⏸ 暂停 | 无实时流量 |

## 关键发现

### 1. 加密密钥
- **默认密码**: `wintrader`
- **派生密钥**: MD5("wintrader")[:8] = `8a219829be33e851`
- **存储格式**: A-P编码 (每个nibble映射到A-P字符)

### 2. 蜡烛数据处理流水线
```
RawCandleData (45字节)
    ↓ LoadRawCandleData (VTable +0xA8)
    ↓ FetchCandleRecords (VTable +0x88)
    ↓ MergeCandleRecords (0x5AF160)
    ↓ WriteCandleRecords (VTable +0x98)
ProcessedCandleData (41字节)
```

### 3. 时间转换公式
```
Excel_datetime = (unix_timestamp - 28800) / 86400 + 25569
```
- 28800秒 = 北京时间UTC+8偏移
- 25569 = Excel日期基准(1970-01-01对应的Excel天数)

### 4. 加密系统架构
```
encrypt4.dll / encrypt8.dll
    ↓ LoadLibrary
    ↓ GetProcAddress
加密函数表:
  +0x0C: code4encryptInitLow
  +0x10: encrypt4decryptHook
  +0x16: code4encryptFileInitUndoLow
  +0x1A: code4encryptFileGetLow
  +0x1E: code4encryptFileSet
  +0x22: code4setEncryptFileLow
  +0x26: encrypt4encryptFileHook
  +0x2A: file4preprocess
  +0x2E: file4preprocessDone
```

### 5. TCP协议参数
- **端口**: 20817 (0x5151)
- **加密**: DES (SSLeay 0.8.2)
- **配置**: JSD_DECRYPT=1 启用解密

## 文件结构

```
e:\vsCodeWorkspace\trade_decipher\
├── data/
│   ├── analysis/
│   │   └── isky_encryption_analysis.md    # 详细分析文档
│   └── export/
│   └── memory_dump/
│       ├── vtable.hex                      # 虚函数表
│       ├── globals.hex                     # 全局变量
│       ├── crypto_strings.hex              # 加密字符串
│       ├── des_sbox.hex                    # DES相关
│       ├── server_config.hex               # 服务器配置
│       ├── candle_processed.hex            # 处理后蜡烛数据
│       ├── candle_raw.hex                  # 原始蜡烛数据
│       └── processor_object.hex            # 处理器对象
├── tools/
│   ├── ghidra/
│   │   ├── scripts/
│   │   │   └── decompiled_all.c           # 反编译代码(1.3M行)
│   │   └── AnalyzeIskyUnpacked.java       # Ghidra脚本
│   ├── key_extractor/
│   │   └── isky_key_tool.py               # 密钥提取工具
│   └── mem_scanner/
│       └── analyze_candles_deep.py        # 蜡烛数据分析
└── memory/
    └── MEMORY.md                           # 项目记忆
```

## 下一步建议

1. **获取TCP流量**: 在交易时间段(09:30-11:30, 13:00-15:00)抓包
2. **验证解密**: 使用派生密钥解密实际TCP数据
3. **完善密钥提取**: 从配置文件ICONFIG.Ini读取实际SAVEKEY

## 技术参考

- Ghidra 11.4 (逆向分析)
- SSLeay 0.8.2 DES加密库(1997年)
- A-P nibble编码方案
- Excel datetime格式

---
*分析日期: 2026-05-01*