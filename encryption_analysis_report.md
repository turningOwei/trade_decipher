# 加密分析完整报告

## 1. 项目目标

破解神农臻品倚天行情分析端 (isky.exe) TCP 私有协议的对称加密密钥。

**目标软件**: isky.exe V5.70.151
**服务器**: 101.245.71.27:6666
**加密算法**: DES (SSLeay 0.8.2)

## 2. 加密系统概述

### 2.1 发现的加密组件

| 组件 | 地址 | 说明 |
|------|------|------|
| SSLeay DES | 0x0063CB65 | S-box 表 (非标准排列) |
| DES 弱密钥表 | 0x00B51B88 | SSLeay 弱密钥检测表 |
| encrypt4.dll | 动态加载 | 外部加密库（可选） |
| code4setEncryptFileLow | 0x00A9AAC8 | 设置加密函数 |
| encrypt4encryptFileHook | 0x00A9AAE0 | 加密钩子 |
| encrypt4decryptHook | 0x00A9AAF8 | 解密钩子 |

### 2.2 加密字符串

```
"DES part of SSLeay 0.8.2 04-Nov-1997"  @ 0x006B24A4
"code4setEncryptFileLow"                @ 0x00A9AAC8
"encrypt4encryptFileHook"               @ 0x00A9AAE0
"encrypt4decryptHook"                   @ 0x00A9AAF8
"Missing function in encryption dll"    @ 0x00A9AA48
```

## 3. 密钥候选分析

### 3.1 SAVEKEY 配置解码

**原始值**: `GEDEBDDEJDGDCECEAAPL` (20字符)

**A-P 编码规则**: A=0, B=1, ..., P=15 (每字符4位)

| 解码方法 | 结果 (hex) | 说明 |
|----------|------------|------|
| 直接解码 | 64 34 13 34 93 63 24 24 00 FB | 10字节 |
| DES密钥(前8字节) | 64 34 13 34 93 63 24 24 | 4/8字节奇偶校验正确 |
| 奇偶调整后 | 64 34 13 34 92 62 25 25 | 强制DES奇偶校验 |

### 3.2 内存密钥材料

**地址**: 0x0019ED41 (运行时生成)

**特征**:
- 不存在于静态二进制文件中
- 由用户密码/登录流程生成
- 48字节编码数据

**历史捕获值** (2026-04-27):
```
c9 f1 c5 a9 d5 e9 c6 b7  d0 d0 c7 e9 b7 d6 ce f6
cf b5 cd b3 2e 31 33 32  2d c9 f1 c5 a9 d3 f9 c6
b7 2d cc ec cd f5 b2 ce  20 31 b7 d6 20 cf c2 20
```

### 3.3 哈希派生密钥

| 方法 | 密钥 (hex) | 来源 |
|------|------------|------|
| MD5("snzp") | 21 c4 bc b6 de 4a 0b a6 | 用户名哈希 |
| SHA1("snzp") | e8 12 83 ac 88 a6 f4 73 | 用户名哈希 |
| MD5("snzp"+SAVEKEY) | 86 5c d1 11 a9 2c 81 0e | 组合哈希 |

## 4. 解密测试结果

### 4.1 内存转储解密尝试

| 转储文件 | 最佳密钥 | 可打印率 | 说明 |
|----------|----------|----------|------|
| raw_region_6666_0x71f51000 | memory_key | 53% | 最高可打印率 |
| raw_region_6666_0x01140000 | ap_decoded | 55% | A-P解码密钥有效 |
| raw_region_6666_0x774f1000 | sha1_snzp | 50% | SHA1哈希密钥 |
| raw_region_Authorization_* | 多个 | 36-47% | 认证相关数据 |

### 4.2 TCP 连接测试

**连接状态**: 成功连接到 101.245.71.27:6666

**服务器响应**: 不响应任意测试消息
- NULL 数据: 无响应
- "LOGIN": 无响应
- "SNZP": 无响应
- Authorization Header: 无响应

**结论**: 服务器需要特定格式的握手消息（可能已加密）

## 5. 加密流程推测

### 5.1 密钥派生路径

```
用户登录 (snzp/snzp)
    │
    ▼
[密码处理] ← 可能涉及 MD5/SHA1
    │
    ▼
SAVEKEY (GEDEBDDEJDGDCECEAAPL)
    │
    ▼ [A-P 解码]
8字节 DES 密钥候选
    │
    ▼ [SSLeay DES_set_key]
密钥调度表
    │
    ▼
TCP 数据加密/解密
```

### 5.2 可能的加密模式

1. **DES-ECB**: 简单模式，无IV
2. **DES-CBC**: 需要IV，可能来自数据包头部
3. **自定义模式**: SSLeay 可能使用非标准实现

## 6. 密钥候选汇总

| 名称 | 密钥 (hex) | 来源 | 可打印率 |
|------|------------|------|----------|
| memory_key_0x19ed41 | c9 f1 c5 a9 d5 e9 c6 b7 | 内存 | 最高53% |
| ap_decoded | 64 34 13 34 93 63 24 24 | SAVEKEY | 55% |
| ap_adjusted | 64 34 13 34 92 62 25 25 | SAVEKEY+parity | 55% |
| md5_snzp | 21 c4 bc b6 de 4a 0b a6 | MD5哈希 | ~42% |
| sha1_snzp | e8 12 83 ac 88 a6 f4 73 | SHA1哈希 | ~50% |

## 7. 下一步行动

### 7.1 需要解决的问题

1. **获取有效密文**: 
   - 使用 Wireshark 抓取实际 TCP 流量
   - 或使用 x64dbg hook send/recv 函数

2. **确定加密模式**:
   - 反编译 encrypt4encryptFileHook 函数
   - 分析 SSLeay DES 调用方式

3. **验证密钥**:
   - 用正确密文测试所有密钥候选
   - 尝试不同加密模式 (ECB/CBC/CFB)

### 7.2 推荐工具

| 工具 | 用途 |
|------|------|
| Wireshark | 抓取 TCP 流量 |
| x64dbg | Hook send/recv 函数 |
| Ghidra | 反编译加密函数 |
| Python + pycryptodome | DES 解密验证 |

### 7.3 具体步骤

```bash
# 1. 抓取流量
# 启动 Wireshark，过滤 tcp.port == 6666
# 在 isky.exe 中触发数据请求

# 2. 导出密文
# Wireshark: Follow TCP Stream → Save as raw

# 3. 解密测试
python tools/traffic_decryptor/test_decrypt.py <ciphertext_file>
```

## 8. 文件清单

| 文件 | 说明 |
|------|------|
| [data/key_analysis_report.txt](data/key_analysis_report.txt) | 原始密钥分析报告 |
| [data/export/crypto_analysis.json](data/export/crypto_analysis.json) | 最新加密分析结果 |
| [tools/crypto_analyzer/comprehensive_crypto_analysis.py](tools/crypto_analyzer/comprehensive_crypto_analysis.py) | 综合加密分析工具 |
| [tools/traffic_decryptor/capture_and_decrypt.py](tools/traffic_decryptor/capture_and_decrypt.py) | 流量捕获工具 |

---

**分析时间**: 2026-05-01
**目标进程**: isky.exe (PID 5020)
**状态**: 密钥候选已识别，需实际密文验证