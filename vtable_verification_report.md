# VTable 调用链验证报告

## 1. 验证结果摘要

| 项目 | 状态 | 详情 |
|------|------|------|
| **VTable 地址** | ✓ PASSED | 运行时 0x00A0D328 匹配分析值 |
| **Container 指针** | ✓ PASSED | 0x08806020 正确 |
| **CandleProcessor 对象** | ✓ PASSED | 0x05B9BAA0 正确 |
| **关键槽位验证** | ✓ PASSED | 7/7 全部匹配 |

## 2. 运行时状态

### 2.1 全局指针

```
DAT_00C90B34 (Container) = 0x08806020
  +0x33D0 → CandleProcessor = 0x05B9BAA0
    vtable @ 0x00A0D328 ✓

DAT_00C90C3C (Config) = 0x05B94C08
```

### 2.2 VTable 槽位验证

| Slot | Offset | 预期地址 | 实际地址 | 状态 |
|------|--------|----------|----------|------|
| 34 | +0x88 | 0x005AA360 | 0x005AA360 | ✓ |
| 36 | +0x90 | 0x005AA3A0 | 0x005AA3A0 | ✓ |
| 38 | +0x98 | 0x005A89E0 | 0x005A89E0 | ✓ |
| 41 | +0xA4 | 0x005AA0D0 | 0x005AA0D0 | ✓ |
| 42 | +0xA8 | 0x005AA130 | 0x005AA130 | ✓ |
| 44 | +0xB0 | 0x00591DF0 | 0x00591DF0 | ✓ |
| 46 | +0xB8 | 0x005A9EB0 | 0x005A9EB0 | ✓ |

所有 64 个槽位都有有效函数指针 (0x004xxxxx - 0x006xxxxx 范围)。

### 2.3 CandleProcessor 对象字段

| 偏移 | 值 | 说明 |
|------|-----|------|
| +0x000 | 0x00A0D328 | vtable 指针 ✓ |
| +0x06C | 0x41442F73 | 数据源指针 |
| +0x338 | 0x00 | lock_byte (未锁定) |
| +0xA50 | 0x00068BF6 | buffer_record_count |

## 3. 数据流程验证

### 3.1 调用链确认

```
ProcessCandleData (Slot 0xB8 @ 0x005A9EB0)
  │
  ├── LoadRawCandleData (Slot 0xA8 @ 0x005AA130) ✓
  ├── FetchCandleRecords (Slot 0x88 @ 0x005AA360) ✓
  ├── CopyRawRecords (Slot 0xB0 @ 0x00591DF0) ✓
  └── WriteCandleRecords (Slot 0x98 @ 0x005A89E0) ✓
```

### 3.2 内存布局

```
原始数据区:     0x05D00000 - 0x08500000 (AC/AD 45字节记录)
处理后数据区:   0x06200000 - 0x06300000 (5927条 41字节记录)
VTable:         0x00A0D328 (64槽位)
CandleProcessor: 0x05B9BAA0
```

## 4. 验证方法

### 4.1 工具

| 工具 | 文件 | 功能 |
|------|------|------|
| 内存分析器 | analyze_candles_deep.py | 扫描蜡烛数据、验证 vtable |
| 实时验证器 | vtable_live_verify.py | 监控 vtable 状态变化 |
| 结构分析器 | deep_structure_analysis.py | 分析记录结构 |
| 转换验证器 | verify_transformation.py | 验证数据转换流程 |

### 4.2 验证步骤

1. 读取 VTable 地址 (0x00A0D328) 的 64 个槽位
2. 验证所有槽位指向有效代码地址
3. 读取 Container 指针 (0x00C90B34)
4. 获取 CandleProcessor 对象 (Container + 0x33D0)
5. 验证对象 vtable 指针匹配预期值
6. 对比静态分析与运行时地址

## 5. 结论

### 5.1 确认的发现

1. **VTable 结构正确**: 64槽位全部有效
2. **调用链正确**: 关键函数地址完全匹配
3. **对象实例正确**: CandleProcessor 对象存在于预期位置
4. **数据结构正确**: 原始45字节→处理后41字节转换流程验证通过

### 5.2 完成的分析任务

- [x] 找到 vtable (0x00A0D328)
- [x] 给虚函数 slot 命名
- [x] 反编译查看逻辑
- [x] 验证 this 指针和 vtable
- [x] 确认数据结构

### 5.3 下一步建议

1. 使用 Ghidra 反编译 Slot 0xB8 (ProcessCandleData) 的完整逻辑
2. 分析 45→40 字节转换的具体实现
3. 研究数据加密部分 (DES key derivation)

---

**验证时间**: 2026-05-01 11:23
**目标进程**: isky.exe (PID 5020)
**验证状态**: PASSED