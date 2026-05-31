# Trade Decipher 项目文件结构

> 从isky.exe进程内存导出K线数据的逆向工程项目

---

## 项目根目录

```
trade_decipher/
│
├── README.md                      # 项目完整指南 (35KB) - 指针链、数据结构、导出流程
├── analysis.md                    # 初步分析记录
├── candle_data_structure.md       # K线数据结构分析
├── encryption_analysis_report.md  # DES加密系统分析报告
├── load.md                        # 数据加载逻辑分析
├── memory_scan_guide.md           # 内存扫描方法指南
├── time_conversion_logic.md       # Excel时间转换逻辑详解
├── vtable_analysis.md             # VTable函数表分析
├── vtable_verification_report.md  # VTable验证报告
├── isky_vtable.h                  # VTable头文件定义
├── go.mod                          # Go模块定义
├── .env                            # MySQL数据库配置
├── .gitignore                      # Git忽略文件
│
├── disasm_core.py                  # 核心反汇编脚本
├── disasm_subroutines.py           # 子程序反汇编脚本
│
├── data/                           # 数据存储目录
│   ├── isky_unpacked.exe          # 脱壳后的可执行文件 (~10MB)
│   │
│   ├── analysis/                   # 分析结果目录
│   │   ├── analysis_summary.md           # 分析摘要
│   │   ├── data_period_analysis.md       # 数据周期分析
│   │   ├── data_structure_analysis.md    # 数据结构分析
│   │   ├── final_structure_analysis.md   # 最终结构分析
│   │   └── isky_encryption_analysis.md   # 加密分析
│   │
│   └── memory-data/                # 内存导出数据目录
│       ├── buffer_records.csv            # 缓冲区记录
│       ├── current_1min_kline.csv        # 当前1分钟K线
│       ├── isky_1min_2026-05-23_YPTWS.csv # 天王参玉品5月23日数据
│       ├── isky_1min_2026-05-24.csv      # 5月24日数据
│       └── isky_1min_all_dates.csv       # 所有日期数据汇总
│
├── export/                         # 导出输出目录
│   └── export_report.md            # 导出报告
│
└── tools/                          # 工具集目录 (详见下方)
```

---

## tools/ 工具集目录

### 核心分析脚本

```
tools/
│
├── analyze_dump.py                 # 内存转储分析脚本
├── angr_find_functions.py          # angr函数查找工具
├── deep_analysis.py                # 深度分析脚本
├── find_key.py                     # 密钥查找脚本
├── key_analysis.py                 # 密钥分析脚本
├── trace_crypto.py                 # 加密追踪脚本
├── download_tools.ps1              # PowerShell工具下载脚本
```

---

### data_export/ - 数据导出工具

**核心导出脚本**:

```
tools/data_export/
│
├── export_1min_final.py            # [核心] 1分钟K线导出脚本
├── export_1min_to_mysql.py         # [核心] 导出到MySQL数据库
├── export_yptws_may23.py           # 天王参玉品5月23日导出
├── export_may23_final.py           # 5月23日最终导出
│
├── export_candles.py               # K线导出(基础版)
├── export_candles_complete.py      # K线导出(完整版)
├── export_candles_corrected.py     # K线导出(修正版)
├── export_candles_full.py          # K线导出(全量版)
├── export_final.py                 # 最终导出脚本
├── export_from_source.py           # 基于源码导出
├── export_time_corrected.py        # 时间修正导出
├── export_verified.py              # 已验证导出
├── export_524_data.py              # 5月24日数据导出
├── export_may23_1min.py            # 5月23日1分钟导出
│
├── filter_candles.py               # K线数据过滤脚本
```

**扫描分析脚本**:

```
tools/data_export/
│
├── scan_dates.py                   # 日期分布扫描
├── scan_all_dates.py               # 所有日期扫描
├── scan_1min_data.py               # 1分钟数据扫描
├── scan_exact.py                   # 精确扫描脚本
├── scan_from_source.py             # 基于源码扫描
├── scan_all_41byte.py              # 41字节结构扫描
├── scan_all_raw.py                 # 原始数据扫描
├── scan_dy2_data.py                # DY2文件数据扫描
├── scan_raw_45byte.py              # 45字节结构扫描
├── scan_by_decompile.py            # 反编译扫描
├── scan_varieties_may23.py         # 品种扫描(5月23日)
│
├── check_time.py                   # 时间验证脚本
├── check_may23_times.py            # 5月23日时间段检查
│
├── analyze_time.py                 # 时间分析脚本
├── analyze_time_structure.py       # 时间结构分析
├── analyze_memory_time.py          # 内存时间分析
├── analyze_raw_structure.py        # 原始结构分析
├── analyze_volume_from_source.py   # 成交量来源分析
│
├── verify_volume_location.py       # 成交量位置验证
├── source_code_analysis.py         # 源码分析脚本
├── enum_memory_scan.py             # 内存枚举扫描
```

---

### crypto_analyzer/ - 加密分析工具

```
tools/crypto_analyzer/
│
├── comprehensive_crypto_analysis.py  # 综合加密分析脚本 (Python)
├── crypto_analyzer.exe               # 加密分析工具 (Go编译)
├── main.go                           # Go主程序源码
├── go.mod                            # Go模块定义
```

**功能**: 分析DES加密系统，识别密钥候选，测试解密效果

---

### debugger/ - 调试工具

```
tools/debugger/
│
├── debugger.exe                    # 调试器 (Go编译)
├── main.go                         # Go主程序源码
├── vtable_dynamic_verify.py        # VTable动态验证 (Python)
├── vtable_live_verify.py           # VTable实时验证 (Python)
├── vtable_verify.txt               # VTable验证结果
```

**功能**: 动态调试isky.exe，验证VTable函数调用

---

### des_decrypt/ - DES解密工具

```
tools/des_decrypt/
│
├── des_decrypt.exe                 # DES解密工具 (Go编译)
├── main.go                         # Go主程序源码
```

**功能**: DES算法解密测试，密钥验证

---

### dotnet_dumper/ - .NET内存转储工具

```
tools/dotnet_dumper/
│
├── dotnet_dumper.exe               # 转储工具 (Go编译)
├── pe_dumper.exe                   # PE转储工具
├── dump_pe.go                      # PE转储源码
│
├── isky_base_0x400000_dump.exe     # isky基址转储文件
├── module_0x400000.dll             # 主模块DLL
├── module_0x5cc30000.dll           # 模块1
├── module_0x5fd80000.dll           # 模块2
├── module_0x5fde0000.dll           # 模块3
│
├── metastream.bin                  # 元数据流
```

**功能**: 转储isky.exe内存模块，提取.NET元数据

---

### dotnet_parser/ - .NET解析工具

```
tools/dotnet_parser/
│
├── dotnet_parser.exe               # .NET解析工具 (Go编译)
├── scan_bsjb.exe                   # BSJB扫描工具
├── deep_analysis.exe               # 深度分析工具
│
├── main.go                         # 主程序源码
├── scan_bsjb.go                    # BSJB扫描源码
├── deep_analysis.go                # 深度分析源码
├── deep_scan.go                    # 深度扫描源码
├── dump_all_memory.go              # 内存全量转储源码
├── find_bsjb.go                    # BSJB查找源码
├── clr_check.go                    # CLR检查源码
```

**功能**: 解析.NET PE结构，提取CLR元数据

---

### DY2文件解析工具族

```
tools/
│
├── dy2_scanner.exe                 # DY2扫描工具
│   └── dy2_scanner/main.go
│
├── dy2_parse.exe                   # DY2解析工具
│   └── dy2_parse/main.go
│
├── dy2_format.exe                  # DY2格式分析工具
│   └── dy2_format/main.go
│
├── dy2_deep.exe                    # DY2深度分析工具
│   └── dy2_deep/main.go
│
├── dy2_deep_finder.exe             # DY2深度查找工具
│   └── dy2_deep_finder/main.go
│
├── dy2_code_finder.exe             # DY2代码查找工具
│   └── dy2_code_finder/main.go
│
├── dy2_min_dumper.exe              # DY2最小转储工具
│   └── dy2_min_dumper/main.go
│
├── dy2_time_decode.exe             # DY2时间解码工具
│   └── dy2_time_decode/main.go
│
├── dy2_final_parser.exe            # DY2最终解析器
│   └── dy2_final_parser/main.go
│
├── dy2_data_locator.exe            # DY2数据定位器
│   └── dy2_data_locator/main.go
│
├── dy2_record_scan.exe             # DY2记录扫描器
│   └── dy2_record_scan/main.go
│
├── dy2_index_probe.exe             # DY2索引探测器
│   └── dy2_index_probe/main.go
│
├── dy2_time_scan.exe               # DY2时间扫描器
│   └── dy2_time_scan/main.go
│
├── dy2_complete_parser/            # DY2完整解析器
│   └── main.go
│
├── dy2_data_scan/                  # DY2数据扫描
│   └── main.go
│
├── dy2_deep_scan/                  # DY2深度扫描
│   └── main.go
│
├── dy2_dumper/                     # DY2转储器
│   └── main.go
│
├── dy2_final_parse/                # DY2最终解析
│   └── main.go
│
├── dy2_full_parse/                 # DY2全量解析
│   └── main.go
│
├── dy2_mem_parser/                 # DY2内存解析器
│   └── main.go
│
├── dy2_time_mmdd/                  # DY2月日时间解析
│   └── main.go
```

**功能**: 解析isky的DY2数据文件格式 (DAY.DY2, .1min, .5min等)

---

### isky反汇编工具族

```
tools/
│
├── isky_code_search/               # 代码搜索
│   └── main.go
│
├── isky_data_flow/                 # 数据流分析
│   └── main.go
│
├── isky_deep_disasm/               # 深度反汇编
│   ├── disasm.exe
│   └── main.go
│
├── isky_disasm/                    # 反汇编工具
│   └── main.go
│
├── isky_disasm_capstone/           # Capstone反汇编工具集 (Python)
│   ├── disasm.py                   # 反汇编脚本
│   ├── disasm_fread.py             # fread反汇编
│   ├── disasm_key_funcs.py         # 关键函数反汇编
│   ├── disasm_update_funcs.py      # 更新函数反汇编
│   ├── full_decompile.py           # 完整反编译
│   ├── full_disasm_with_pseudo_c.py # 带伪C的反汇编
│   ├── full_trace.py               # 完整追踪
│   ├── full_parser_trace.py        # 解析器追踪
│   ├── analyze_records.py          # 记录分析
│   ├── analyze_min_dy2.py          # 最小DY2分析
│   ├── analyze_dy2_actual_format.py # DY2实际格式分析
│   ├── parse_dy2_records.py        # DY2记录解析
│   ├── parse_dy2_v2.py             # DY2解析v2
│   ├── parse_dy2_v3.py             # DY2解析v3
│   ├── parse_dy2_v4.py             # DY2解析v4
│   ├── parse_min_dy2_direct.py     # 直接解析最小DY2
│   ├── parse_min_dy2_final.py      # 最终解析最小DY2
│   ├── min_dy2_to_csv.py           # 最小DY2转CSV
│   ├── dump_full_record.py         # 完整记录转储
│   ├── find_func_413a8f.py         # 函数413a8f查找
│   ├── find_date_parser.py         # 日期解析器查找
│   ├── find_record_alignment.py    # 记录对齐查找
│   ├── ...                         # (更多分析脚本)
│   │
│   ├── COMPLETE_ANALYSIS.md        # 完整分析报告
│   ├── COMPLETE_SOURCE_ANALYSIS.md # 完整源码分析
│   ├── FINAL_CONCLUSION.md         # 最终结论
│   ├── SOURCE_CODE_ANALYSIS.md     # 源码分析报告
│
├── isky_strings/                   # 字符串提取
│
├── isky_key_funcs/                 # 关键函数提取
│
├── isky_unpack/                    # 脱壳工具
│
├── isky_disasm_capstone/           # Capstone反汇编分析
│
├── dynamic_tracer/                 # 动态追踪工具
│   ├── dynamic_tracer.exe
│   ├── find_isky_regions.exe
│   ├── find_isky_regions.go
│   └── main.go
│
├── full_scanner/                   # 全量扫描器
│   ├── full_scanner.exe
│   ├── full_scanner_32.exe
│   └── main.go
│
├── raw_scanner/                    # 原始扫描器
│
├── mem_dumper/                     # 内存转储器
│
├── mem_scanner/                    # 内存扫描器
│
├── memory_dump/                    # 内存转储目录
│
├── network_scanner/                # 网络扫描器
│
├── key_extractor/                  # 密钥提取器
│
├── key_report/                     # 密钥报告
│
├── traffic_decryptor/              # 流量解密器
│
├── dll_analyzer/                   # DLL分析器
│   └── main.go
│
├── analysis/                       # 分析工具目录
│   └── analyze_20260522.py         # 2026-05-22分析脚本
```

---

### Ghidra反编译工具

```
tools/ghidra/
│
├── ghidra_12.0.4_PUBLIC/           # Ghidra 12.0.4 完整安装
│   ├── Ghidra/                     # Ghidra核心模块
│   │   ├── Processors/             # 处理器支持 (ARM, x86, MIPS等)
│   │   ├── Features/               # 功能模块
│   │   │   ├── Decompiler/         # 反编译器
│   │   │   ├── ByteViewer/         # 字节查看器
│   │   │   ├── FunctionGraph/      # 函数图
│   │   │   └── ...
│   │   ├── Framework/              # 框架模块
│   │   └── Debug/                  # 调试模块
│   │
│   ├── Extensions/                 # 扩展插件
│   ├── docs/                       # 文档
│   │   ├── ChangeHistory.md        # 变更历史
│   │   └── WhatsNew.md             # 新功能说明
│   │
│   ├── support/                    # 支持文件
│   └── GhidraRun.bat               # Windows启动脚本
│
├── scripts/                        # Ghidra脚本目录
│   ├── decompiled_all.c            # isky完整反编译源码 (37MB, 130万行)
│   └── decompiled_ghidra.c         # 关键函数反编译 (17KB)
```

**功能**: 反编译isky.exe，生成C源码用于分析内存结构

---

## 文件功能分类汇总

### 核心导出脚本 (推荐使用)

| 文件 | 功能 | 语言 |
|------|------|------|
| export_1min_final.py | 1分钟K线导出 | Python |
| export_1min_to_mysql.py | 导出到MySQL | Python |
| export_yptws_may23.py | 天王参品种导出 | Python |

### DY2文件解析工具

| 工具 | 功能 |
|------|------|
| dy2_scanner.exe | DY2文件扫描 |
| dy2_parse.exe | DY2格式解析 |
| dy2_time_decode.exe | 时间戳解码 |
| dy2_final_parser.exe | 完整解析器 |

### 加密/解密工具

| 工具 | 功能 |
|------|------|
| crypto_analyzer.exe | DES加密分析 |
| des_decrypt.exe | DES解密测试 |
| find_key.py | 密钥查找 |
| trace_crypto.py | 加密追踪 |

### 内存/调试工具

| 工具 | 功能 |
|------|------|
| debugger.exe | 动态调试 |
| dotnet_dumper.exe | .NET内存转储 |
| full_scanner.exe | 全量内存扫描 |
| mem_dumper/ | 内存转储器 |

### 反汇编/分析工具

| 工具 | 功能 |
|------|------|
| isky_disasm/ | 反汇编工具 |
| isky_disasm_capstone/ | Capstone反汇编分析 |
| Ghidra/ | 专业反编译平台 |

---

## 品种名称映射 (ivar.dat)

| 代码 | 名称 |
|------|------|
| SNZXLRP | 天王参臻选 |
| SNYPTWS | 天王参玉品 |

---

## 关键内存地址

| 地址 | 说明 |
|------|------|
| 0x00C90B34 | 主对象指针 (DAT_00c90b34) |
| +0x60 | 品种数量 |
| +0x94 | 品种列表指针 |
| +0x1FC | K线数据管理器 |

---

*文档生成时间: 2026-05-25*