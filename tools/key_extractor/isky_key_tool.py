#!/usr/bin/env python3
"""
isky.exe 密钥提取与解密工具
基于 Ghidra 反编译分析结果

功能:
1. 从配置文件/注册表读取 SAVEKEY (A-P编码)
2. 解码 A-P 编码的密钥
3. 使用 DES 解密 TCP 数据
"""

import struct
import hashlib
import os
from pathlib import Path

# A-P 编码表 (A=0, B=1, ..., P=15)
AP_ENCODE_MAP = {chr(i + ord('A')): i for i in range(16)}

def decode_ap_key(encoded: str) -> bytes:
    """
    解码 A-P 编码的密钥
    编码规则: 每字节 → 2字符
      - 低4位 + 'A' → 第1字符
      - 高4位 + 'A' → 第2字符

    示例: "CB" → 字节 0x12 (低2='C', 高1='B')
    """
    if len(encoded) % 2 != 0:
        raise ValueError(f"A-P编码长度必须为偶数: {len(encoded)}")

    result = bytearray()
    for i in range(0, len(encoded), 2):
        low_char = encoded[i]
        high_char = encoded[i + 1]

        if low_char not in AP_ENCODE_MAP or high_char not in AP_ENCODE_MAP:
            raise ValueError(f"无效的A-P字符: '{low_char}' '{high_char}'")

        low_nibble = AP_ENCODE_MAP[low_char]
        high_nibble = AP_ENCODE_MAP[high_char]

        byte_val = (high_nibble << 4) | low_nibble
        result.append(byte_val)

    return bytes(result)

def encode_ap_key(key: bytes) -> str:
    """
    编码字节为 A-P 字符串
    """
    result = []
    for byte in key:
        low_nibble = byte & 0x0F
        high_nibble = (byte >> 4) & 0x0F
        result.append(chr(low_nibble + ord('A')))
        result.append(chr(high_nibble + ord('A')))
    return ''.join(result)

def derive_key_from_sysinfo(sysinfo: bytes, password: str = "wintrader") -> bytes:
    """
    从系统信息派生密钥
    分析发现的流程:
    1. SYSINFONEW2 (264字节 A-P编码 → 132字节)
    2. TEST_PASSWORD (默认 "wintrader")
    3. 格式化处理
    """
    # 解码系统信息
    decoded_sysinfo = decode_ap_key(sysinfo[:264])

    # 与密码组合
    combined = decoded_sysinfo + password.encode('utf-8')

    # MD5 哈希 (可能的密钥派生方式)
    md5_hash = hashlib.md5(combined).digest()

    return md5_hash[:8]  # DES 需要8字节密钥

def read_iconfig_ini(ini_path: str) -> dict:
    """
    读取 ICONFIG.Ini 配置文件
    格式: [ICONFIG]
          SAVEKEY=...
          SYSINFONEW2=...
          PASSWORD=...
    """
    config = {}

    if not os.path.exists(ini_path):
        # 尝试注册表路径
        return read_registry_config()

    with open(ini_path, 'r', encoding='utf-16') as f:
        content = f.read()

    # 解析 INI 格式
    in_iconfig = False
    for line in content.split('\n'):
        line = line.strip()
        if line == '[ICONFIG]':
            in_iconfig = True
            continue
        if line.startswith('[') and line != '[ICONFIG]':
            in_iconfig = False
            continue
        if in_iconfig and '=' in line:
            key, value = line.split('=', 1)
            config[key.strip()] = value.strip()

    return config

def read_registry_config() -> dict:
    """
    从 Windows 注册表读取配置
    路径可能在 HKCU 或 HKLM
    """
    config = {}

    try:
        import winreg

        # 尝试多个可能的注册表位置
        paths = [
            (winreg.HKEY_CURRENT_USER, "Software\\isky"),
            (winreg.HKEY_CURRENT_USER, "Software\\trade"),
            (winreg.HKEY_LOCAL_MACHINE, "Software\\isky"),
        ]

        for hkey, subkey in paths:
            try:
                key = winreg.OpenKey(hkey, subkey)

                values = ['SAVEKEY', 'SYSINFONEW2', 'PASSWORD', 'JSD_PORT', 'JSD_DECRYPT']
                for val in values:
                    try:
                        config[val], _ = winreg.QueryValueEx(key, val)
                    except FileNotFoundError:
                        pass

                winreg.CloseKey(key)
                if config:
                    break
            except FileNotFoundError:
                pass
    except ImportError:
        pass

    return config

def extract_key_from_memory_dump(dump_path: str) -> bytes:
    """
    从内存转储提取密钥
    基于 analysis 发现的地址:
    - SAVEKEY 配置
    - DAT_00c91f60 区域
    """
    # 这里需要实际的内存转储分析
    pass

def des_decrypt(data: bytes, key: bytes) -> bytes:
    """
    DES 解密
    使用 pycryptodome 或自行实现
    """
    try:
        from Crypto.Cipher import DES
        cipher = DES.new(key, DES.MODE_ECB)
        return cipher.decrypt(data)
    except ImportError:
        print("需要安装 pycryptodome: pip install pycryptodome")
        return None

def analyze_candle_data(raw_data: bytes) -> list:
    """
    分析原始蜡烛数据 (45字节记录)
    """
    records = []

    for i in range(0, len(raw_data) - 45, 45):
        record = raw_data[i:i+45]

        if record[0] not in (0xAC, 0xAD):
            continue

        # 解析结构
        marker = record[0]
        # ... 更多字段解析

        records.append({
            'offset': i,
            'marker': marker,
            'raw': record.hex()
        })

    return records

def main():
    """主函数"""
    print("=== isky.exe 密钥提取工具 ===")

    # 1. A-P 编码测试
    test_key = bytes([0x12, 0x34, 0xAB, 0xCD])
    encoded = encode_ap_key(test_key)
    decoded = decode_ap_key(encoded)

    print(f"测试 A-P 编码:")
    print(f"  原始: {test_key.hex()}")
    print(f"  编码: {encoded}")
    print(f"  解码: {decoded.hex()}")
    assert test_key == decoded, "编码/解码验证失败"
    print("  [OK] 编码/解码验证成功")

    # 2. 尝试读取配置
    ini_path = "E:/trade/ICONFIG.Ini"
    config = read_iconfig_ini(ini_path)

    if config:
        print(f"\n配置文件内容:")
        for key, value in config.items():
            print(f"  {key} = {value[:20]}..." if len(value) > 20 else f"  {key} = {value}")

        if 'SAVEKEY' in config:
            savekey = config['SAVEKEY']
            decoded_key = decode_ap_key(savekey)
            print(f"\nSAVEKEY 解码:")
            print(f"  编码值: {savekey}")
            print(f"  解码值: {decoded_key.hex()}")
            print(f"  长度: {len(decoded_key)} 字节")
    else:
        print("\n未找到配置文件或注册表配置")
        print("配置文件路径: E:/trade/ICONFIG.Ini")

    # 3. 默认密钥分析
    print("\n默认密钥信息:")
    print("  TEST_PASSWORD: wintrader")
    print("  TEST_USER: wintrader")
    print("  JSD_PORT: 20817 (0x5151)")
    print("  JSD_DECRYPT: 1 (启用)")

    # 4. 从已知密钥材料派生
    default_password = "wintrader"
    derived_key = hashlib.md5(default_password.encode()).digest()[:8]
    print(f"\n从默认密码派生的密钥:")
    print(f"  密码: {default_password}")
    print(f"  MD5[:8]: {derived_key.hex()}")

if __name__ == "__main__":
    main()