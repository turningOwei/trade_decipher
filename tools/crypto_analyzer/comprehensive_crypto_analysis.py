#!/usr/bin/env python3
"""
综合加密分析工具 - 分析 DES 密钥派生和 TCP 加密流程
"""
import struct
import ctypes
import ctypes.wintypes as wt
import hashlib
import binascii
import os
import json
import datetime

kernel32 = ctypes.windll.kernel32
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

# Key addresses from previous analysis
KEY_ADDR = 0x0019ed41
SERVER_IP_ADDR = 0x0019ed34
SNZP_ADDR_RANGE = (0x06246000, 0x06280000)

# SSLeay DES addresses
DES_SBOX_ADDR = 0x0063cb65
DES_WEAK_KEYS_ADDR = 0x00b51b88

# Config
SAVEKEY = "GEDEBDDEJDGDCECEAAPL"  # From ICONFIG.ini

def find_pid(name):
    TH32CS_SNAPPROCESS = 0x00000002
    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ('dwSize', wt.DWORD), ('cntUsage', wt.DWORD),
            ('th32ProcessID', wt.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
            ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
            ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long),
            ('dwFlags', wt.DWORD), ('sz_exeFile', ctypes.c_char * 260),
        ]
    hSnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    pe = PROCESSENTRY32()
    pe.dwSize = ctypes.sizeof(pe)
    kernel32.Process32First(hSnap, ctypes.byref(pe))
    while True:
        try:
            exe = pe.sz_exeFile.decode('gbk', errors='ignore').strip()
            if name.lower() in exe.lower():
                kernel32.CloseHandle(hSnap)
                return pe.th32ProcessID
        except:
            pass
        if kernel32.Process32Next(hSnap, ctypes.byref(pe)) == 0:
            break
    kernel32.CloseHandle(hSnap)
    return None

def read_mem(hProc, addr, size):
    buf = ctypes.create_string_buffer(size)
    n_read = ctypes.c_size_t()
    if kernel32.ReadProcessMemory(hProc, addr, buf, size, ctypes.byref(n_read)) == 0:
        return None
    return buf.raw[:n_read.value]

def decode_ap_key(encoded):
    """
    解码 A-P 编码的密钥字符串
    A-P 映射: A=0, B=1, C=2, ..., P=15
    每 2 个字符 = 1 字节 (4位 + 4位)
    """
    mapping = {chr(ord('A') + i): i for i in range(16)}
    result = []
    for i in range(0, len(encoded), 2):
        if i + 1 < len(encoded):
            hi = mapping.get(encoded[i], 0)
            lo = mapping.get(encoded[i + 1], 0)
            result.append((hi << 4) | lo)
    return bytes(result)

def adjust_des_parity(key):
    """
    调整 DES 密钥的奇偶校验位
    DES 密钥每个字节的最低位是奇偶校验位
    """
    result = []
    for byte in key:
        # 计算前7位的奇偶性
        bits = (byte >> 1) & 0x7F
        parity = 0
        for _ in range(7):
            parity ^= bits & 1
            bits >>= 1
        # 设置校验位使总奇偶性为奇
        new_byte = (byte & 0xFE) | (parity ^ 1)
        result.append(new_byte)
    return bytes(result)

def try_des_decrypt(ciphertext, key, iv=None):
    """
    尝试 DES 解密 (需要 pycryptodome)
    """
    try:
        from Crypto.Cipher import DES
        cipher = DES.new(key, DES.MODE_ECB if iv is None else DES.MODE_CBC, iv or b'\x00'*8)
        return cipher.decrypt(ciphertext)
    except ImportError:
        print("  Warning: pycryptodome not installed, skipping DES decrypt")
        return None

def xor_decrypt(data, key):
    """XOR 解密"""
    result = bytearray(len(data))
    for i in range(len(data)):
        result[i] = data[i] ^ key[i % len(key)]
    return bytes(result)

class CryptoAnalyzer:
    """加密分析器"""

    def __init__(self, pid):
        self.pid = pid
        self.hProc = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
        )
        self.key_candidates = []
        self.analysis_results = {}

    def close(self):
        if self.hProc:
            kernel32.CloseHandle(self.hProc)

    def extract_key_material(self):
        """从内存提取密钥材料"""
        print("\n=== Extracting Key Material ===")

        # 1. Extract key at known address
        print(f"\nKey region at 0x{KEY_ADDR:08X}")
        key_data = read_mem(self.hProc, KEY_ADDR, 48)
        if key_data:
            print(f"  Raw: {binascii.hexlify(key_data).decode()}")
            self.key_candidates.append({
                'name': 'memory_key_0x19ed41',
                'value': key_data[:8],
                'source': KEY_ADDR,
            })
            self.key_candidates.append({
                'name': 'memory_key_iv',
                'value': key_data[8:16],
                'source': KEY_ADDR + 8,
            })
            self.key_candidates.append({
                'name': 'memory_full_48',
                'value': key_data,
                'source': KEY_ADDR,
            })

        # 2. Extract server IP
        print(f"\nServer IP region at 0x{SERVER_IP_ADDR:08X}")
        ip_data = read_mem(self.hProc, SERVER_IP_ADDR, 64)
        if ip_data:
            # Find IP string
            try:
                ip_str = ip_data[:ip_data.find(b'\x00')].decode('ascii', errors='ignore')
                print(f"  Server IP: {ip_str}")
                self.analysis_results['server_ip'] = ip_str
            except:
                pass
            print(f"  Raw: {binascii.hexlify(ip_data[:32]).decode()}")

        # 3. Decode SAVEKEY from config
        print(f"\nSAVEKEY from config: {SAVEKEY}")
        ap_decoded = decode_ap_key(SAVEKEY)
        print(f"  A-P decoded: {binascii.hexlify(ap_decoded).decode()}")
        ap_adjusted = adjust_des_parity(ap_decoded)
        print(f"  Parity adjusted: {binascii.hexlify(ap_adjusted).decode()}")
        self.key_candidates.append({
            'name': 'savekey_ap_decoded',
            'value': ap_decoded,
            'source': 'ICONFIG.ini',
        })
        self.key_candidates.append({
            'name': 'savekey_parity_adjusted',
            'value': ap_adjusted,
            'source': 'ICONFIG.ini adjusted',
        })

        # 4. Search for snzp password region
        print(f"\nSearching for user credentials...")
        for base in range(SNZP_ADDR_RANGE[0], SNZP_ADDR_RANGE[1], 0x10000):
            chunk = read_mem(self.hProc, base, 0x10000)
            if chunk:
                # Find 'snzp' string
                idx = chunk.find(b'snzp')
                if idx >= 0:
                    print(f"  Found 'snzp' at 0x{base + idx:08X}")
                    # Read surrounding data
                    context = chunk[idx:idx+64]
                    print(f"  Context: {binascii.hexlify(context).decode()}")
                    # Try as key
                    self.key_candidates.append({
                        'name': 'snzp_region',
                        'value': context[:8],
                        'source': base + idx,
                    })

        return self.key_candidates

    def analyze_ssleay(self):
        """分析 SSLeay DES 实现"""
        print("\n=== SSLeay DES Analysis ===")

        # Read DES S-box
        print(f"\nDES S-box at 0x{DES_SBOX_ADDR:08X}")
        sbox = read_mem(self.hProc, DES_SBOX_ADDR, 256)
        if sbox:
            # Check entropy (should be high for S-box)
            entropy = self.calc_entropy(sbox)
            print(f"  Entropy: {entropy:.2f} bits/byte (S-box typically ~7.5)")

            # Verify it's actually DES S-box
            # Standard DES S-box has known values
            expected_sbox_start = bytes([
                14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
                0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
            ])
            if sbox[:32] == expected_sbox_start:
                print("  CONFIRMED: This is standard DES S-box!")
                self.analysis_results['des_sbox_verified'] = True
            else:
                print("  Note: S-box values differ from standard (may be permuted)")

        # Read weak keys table
        print(f"\nDES weak keys at 0x{DES_WEAK_KEYS_ADDR:08X}")
        weak_keys = read_mem(self.hProc, DES_WEAK_KEYS_ADDR, 64)
        if weak_keys:
            print(f"  Raw: {binascii.hexlify(weak_keys).decode()}")

        return self.analysis_results

    def test_decrypt(self):
        """测试各种密钥解密"""
        print("\n=== Decryption Tests ===")

        # Need test ciphertext - use encoded data itself
        test_ciphertext = bytes([
            0xc9, 0xf1, 0xc5, 0xa9, 0xd5, 0xe9, 0xc6, 0xb7,
            0xd0, 0xd0, 0xc7, 0xe9, 0xb7, 0xd6, 0xce, 0xf6,
        ])

        print(f"\nTest ciphertext (from memory key region):")
        print(f"  {binascii.hexlify(test_ciphertext).decode()}")

        for candidate in self.key_candidates:
            key = candidate['value']
            if len(key) < 8:
                continue
            key8 = key[:8]
            print(f"\nTesting with {candidate['name']}:")
            print(f"  Key: {binascii.hexlify(key8).decode()}")

            # XOR test
            xor_result = xor_decrypt(test_ciphertext[:16], key8)
            printable = sum(1 for b in xor_result if 0x20 <= b < 0x7F or b >= 0x80)
            pct = printable / len(xor_result) * 100
            print(f"  XOR: {binascii.hexlify(xor_result).decode()}")
            if pct > 50:
                print(f"  XOR result has {pct:.0f}% printable chars!")
                # Try decode as string
                try:
                    decoded = xor_result.decode('gbk', errors='ignore')
                    print(f"  Decoded (GBK): {decoded}")
                except:
                    pass

            # DES test (if pycryptodome available)
            des_result = try_des_decrypt(test_ciphertext[:16], key8)
            if des_result:
                print(f"  DES-ECB: {binascii.hexlify(des_result).decode()}")
                printable = sum(1 for b in des_result if 0x20 <= b < 0x7F or b >= 0x80)
                pct = printable / len(des_result) * 100
                if pct > 50:
                    print(f"  DES result has {pct:.0f}% printable chars!")
                    try:
                        decoded = des_result.decode('gbk', errors='ignore')
                        print(f"  Decoded (GBK): {decoded}")
                    except:
                        pass

    def analyze_key_derivation(self):
        """分析密钥派生流程"""
        print("\n=== Key Derivation Analysis ===")

        print("\nPossible derivation paths:")
        print("  1. SAVEKEY (A-P encoded) → DES key (8 bytes)")
        print("  2. Password hash → DES key")
        print("  3. Server negotiation → session key")
        print("  4. Hardcoded key in binary")

        # Try various derivation methods
        print("\n--- Derivation Method Tests ---")

        # Method 1: Direct A-P decode
        ap_key = decode_ap_key(SAVEKEY)
        print(f"\nMethod 1: A-P direct decode")
        print(f"  SAVEKEY: {SAVEKEY}")
        print(f"  Decoded: {binascii.hexlify(ap_key).decode()}")
        print(f"  Parity adjusted: {binascii.hexlify(adjust_des_parity(ap_key)).decode()}")

        # Method 2: Hash-based
        print(f"\nMethod 2: Hash derivation")
        password = "snzp"
        md5_hash = hashlib.md5(password.encode()).digest()
        print(f"  MD5(snzp): {binascii.hexlify(md5_hash).decode()}")
        print(f"  First 8 bytes as DES key: {binascii.hexlify(md5_hash[:8]).decode()}")

        sha1_hash = hashlib.sha1(password.encode()).digest()
        print(f"  SHA1(snzp): {binascii.hexlify(sha1_hash).decode()}")
        print(f"  First 8 bytes as DES key: {binascii.hexlify(sha1_hash[:8]).decode()}")

        # Method 3: Combined
        combined = password.encode() + SAVEKEY.encode()
        combined_md5 = hashlib.md5(combined).digest()
        print(f"\nMethod 3: Combined hash")
        print(f"  MD5(snzp + SAVEKEY): {binascii.hexlify(combined_md5).decode()}")

        # Add derived keys to candidates
        self.key_candidates.append({
            'name': 'md5_snzp',
            'value': md5_hash[:8],
            'source': 'MD5 hash',
        })
        self.key_candidates.append({
            'name': 'sha1_snzp',
            'value': sha1_hash[:8],
            'source': 'SHA1 hash',
        })

    def calc_entropy(self, data):
        """计算熵值"""
        if not data:
            return 0
        freq = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        entropy = 0
        n = len(data)
        for count in freq.values():
            p = count / n
            entropy -= p * (p and __import__('math').log2(p))
        return entropy

    def find_encrypt_functions(self):
        """查找加密相关函数"""
        print("\n=== Encryption Function Search ===")

        # Known function names from strings
        func_names = [
            'code4setEncryptFileLow',
            'encrypt4encryptFileHook',
            'encrypt4decryptHook',
            'code4encryptInitLow',
        ]

        # Search in memory for these strings
        scan_regions = [
            (0x00400000, 0x01000000),  # Main module
            (0x06000000, 0x07000000),  # Data region with strings
        ]

        for start, end in scan_regions:
            # Scan in chunks
            chunk_size = 0x10000
            addr = start
            while addr < end:
                chunk = read_mem(self.hProc, addr, chunk_size)
                if chunk:
                    for name in func_names:
                        idx = chunk.find(name.encode())
                        if idx >= 0:
                            print(f"  Found '{name}' at 0x{addr + idx:08X}")
                            # Read surrounding context
                            context_start = idx - 16 if idx >= 16 else 0
                            context = chunk[context_start:idx + len(name) + 32]
                            print(f"    Context: {binascii.hexlify(context).decode()}")
                addr += chunk_size

        return

    def save_results(self, filename='data/export/crypto_analysis.json'):
        """保存分析结果"""
        result = {
            'timestamp': datetime.datetime.now().isoformat(),
            'pid': self.pid,
            'key_candidates': [
                {
                    'name': k['name'],
                    'value_hex': binascii.hexlify(k['value']).decode(),
                    'source': str(k['source']),
                }
                for k in self.key_candidates
            ],
            'analysis': self.analysis_results,
            'config': {
                'SAVEKEY': SAVEKEY,
                'savekey_decoded': binascii.hexlify(decode_ap_key(SAVEKEY)).decode(),
            }
        }

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2)
        print(f"\nResults saved to {filename}")

def main():
    print("="*60)
    print("Comprehensive Crypto Analysis")
    print("="*60)

    pid = find_pid('isky.exe')
    if not pid:
        print('isky.exe not running')
        return

    print(f"Found isky.exe PID: {pid}")

    analyzer = CryptoAnalyzer(pid)

    try:
        # Extract key material
        analyzer.extract_key_material()

        # Analyze SSLeay DES
        analyzer.analyze_ssleay()

        # Analyze key derivation
        analyzer.analyze_key_derivation()

        # Find encryption functions
        analyzer.find_encrypt_functions()

        # Test decryption
        analyzer.test_decrypt()

        # Save results
        analyzer.save_results()

        print("\n" + "="*60)
        print("Analysis Complete")
        print("="*60)
        print(f"\nKey candidates found: {len(analyzer.key_candidates)}")
        for k in analyzer.key_candidates:
            print(f"  {k['name']}: {binascii.hexlify(k['value'][:8]).decode()}")

    finally:
        analyzer.close()

if __name__ == '__main__':
    main()