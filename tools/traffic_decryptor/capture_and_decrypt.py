#!/usr/bin/env python3
"""
TCP 流量捕获和解密验证工具
捕获 isky.exe 与服务器 101.245.71.27:6666 的通信并尝试解密
"""
import socket
import select
import threading
import time
import struct
import binascii
import json
import os
import datetime
from collections import defaultdict

try:
    from Crypto.Cipher import DES
    HAS_DES = True
except ImportError:
    HAS_DES = False
    print("Warning: pycryptodome not installed, DES decryption disabled")

# Server config
SERVER_IP = "101.245.71.27"
SERVER_PORT = 6666

# Key candidates from analysis
KEY_CANDIDATES = [
    ("memory_key", bytes.fromhex("c9f1c5a9d5e9c6b7")),
    ("ap_decoded", bytes.fromhex("6434133493632424")),
    ("ap_adjusted", bytes.fromhex("6434133492622525")),
    ("md5_snzp", bytes.fromhex("21c4bcb6de4a0ba6")),
    ("sha1_snzp", bytes.fromhex("e81283ac88a6f473")),
]

class TrafficCapture:
    """TCP 流量捕获器"""

    def __init__(self, output_dir="data/export/traffic"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.packets = []
        self.running = False

    def capture_via_proxy(self, duration=30):
        """
        通过代理方式捕获流量
        由于无法直接 hook isky.exe，我们监听同一端口等待连接
        """
        print(f"\n=== Traffic Capture (Duration: {duration}s) ===")
        print(f"Target: {SERVER_IP}:{SERVER_PORT}")
        print("Note: Direct capture requires isky.exe to initiate connection")
        print("      This tool will attempt to intercept if connection exists")

        # Try to connect to server and observe response
        print(f"\nAttempting direct connection to server...")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((SERVER_IP, SERVER_PORT))
            print(f"Connected to {SERVER_IP}:{SERVER_PORT}")

            # Send test data
            # Try various handshake patterns
            test_patterns = [
                ("NULL", b'\x00\x00\x00\x00'),
                ("LOGIN", b'LOGIN\x00'),
                ("SNZP", b'snzp\x00'),
                ("AUTH", b'Authorization: Basic c256cDpzbnpw' + b'\x00'),  # base64(snzp:snzp)
            ]

            for name, data in test_patterns:
                print(f"\nSending test pattern: {name}")
                print(f"  Data: {binascii.hexlify(data).decode()}")
                try:
                    sock.send(data)
                    time.sleep(0.5)
                    response = sock.recv(1024)
                    if response:
                        print(f"  Response received: {len(response)} bytes")
                        print(f"  Raw: {binascii.hexlify(response).decode()}")

                        # Record packet
                        self.packets.append({
                            'timestamp': datetime.datetime.now().isoformat(),
                            'direction': 'request',
                            'data_hex': binascii.hexlify(data).decode(),
                            'data_len': len(data),
                        })
                        self.packets.append({
                            'timestamp': datetime.datetime.now().isoformat(),
                            'direction': 'response',
                            'data_hex': binascii.hexlify(response).decode(),
                            'data_len': len(response),
                        })

                        # Try decrypt
                        self.try_decrypt_response(data, response)
                except socket.timeout:
                    print(f"  No response (timeout)")
                except Exception as e:
                    print(f"  Error: {e}")

            sock.close()

        except socket.timeout:
            print(f"Connection timeout - server may not accept direct connections")
        except ConnectionRefusedError:
            print(f"Connection refused - server may require specific handshake")
        except Exception as e:
            print(f"Connection error: {e}")

        return self.packets

    def try_decrypt_response(self, request, response):
        """尝试解密响应"""
        if not HAS_DES:
            return

        print("\n--- Decryption Attempts ---")

        for key_name, key in KEY_CANDIDATES:
            print(f"\nKey: {key_name} ({binascii.hexlify(key).decode()})")

            # DES-ECB
            try:
                cipher = DES.new(key, DES.MODE_ECB)
                decrypted = cipher.decrypt(response[:min(len(response), 64)])
                printable = sum(1 for b in decrypted if 0x20 <= b < 0x7F)
                pct = printable / len(decrypted) * 100 if decrypted else 0
                print(f"  DES-ECB: {binascii.hexlify(decrypted).decode()}")
                print(f"  Printable: {pct:.0f}%")
                if pct > 50:
                    print(f"  ASCII: {decrypted.decode('ascii', errors='replace')}")
            except Exception as e:
                print(f"  DES-ECB error: {e}")

            # DES-CBC (with request as IV)
            if len(request) >= 8:
                try:
                    cipher = DES.new(key, DES.MODE_CBC, request[:8])
                    decrypted = cipher.decrypt(response[:min(len(response), 64)])
                    printable = sum(1 for b in decrypted if 0x20 <= b < 0x7F)
                    pct = printable / len(decrypted) * 100 if decrypted else 0
                    print(f"  DES-CBC (req IV): {binascii.hexlify(decrypted).decode()}")
                    print(f"  Printable: {pct:.0f}%")
                    if pct > 50:
                        print(f"  ASCII: {decrypted.decode('ascii', errors='replace')}")
                except Exception as e:
                    print(f"  DES-CBC error: {e}")

            # XOR
            xor_result = bytes(response[i] ^ key[i % len(key)] for i in range(min(len(response), 64)))
            printable = sum(1 for b in xor_result if 0x20 <= b < 0x7F)
            pct = printable / len(xor_result) * 100 if xor_result else 0
            print(f"  XOR: {binascii.hexlify(xor_result).decode()}")
            print(f"  Printable: {pct:.0f}%")

    def analyze_protocol(self):
        """分析协议结构"""
        if not self.packets:
            return

        print("\n=== Protocol Analysis ===")

        for i, pkt in enumerate(self.packets):
            print(f"\nPacket {i+1}:")
            print(f"  Direction: {pkt['direction']}")
            print(f"  Length: {pkt['data_len']}")
            print(f"  Hex: {pkt['data_hex']}")

            # Try to identify structure
            data = bytes.fromhex(pkt['data_hex'])
            if len(data) >= 4:
                # Check for length prefix
                possible_len = struct.unpack('<I', data[:4])[0]
                if possible_len == len(data) - 4:
                    print(f"  Possible length-prefixed message (len={possible_len})")

                # Check for magic bytes
                if data[:2] in [b'\xff\xff', b'\x00\x00', b'\x01\x00']:
                    print(f"  Possible magic header: {binascii.hexlify(data[:2]).decode()}")

    def save_results(self):
        """保存捕获结果"""
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = os.path.join(self.output_dir, f"traffic_{timestamp}.json")

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump({
                'timestamp': datetime.datetime.now().isoformat(),
                'server': f"{SERVER_IP}:{SERVER_PORT}",
                'packets': self.packets,
                'key_candidates': [
                    {'name': name, 'key_hex': binascii.hexlify(key).decode()}
                    for name, key in KEY_CANDIDATES
                ],
            }, f, indent=2)

        print(f"\nTraffic saved to {filename}")

        # Also save raw data
        raw_dir = os.path.join(self.output_dir, f"raw_{timestamp}")
        os.makedirs(raw_dir, exist_ok=True)

        for i, pkt in enumerate(self.packets):
            raw_file = os.path.join(raw_dir, f"{pkt['direction']}_{i}.bin")
            with open(raw_file, 'wb') as f:
                f.write(bytes.fromhex(pkt['data_hex']))

        print(f"Raw data saved to {raw_dir}")

def analyze_existing_dumps():
    """分析已有的内存转储中的网络数据"""
    print("\n=== Analyzing Existing Memory Dumps ===")

    dump_dir = "data"
    network_regions = []

    # Find network-related memory dumps
    for filename in os.listdir(dump_dir):
        if 'raw_region' in filename and ('6666' in filename or 'Authorization' in filename):
            filepath = os.path.join(dump_dir, filename)
            print(f"\nFound: {filename}")

            with open(filepath, 'rb') as f:
                data = f.read()

            print(f"  Size: {len(data)} bytes")
            print(f"  First 64 bytes: {binascii.hexlify(data[:64]).decode()}")

            # Try decrypt with all keys
            if HAS_DES:
                print("  Decryption attempts:")
                for key_name, key in KEY_CANDIDATES:
                    try:
                        cipher = DES.new(key, DES.MODE_ECB)
                        decrypted = cipher.decrypt(data[:min(len(data), 64)])
                        printable = sum(1 for b in decrypted if 0x20 <= b < 0x7F)
                        pct = printable / len(decrypted) * 100 if decrypted else 0
                        if pct > 30:
                            print(f"    {key_name}: {pct:.0f}% printable")
                            print(f"      {binascii.hexlify(decrypted[:32]).decode()}")
                    except:
                        pass

            network_regions.append({
                'filename': filename,
                'size': len(data),
                'sample': binascii.hexlify(data[:64]).decode(),
            })

    return network_regions

def main():
    print("="*60)
    print("TCP Traffic Capture and Decryption")
    print("="*60)

    # 1. Analyze existing dumps
    existing = analyze_existing_dumps()

    # 2. Try live capture
    capture = TrafficCapture()
    packets = capture.capture_via_proxy(duration=30)

    # 3. Analyze protocol
    if packets:
        capture.analyze_protocol()

    # 4. Save results
    capture.save_results()

    print("\n" + "="*60)
    print("Capture Complete")
    print("="*60)

    if packets:
        print(f"Packets captured: {len(packets)}")
    else:
        print("No packets captured - server may require specific handshake")
        print("\nTo capture isky.exe traffic:")
        print("  1. Use Wireshark to monitor port 6666")
        print("  2. Or use Windows Network Monitor")
        print("  3. Or hook isky.exe send/recv functions with x64dbg")

if __name__ == '__main__':
    main()