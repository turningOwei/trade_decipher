#!/usr/bin/env python3
"""
内存数据导出工具 - 导出 isky.exe 关键内存区域
"""
import ctypes
import ctypes.wintypes as wt
import struct
import os
import binascii
import datetime

kernel32 = ctypes.windll.kernel32
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_void_p),
        ('AllocationBase', ctypes.c_void_p),
        ('AllocationProtect', wt.DWORD),
        ('RegionSize', ctypes.c_size_t),
        ('State', wt.DWORD),
        ('Protect', wt.DWORD),
        ('Type', wt.DWORD),
    ]

# 关键内存区域
KEY_REGIONS = [
    # VTable区域
    {"name": "vtable", "addr": 0x00A0D328, "size": 256, "desc": "CandleProcessor VTable (64 slots)"},

    # 全局指针区域
    {"name": "globals", "addr": 0x00C90B34, "size": 512, "desc": "Container + Config pointers"},

    # 加密相关
    {"name": "crypto_strings", "addr": 0x00A9A000, "size": 1024, "desc": "Encryption function strings"},
    {"name": "des_sbox", "addr": 0x0063CB65, "size": 512, "desc": "DES S-box table"},

    # 配置区域
    {"name": "server_config", "addr": 0x0019ED00, "size": 256, "desc": "Server IP and key material"},

    # 蜡烛图数据区域
    {"name": "candle_processed", "addr": 0x0621BFD0, "size": 4096, "desc": "Processed candle records (41-byte)"},
    {"name": "candle_raw", "addr": 0x084C8000, "size": 4096, "desc": "Raw candle records (45-byte)"},

    # CandleProcessor对象
    {"name": "processor_object", "addr": 0x05B9BAA0, "size": 1024, "desc": "CandleProcessor instance"},
]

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

def format_hex_dump(data, base_addr, bytes_per_line=16):
    """格式化十六进制转储"""
    lines = []
    for offset in range(0, len(data), bytes_per_line):
        chunk = data[offset:offset+bytes_per_line]

        # 地址
        addr_str = f"{base_addr + offset:08X}"

        # 十六进制
        hex_parts = []
        for i in range(0, len(chunk), 4):
            hex_parts.append(binascii.hexlify(chunk[i:i+4]).decode())
        hex_str = " ".join(hex_parts)

        # ASCII
        ascii_str = ""
        for b in chunk:
            if 0x20 <= b < 0x7F:
                ascii_str += chr(b)
            else:
                ascii_str += "."

        lines.append(f"{addr_str} | {hex_str:<48} | {ascii_str}")

    return "\n".join(lines)

def parse_vtable(data, base_addr):
    """解析VTable结构"""
    result = []
    for i in range(min(len(data) // 4, 64)):
        addr = struct.unpack_from('<I', data, i * 4)[0]
        valid = 0x00400000 <= addr <= 0x00600000
        result.append({
            'slot': i,
            'offset': i * 4,
            'address': addr,
            'valid': valid,
        })
    return result

def parse_candle_41byte(data):
    """解析41字节处理后蜡烛记录"""
    records = []
    stride = 41
    for i in range(min(len(data) // stride, 10)):
        rec = data[i * stride:(i + 1) * stride]
        if len(rec) >= 41:
            excel_dt = struct.unpack_from('<d', rec, 0)[0]
            f0 = struct.unpack_from('<f', rec, 8)[0]
            f1 = struct.unpack_from('<f', rec, 12)[0]
            f2 = struct.unpack_from('<f', rec, 16)[0]
            f3 = struct.unpack_from('<f', rec, 20)[0]
            records.append({
                'index': i,
                'excel_date': excel_dt,
                'fields': [f0, f1, f2, f3],
            })
    return records

def parse_candle_45byte(data):
    """解析45字节原始蜡烛记录"""
    records = []
    stride = 45
    for i in range(min(len(data) // stride, 10)):
        rec = data[i * stride:(i + 1) * stride]
        if len(rec) >= 45:
            counter = struct.unpack_from('<I', rec, 0)[0]
            marker = rec[4]
            open_p = struct.unpack_from('<f', rec, 8)[0]
            high = struct.unpack_from('<f', rec, 12)[0]
            low = struct.unpack_from('<f', rec, 16)[0]
            close = struct.unpack_from('<f', rec, 20)[0]
            volume = struct.unpack_from('<f', rec, 24)[0]
            records.append({
                'index': i,
                'counter': counter,
                'step': round(counter / 95443718),
                'marker': f"0x{marker:02X}",
                'ohlc': [open_p, high, low, close],
                'volume': volume,
            })
    return records

def main():
    print("=" * 70)
    print("isky.exe Memory Data Export")
    print("=" * 70)

    pid = find_pid('isky.exe')
    if not pid:
        print('isky.exe not running')
        return

    print(f"PID: {pid}")

    hProc = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not hProc:
        print("Failed to open process")
        return

    # 创建输出目录
    output_dir = "data/export/memory_dump"
    os.makedirs(output_dir, exist_ok=True)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    print(f"\nExport directory: {output_dir}")
    print(f"Timestamp: {timestamp}")
    print("-" * 70)

    # 导出每个区域
    for region in KEY_REGIONS:
        print(f"\n=== {region['name']} ===")
        print(f"Address: 0x{region['addr']:08X}")
        print(f"Size: {region['size']} bytes")
        print(f"Description: {region['desc']}")

        data = read_mem(hProc, region['addr'], region['size'])

        if data:
            # 保存原始二进制
            bin_file = os.path.join(output_dir, f"{region['name']}.bin")
            with open(bin_file, 'wb') as f:
                f.write(data)
            print(f"Saved: {bin_file}")

            # 保存十六进制转储
            hex_file = os.path.join(output_dir, f"{region['name']}.hex")
            with open(hex_file, 'w', encoding='utf-8') as f:
                f.write(f"; {region['desc']}\n")
                f.write(f"; Address: 0x{region['addr']:08X}\n")
                f.write(f"; Size: {len(data)} bytes\n")
                f.write(f"; Exported: {timestamp}\n\n")
                f.write(format_hex_dump(data, region['addr']))
            print(f"Saved: {hex_file}")

            # 特殊解析
            if region['name'] == 'vtable':
                vtable = parse_vtable(data, region['addr'])
                print("\nVTable slots (first 16):")
                for v in vtable[:16]:
                    status = "OK" if v['valid'] else "INVALID"
                    print(f"  Slot {v['slot']:2d} (+0x{v['offset']:02X}): 0x{v['address']:08X} [{status}]")

            elif region['name'] == 'globals':
                print("\nGlobal pointers:")
                container = struct.unpack_from('<I', data, 0)[0]
                config = struct.unpack_from('<I', data, 0x108)[0]
                print(f"  Container (0x00C90B34): 0x{container:08X}")
                print(f"  Config (0x00C90C3C): 0x{config:08X}")

            elif region['name'] == 'candle_processed':
                records = parse_candle_41byte(data)
                print("\nProcessed candle records (first 5):")
                for r in records[:5]:
                    print(f"  [{r['index']}] Excel={r['excel_date']:.2f} "
                          f"O={r['fields'][0]:.2f} H={r['fields'][1]:.2f} "
                          f"L={r['fields'][2]:.2f} C={r['fields'][3]:.2f}")

            elif region['name'] == 'candle_raw':
                records = parse_candle_45byte(data)
                print("\nRaw candle records (first 5):")
                for r in records[:5]:
                    print(f"  [{r['index']}] step={r['step']:3d} {r['marker']} "
                          f"O={r['ohlc'][0]:.2f} H={r['ohlc'][1]:.2f} "
                          f"L={r['ohlc'][2]:.2f} C={r['ohlc'][3]:.2f}")

            elif region['name'] == 'crypto_strings':
                # 提取字符串
                strings = []
                current = []
                start = 0
                for i, b in enumerate(data):
                    if 0x20 <= b < 0x7F:
                        if not current:
                            start = i
                        current.append(chr(b))
                    else:
                        if len(current) >= 4:
                            strings.append((start, ''.join(current)))
                        current = []
                print("\nStrings found:")
                for offset, s in strings[:10]:
                    print(f"  0x{region['addr']+offset:08X}: \"{s}\"")

            # 显示前256字节预览
            print(f"\nFirst 128 bytes preview:")
            preview = format_hex_dump(data[:128], region['addr'])
            for line in preview.split('\n')[:4]:
                print(f"  {line}")

        else:
            print("Failed to read memory region")

    kernel32.CloseHandle(hProc)

    # 创建汇总文件
    summary_file = os.path.join(output_dir, "export_summary.txt")
    with open(summary_file, 'w', encoding='utf-8') as f:
        f.write(f"Memory Export Summary\n")
        f.write(f"=" * 50 + "\n")
        f.write(f"PID: {pid}\n")
        f.write(f"Timestamp: {timestamp}\n\n")
        f.write("Exported Regions:\n")
        for region in KEY_REGIONS:
            f.write(f"  {region['name']}: 0x{region['addr']:08X} ({region['size']} bytes)\n")
            f.write(f"    Files: {region['name']}.bin, {region['name']}.hex\n")
            f.write(f"    Desc: {region['desc']}\n\n")

    print(f"\n" + "=" * 70)
    print(f"Export Complete!")
    print(f"=" * 70)
    print(f"Files saved to: {output_dir}")
    print(f"Summary: {summary_file}")

if __name__ == '__main__':
    main()