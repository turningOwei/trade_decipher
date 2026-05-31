#!/usr/bin/env python3
"""
从 isky.exe 内存中扫描 MIN.DY2 蜡烛图数据。

isky.exe 运行时会将 DY2 文件解析到内存中。
我们在内存中搜索 ac/ad 7b e6 40 锚点模式，提取 OHLCV 记录。
"""
import ctypes
import ctypes.wintypes
import struct
import sys
import csv

# Windows API
OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
VirtualQueryEx = ctypes.windll.kernel32.VirtualQueryEx
CloseHandle = ctypes.windll.kernel32.CloseHandle
K32EnumProcessModulesEx = ctypes.windll.kernel32.K32EnumProcessModulesEx
K32GetModuleFileNameExW = ctypes.windll.kernel32.K32GetModuleFileNameExW

PROCESS_ALL_ACCESS = 0x1F0FFF
PAGE_READWRITE = 0x04
PAGE_READONLY = 0x02
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_PRIVATE = 0x20000

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.wintypes.DWORD),
        ("Protect", ctypes.wintypes.DWORD),
        ("Type", ctypes.wintypes.DWORD),
    ]

def find_pid_by_name(name):
    """Find PID by executable name."""
    from ctypes import windll, create_string_buffer
    TH32CS_SNAPPROCESS = 0x00000002

    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.wintypes.DWORD),
            ("cntUsage", ctypes.wintypes.DWORD),
            ("th32ProcessID", ctypes.wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.wintypes.ULONG)),
            ("th32ModuleID", ctypes.wintypes.DWORD),
            ("cntThreads", ctypes.wintypes.DWORD),
            ("th32ParentProcessID", ctypes.wintypes.DWORD),
            ("pcPriClassBase", ctypes.wintypes.LONG),
            ("dwFlags", ctypes.wintypes.DWORD),
            ("szExeFile", ctypes.c_char * 260),
        ]

    CreateToolhelp32Snapshot = windll.kernel32.CreateToolhelp32Snapshot
    Process32First = windll.kernel32.Process32First
    Process32Next = windll.kernel32.Process32Next

    hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if hSnapshot == ctypes.c_void_p(-1).value:
        return 0

    pe32 = PROCESSENTRY32()
    pe32.dwSize = ctypes.sizeof(PROCESSENTRY32)

    if Process32First(hSnapshot, ctypes.byref(pe32)):
        while True:
            if name.lower().encode() in pe32.szExeFile.lower():
                windll.kernel32.CloseHandle(hSnapshot)
                return pe32.th32ProcessID
            if not Process32Next(hSnapshot, ctypes.byref(pe32)):
                break

    windll.kernel32.CloseHandle(hSnapshot)
    return 0

def is_readable(protect):
    return protect in (PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE)

def scan_memory_for_candles(pid):
    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print(f"OpenProcess failed for PID {pid}")
        return []

    print(f"已打开 PID {pid} 的进程句柄")
    print("扫描内存区域...\n")

    # Anchor patterns
    ac_anchor = b'\xac\x7b\xe6\x40'
    ad_anchor = b'\xad\x7b\xe6\x40'

    records = []
    addr = 0x10000  # Start from a reasonable address
    region_count = 0
    scanned_bytes = 0

    while addr < 0x80000000:
        mbi = MEMORY_BASIC_INFORMATION()
        ret = VirtualQueryEx(hProcess, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if ret == 0:
            break

        if mbi.State == MEM_COMMIT and is_readable(mbi.Protect):
            # Only scan reasonably sized regions
            region_size = mbi.RegionSize
            if region_size > 0:
                # Read in chunks
                chunk_size = min(region_size, 0x200000)  # 2MB chunks
                buf = ctypes.create_string_buffer(chunk_size)
                bytes_read = ctypes.c_size_t(0)

                ret2 = ReadProcessMemory(hProcess, mbi.BaseAddress, buf, chunk_size, ctypes.byref(bytes_read))
                if ret2 and bytes_read.value > 0:
                    data = buf.raw[:bytes_read.value]
                    scanned_bytes += len(data)
                    region_count += 1

                    # Search for anchors
                    for anchor_type, anchor in [('ac', ac_anchor), ('ad', ad_anchor)]:
                        search_start = 0
                        while True:
                            idx = data.find(anchor, search_start)
                            if idx == -1:
                                break

                            abs_addr = mbi.BaseAddress + idx
                            rec_offset = idx

                            # Check if we can read 41 bytes from here
                            if rec_offset + 41 <= len(data):
                                rec = data[rec_offset:rec_offset + 41]
                                magic = struct.unpack_from('<f', rec, 0)[0]

                                # Verify it looks like a valid record
                                # Magic should be ~7.202597
                                if abs(magic - 7.202597) < 0.0001:
                                    f_open = struct.unpack_from('<f', rec, 4)[0]
                                    f_high = struct.unpack_from('<f', rec, 8)[0]
                                    f_low = struct.unpack_from('<f', rec, 12)[0]
                                    f_close = struct.unpack_from('<f', rec, 16)[0]

                                    # Basic OHLC sanity check
                                    if (0.01 < f_open < 999999 and
                                        0.01 < f_high < 999999 and
                                        0.01 < f_low < 999999 and
                                        0.01 < f_close < 999999 and
                                        f_low - 0.1 <= f_high + 0.1):  # Low should be <= High

                                        records.append({
                                            'addr': abs_addr,
                                            'type': anchor_type,
                                            'open': f_open,
                                            'high': f_high,
                                            'low': f_low,
                                            'close': f_close,
                                        })

                            search_start = idx + 1

        # Move to next region
        next_addr = mbi.BaseAddress + mbi.RegionSize if mbi.RegionSize > 0 else addr + 0x1000
        if next_addr <= addr:
            break
        addr = next_addr

        # Progress update every 100 regions
        if region_count % 100 == 0 and region_count > 0:
            print(f"  已扫描 {region_count} 个区域, {scanned_bytes/1024/1024:.1f} MB, "
                  f"找到 {len(records)} 条记录...")

    CloseHandle(hProcess)

    return records

def main():
    print("=" * 60)
    print("从 isky.exe 内存中获取蜡烛图数据")
    print("=" * 60)

    # Find isky.exe PID
    pid = find_pid_by_name("isky.exe")
    if pid == 0:
        print("isky.exe 未运行!")
        return

    print(f"找到 isky.exe: PID {pid}\n")

    # Scan memory
    records = scan_memory_for_candles(pid)

    if not records:
        print("\n未在内存中找到蜡烛图数据")
        print("可能原因:")
        print("  1. isky.exe 尚未加载 MIN.DY2 数据")
        print("  2. 数据已被加密或压缩")
        print("  3. 使用了不同的内存格式")
        return

    print(f"\n找到 {len(records)} 条蜡烛图记录\n")

    # Deduplicate (same address may appear multiple times if overlapping regions)
    seen = set()
    unique_records = []
    for r in records:
        if r['addr'] not in seen:
            seen.add(r['addr'])
            unique_records.append(r)
    records = unique_records
    print(f"去重后: {len(records)} 条\n")

    # Sort by address
    records.sort(key=lambda r: r['addr'])

    # Group by contiguous blocks
    if records:
        blocks = []
        current_block = [records[0]]
        for i in range(1, len(records)):
            if records[i]['addr'] - records[i-1]['addr'] == 41:
                current_block.append(records[i])
            else:
                if len(current_block) > 1:
                    blocks.append(current_block)
                current_block = [records[i]]
        if len(current_block) > 1:
            blocks.append(current_block)

        print(f"连续数据块: {len(blocks)} 个")
        for bi, block in enumerate(blocks):
            print(f"  块 {bi}: {len(block)} 条记录, "
                  f"地址 0x{block[0]['addr']:08X} - 0x{block[-1]['addr']:08X}")
            # Show first 3 and last 3
            for r in block[:3]:
                print(f"    O={r['open']:.2f} H={r['high']:.2f} L={r['low']:.2f} C={r['close']:.2f}")
            if len(block) > 6:
                print(f"    ...")
            for r in block[-3:]:
                print(f"    O={r['open']:.2f} H={r['high']:.2f} L={r['low']:.2f} C={r['close']:.2f}")
            print()

    # Write CSV
    output_file = "E:/trade/DATA/DriverRTA/MIN_from_memory.csv"
    with open(output_file, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Address', 'Type', 'Open', 'High', 'Low', 'Close'])
        for r in records:
            writer.writerow([
                f"0x{r['addr']:08X}",
                r['type'],
                f"{r['open']:.2f}",
                f"{r['high']:.2f}",
                f"{r['low']:.2f}",
                f"{r['close']:.2f}",
            ])

    print(f"CSV 已写入: {output_file}")

if __name__ == '__main__':
    main()
