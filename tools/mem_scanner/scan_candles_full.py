#!/usr/bin/env python3
"""
从 isky.exe 内存中获取完整的蜡烛图数据（OHLC + 时间）。

方法：
1. 扫描内存中的 ac/ad 7b e6 40 锚点
2. 提取 41 字节记录的 OHLC 字段
3. 在锚点附近搜索可能的时间数据
"""
import ctypes
import ctypes.wintypes
import struct
import sys
import csv

OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
VirtualQueryEx = ctypes.windll.kernel32.VirtualQueryEx
CloseHandle = ctypes.windll.kernel32.CloseHandle
CreateToolhelp32Snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot
Process32First = ctypes.windll.kernel32.Process32First
Process32Next = ctypes.windll.kernel32.Process32Next
CloseHandle2 = ctypes.windll.kernel32.CloseHandle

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

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.wintypes.DWORD),
        ("cntUsage", ctypes.wintypes.DWORD),
        ("th32ProcessID", ctypes.wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", ctypes.wintypes.DWORD),
        ("cntThreads", ctypes.wintypes.DWORD),
        ("th32ParentProcessID", ctypes.wintypes.DWORD),
        ("pcPriClassBase", ctypes.wintypes.LONG),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("szExeFile", ctypes.c_char * 260),
    ]

def find_pid(name):
    TH32CS_SNAPPROCESS = 0x00000002
    hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if hSnap == ctypes.c_void_p(-1).value:
        return 0
    pe = PROCESSENTRY32()
    pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
    pid = 0
    if Process32First(hSnap, ctypes.byref(pe)):
        while True:
            if name.lower().encode() in pe.szExeFile.lower():
                pid = pe.th32ProcessID
                break
            if not Process32Next(hSnap, ctypes.byref(pe)):
                break
    CloseHandle2(hSnap)
    return pid

def read_mem(hProcess, addr, size):
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ret = ReadProcessMemory(hProcess, addr, buf, size, ctypes.byref(bytes_read))
    if ret and bytes_read.value > 0:
        return buf.raw[:bytes_read.value]
    return None

def is_readable(protect):
    return protect in (PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE)

def main():
    print("=" * 60)
    print("从 isky.exe 内存扫描完整蜡烛图数据")
    print("=" * 60)

    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe 未运行!")
        return
    print(f"PID: {pid}\n")

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print("OpenProcess 失败")
        return

    # Find all anchor positions in process memory
    ac_anchor = b'\xac\x7b\xe6\x40'
    ad_anchor = b'\xad\x7b\xe6\x40'

    all_records = []
    addr = 0x10000
    region_count = 0

    print("扫描内存...")

    while addr < 0x80000000:
        mbi = MEMORY_BASIC_INFORMATION()
        ret = VirtualQueryEx(hProcess, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if ret == 0:
            break

        if mbi.State == MEM_COMMIT and is_readable(mbi.Protect):
            region_size = mbi.RegionSize
            if 0 < region_size < 0x2000000:  # < 32MB
                chunk_size = min(region_size, 0x200000)
                data = read_mem(hProcess, mbi.BaseAddress, chunk_size)
                if data:
                    region_count += 1

                    # Search for anchors
                    for anchor_type, anchor in [('ac', ac_anchor), ('ad', ad_anchor)]:
                        search_start = 0
                        while True:
                            idx = data.find(anchor, search_start)
                            if idx == -1:
                                break

                            abs_addr = mbi.BaseAddress + idx
                            if idx + 41 <= len(data):
                                rec = data[idx:idx + 41]
                                magic = struct.unpack_from('<f', rec, 0)[0]

                                if abs(magic - 7.202597) < 0.0001:
                                    f_open = struct.unpack_from('<f', rec, 4)[0]
                                    f_high = struct.unpack_from('<f', rec, 8)[0]
                                    f_low = struct.unpack_from('<f', rec, 12)[0]
                                    f_close = struct.unpack_from('<f', rec, 16)[0]

                                    if (0.01 < f_open < 999999 and
                                        0.01 < f_high < 999999 and
                                        0.01 < f_low < 999999 and
                                        0.01 < f_close < 999999 and
                                        f_low - 0.1 <= f_high + 0.1):

                                        # Also capture surrounding context (64 bytes before and after)
                                        ctx_start = max(0, idx - 64)
                                        ctx_end = min(len(data), idx + 41 + 64)
                                        context = data[ctx_start:ctx_end]

                                        all_records.append({
                                            'addr': abs_addr,
                                            'type': anchor_type,
                                            'open': f_open,
                                            'high': f_high,
                                            'low': f_low,
                                            'close': f_close,
                                            'b40': rec[40],
                                            't36_39': struct.unpack_from('<I', rec, 36)[0],
                                            'context_offset': idx - ctx_start,
                                            'context': context,
                                        })

                            search_start = idx + 1

        next_addr = mbi.BaseAddress + mbi.RegionSize if mbi.RegionSize > 0 else addr + 0x1000
        if next_addr <= addr:
            break
        addr = next_addr

        if region_count % 200 == 0 and region_count > 0:
            print(f"  已扫描 {region_count} 区域, 找到 {len(all_records)} 记录...")

    CloseHandle(hProcess)

    # Deduplicate
    seen = set()
    unique = []
    for r in all_records:
        if r['addr'] not in seen:
            seen.add(r['addr'])
            unique.append(r)
    all_records = unique
    all_records.sort(key=lambda r: r['addr'])

    print(f"\n找到 {len(all_records)} 条记录\n")

    # Group by contiguous blocks (stride=41)
    blocks = []
    if all_records:
        current = [all_records[0]]
        for i in range(1, len(all_records)):
            if all_records[i]['addr'] - all_records[i-1]['addr'] == 41:
                current.append(all_records[i])
            else:
                if len(current) >= 2:
                    blocks.append(current)
                current = [all_records[i]]
        if len(current) >= 2:
            blocks.append(current)

    print(f"连续块: {len(blocks)}")
    for bi, block in enumerate(blocks):
        print(f"  块 {bi}: {len(block)} 条, 0x{block[0]['addr']:08X} - 0x{block[-1]['addr']:08X}")
        # Show all records with context
        for ri, r in enumerate(block):
            ctx = r['context']
            ctx_off = r['context_offset']
            # Show 16 bytes before the record
            pre = ctx[max(0, ctx_off-16):ctx_off]
            # Show the record
            rec_bytes = ctx[ctx_off:ctx_off+41]
            # Show 16 bytes after
            post = ctx[ctx_off+41:ctx_off+41+16]

            print(f"    [{ri:3d}] {r['type']} @0x{r['addr']:08X} "
                  f"O={r['open']:.0f} H={r['high']:.0f} L={r['low']:.0f} C={r['close']:.0f} "
                  f"b40={r['b40']:3d}")
            # Show pre-record bytes (potential time/metadata)
            if any(b != 0 for b in pre):
                print(f"         pre: {pre[-16:].hex(' ')}")
            # Show record hex
            print(f"         rec: {rec_bytes[:36].hex(' ')} | trailer: {rec_bytes[36:].hex(' ')}")
            if any(b != 0 for b in post):
                print(f"         post: {post[:16].hex(' ')}")
        print()

    # Write CSV
    output = "E:/trade/DATA/DriverRTA/MIN_memory_full.csv"
    with open(output, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['Block', 'Index', 'Type', 'Address', 'Open', 'High', 'Low', 'Close', 'Byte40', 'T36_39'])
        idx_in_block = 0
        block_num = 0
        for i, r in enumerate(all_records):
            if i > 0 and all_records[i]['addr'] - all_records[i-1]['addr'] != 41:
                block_num += 1
                idx_in_block = 0
            w.writerow([
                block_num, idx_in_block, r['type'],
                f"0x{r['addr']:08X}",
                f"{r['open']:.2f}", f"{r['high']:.2f}",
                f"{r['low']:.2f}", f"{r['close']:.2f}",
                r['b40'], r['t36_39']
            ])
            idx_in_block += 1

    print(f"CSV 已写入: {output}")

if __name__ == '__main__':
    main()
