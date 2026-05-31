#!/usr/bin/env python3
"""
直接对比 MIN.DY2 文件和内存中的记录，找出时间编码。

取 Block 2 的前 5 条 ac 记录，和文件中前 5 条对比。
"""
import ctypes
import ctypes.wintypes
import struct

OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
CloseHandle = ctypes.windll.kernel32.CloseHandle
CreateToolhelp32Snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot
Process32First = ctypes.windll.kernel32.Process32First
Process32Next = ctypes.windll.kernel32.Process32Next

PROCESS_ALL_ACCESS = 0x1F0FFF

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
    hSnap = CreateToolhelp32Snapshot(0x00000002, 0)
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
    CloseHandle(hSnap)
    return pid

def read_mem(hProcess, addr, size):
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ret = ReadProcessMemory(hProcess, ctypes.c_void_p(addr), buf, size, ctypes.byref(bytes_read))
    if ret and bytes_read.value > 0:
        return buf.raw[:bytes_read.value]
    return None

def hex_line(addr, data):
    h = data.hex(' ')
    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
    return f"  0x{addr:08X}: {h:<60s} {a}"

def main():
    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe not running!")
        return

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        return

    with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
        file_data = f.read()

    # Block 2: 59 ac records starting at 0x0BE2E024
    mem_base = 0x0BE2E024
    file_base = 0x565400  # First data region in MIN.DY2

    print("=" * 80)
    print("Block 2 (ac records) - Memory vs File comparison")
    print("=" * 80)

    for i in range(5):
        mem_addr = mem_base + i * 41
        file_addr = file_base + i * 41

        mem_rec = read_mem(hProcess, mem_addr, 41)
        file_rec = file_data[file_addr:file_addr+41]

        print(f"\n--- Record {i} ---")
        print(f"  Memory: 0x{mem_addr:08X}")
        print(f"  File:   0x{file_addr:06X}")

        if mem_rec and file_rec:
            # Compare
            if mem_rec == file_rec:
                print("  IDENTICAL")
            else:
                diffs = []
                for j in range(41):
                    if mem_rec[j] != file_rec[j]:
                        diffs.append(j)
                print(f"  DIFF at bytes: {diffs}")

            # Parse fields
            magic = struct.unpack_from('<f', mem_rec, 0)[0]
            o = struct.unpack_from('<f', mem_rec, 4)[0]
            h_val = struct.unpack_from('<f', mem_rec, 8)[0]
            l = struct.unpack_from('<f', mem_rec, 12)[0]
            c = struct.unpack_from('<f', mem_rec, 16)[0]
            f5 = struct.unpack_from('<f', mem_rec, 20)[0]
            f6 = struct.unpack_from('<f', mem_rec, 24)[0]
            f7 = struct.unpack_from('<f', mem_rec, 28)[0]
            z = struct.unpack_from('<I', mem_rec, 32)[0]
            t36 = struct.unpack_from('<I', mem_rec, 36)[0]
            b40 = mem_rec[40]

            print(f"  O={o:.0f}  H={h_val:.0f}  L={l:.0f}  C={c:.0f}")
            print(f"  F5={f5:.0f}  F6={f6:.0f}  F7={f7:.0f}")
            print(f"  Z32={z}  T36=0x{t36:08X}  B40=0x{b40:02X}({b40})")
            print(f"  Full hex: {mem_rec.hex(' ')}")

            # Show file record hex for comparison
            if mem_rec != file_rec:
                print(f"  File hex: {file_rec.hex(' ')}")

    # Now also check the FIRST data region file vs Block 0 memory
    print(f"\n{'='*80}")
    print("Block 0 (mixed ac/ad) - Memory vs File Region 0")
    print(f"{'='*80}")

    # File region 0: find where it starts
    # From the header analysis, data offset = 0x560200, but actual records at 0x565400
    # Region 0 = first 14 ac + 45 ad
    # Let's find the ad anchor in the file
    file_ad_base = file_base + 14 * 41  # ad records start after ac records
    mem_block0_base = 0x0627D914

    for i in range(5):
        mem_addr = mem_block0_base + i * 41

        # First 14 are ac, then ad
        if i < 14:
            file_addr = file_base + i * 41
        else:
            file_addr = file_ad_base + (i - 14) * 41

        mem_rec = read_mem(hProcess, mem_addr, 41)
        if mem_rec:
            o = struct.unpack_from('<f', mem_rec, 4)[0]
            h_val = struct.unpack_from('<f', mem_rec, 8)[0]
            l = struct.unpack_from('<f', mem_rec, 12)[0]
            c = struct.unpack_from('<f', mem_rec, 16)[0]
            f7 = struct.unpack_from('<f', mem_rec, 28)[0]
            t36 = struct.unpack_from('<I', mem_rec, 36)[0]
            b40 = mem_rec[40]

            rtype = mem_rec[0]
            type_name = 'ac' if rtype == 0xAC else 'ad'

            print(f"  [{i}] {type_name} @0x{mem_addr:08X} O={o:.0f} H={h_val:.0f} L={l:.0f} C={c:.0f} F7={f7:.0f} T36=0x{t36:08X} B40=0x{b40:02X}")
            print(f"       {mem_rec.hex(' ')}")

    # Look at the header section before data
    print(f"\n{'='*80}")
    print("MIN.DY2 Header section around data start (0x5653E0 - 0x565420)")
    print(f"{'='*80}")
    header_region = file_data[0x5653E0:0x565420]
    for i in range(0, len(header_region), 16):
        h = header_region[i:i+16].hex(' ')
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in header_region[i:i+16])
        print(f"  0x{0x5653E0+i:06X}: {h:<48s} {a}")

    # Look for time-related data near the records in memory
    # Read 64 bytes before block 2
    print(f"\n{'='*80}")
    print("64 bytes before Block 2 in memory")
    print(f"{'='*80}")
    pre = read_mem(hProcess, mem_base - 64, 64)
    if pre:
        for i in range(0, len(pre), 16):
            h = pre[i:i+16].hex(' ')
            a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in pre[i:i+16])
            print(f"  0x{mem_base-64+i:08X}: {h:<48s} {a}")

    CloseHandle(hProcess)

if __name__ == '__main__':
    main()
