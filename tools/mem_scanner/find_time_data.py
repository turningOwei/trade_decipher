#!/usr/bin/env python3
"""
1. Search for time-related data near the candle records in memory.
2. Compare MIN.DY2 file records with memory records.
3. Try different time encoding interpretations.
"""
import ctypes
import ctypes.wintypes
import struct

OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
VirtualQueryEx = ctypes.windll.kernel32.VirtualQueryEx
CloseHandle = ctypes.windll.kernel32.CloseHandle
CreateToolhelp32Snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot
Process32First = ctypes.windll.kernel32.Process32First
Process32Next = ctypes.windll.kernel32.Process32Next

PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT = 0x1000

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

def main():
    print("=" * 70)
    print("Task 1: Search near candle records for time data")
    print("Task 2: Compare MIN.DY2 file records with memory records")
    print("=" * 70)

    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe not running!")
        return

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print("OpenProcess failed!")
        return

    # ====== Task 1: Search near Block 2 for time data ======
    # Block 2 starts at 0x0BE2E024 (59 ac records)
    # Read 4KB before and 4KB after the block
    block2_start = 0x0BE2E024
    block2_end = 0x0BE2E024 + 59 * 41

    print(f"\nBlock 2: 0x{block2_start:08X} - 0x{block2_end:08X}")

    # Read before
    before = read_mem(hProcess, block2_start - 0x200, 0x200)
    if before:
        print(f"\n--- 512 bytes BEFORE block 2 (0x{block2_start-0x200:08X}) ---")
        for i in range(0, len(before), 16):
            h = before[i:i+16].hex(' ')
            a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in before[i:i+16])
            print(f"  0x{block2_start-0x200+i:08X}: {h:<48s} {a}")

    # Read after
    after = read_mem(hProcess, block2_end, 0x200)
    if after:
        print(f"\n--- 512 bytes AFTER block 2 (0x{block2_end:08X}) ---")
        for i in range(0, len(after), 16):
            h = after[i:i+16].hex(' ')
            a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in after[i:i+16])
            print(f"  0x{block2_end+i:08X}: {h:<48s} {a}")

    # ====== Task 1b: Search for potential time arrays ======
    # If time is stored separately, look for patterns like:
    # - WORD arrays with values like 0x0104 (Jan 4), 0x0320 (Mar 32?)
    # - DWORD arrays with Unix timestamps
    # - 4-byte patterns near the record blocks
    print(f"\n--- Searching for time-like patterns near Block 2 ---")

    # Read the full 8KB region around block 2
    region = read_mem(hProcess, block2_start - 0x400, 0x400 + 59*41 + 0x400)
    if region:
        # Search for WORD values that look like MMDD (0x0101 to 0x1231)
        # or HHMM (0x0000 to 0x2359)
        print("WORD values in range 0x0000-0x2359 (potential time-like):")
        count = 0
        for i in range(0, len(region)-2, 2):
            w = struct.unpack_from('<H', region, i)[0]
            if 0x0101 <= w <= 0x1231 or 0x0000 <= w <= 0x2359:
                # Check if surrounding bytes are also time-like
                w2 = struct.unpack_from('<H', region, i+2)[0] if i+4 <= len(region) else 0
                if (0x0101 <= w2 <= 0x1231 or 0x0000 <= w2 <= 0x2359):
                    abs_addr = block2_start - 0x400 + i
                    print(f"  0x{abs_addr:08X}: WORD={w:04X} next={w2:04X}")
                    count += 1
                    if count > 20:
                        break

    # ====== Task 2: Compare MIN.DY2 file with memory ======
    print(f"\n{'='*70}")
    print("Task 2: MIN.DY2 file vs Memory comparison")
    print(f"{'='*70}")

    with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
        file_data = f.read()

    print(f"File size: {len(file_data)} bytes")

    # Find anchors in file at 0x565400
    ac_anchor = b'\xac\x7b\xe6\x40'
    file_positions = []
    pos = 0x565400
    while True:
        idx = file_data.find(ac_anchor, pos)
        if idx == -1:
            # Try ad anchor
            idx = file_data.find(b'\xad\x7b\xe6\x40', pos)
            if idx == -1:
                break
        file_positions.append(idx)
        pos = idx + 1

    print(f"File anchors: {len(file_positions)}")
    if file_positions:
        print(f"First: 0x{file_positions[0]:06X}, Last: 0x{file_positions[-1]:06X}")
        stride = file_positions[1] - file_positions[0]
        print(f"Stride: {stride}")

    # Compare first few records
    print(f"\nComparing first 5 file records with first memory block:")
    for i in range(min(5, len(file_positions))):
        file_rec = file_data[file_positions[i]:file_positions[i]+41]
        # Find matching memory record by OHLC values
        f_open = struct.unpack_from('<f', file_rec, 4)[0]
        f_high = struct.unpack_from('<f', file_rec, 8)[0]
        f_low = struct.unpack_from('<f', file_rec, 12)[0]
        f_close = struct.unpack_from('<f', file_rec, 16)[0]

        # Search in memory records
        mem_rec = read_mem(hProcess, 0x0BE2E024 + i * 41, 41)

        if mem_rec and file_rec[:36] == mem_rec[:36]:
            print(f"  File record {i} == Memory record {i}: MATCH (first 36 bytes)")
            print(f"    File:  {file_rec.hex(' ')}")
            print(f"    Mem:   {mem_rec.hex(' ')}")
            # Show trailer difference
            if file_rec[36:] != mem_rec[36:]:
                print(f"    Trailer diff: file={file_rec[36:].hex(' ')} mem={mem_rec[36:].hex(' ')}")
        else:
            print(f"  File record {i}: O={f_open:.2f} H={f_high:.2f} L={f_low:.2f} C={f_close:.2f}")
            print(f"    File: {file_rec.hex(' ')}")
            if mem_rec:
                print(f"    Mem:  {mem_rec.hex(' ')}")

    # Also compare with Block 0 (which is at different address)
    print(f"\nCompare Block 0 (0x0627D914) with file:")
    for i in range(min(5, 5)):
        mem_rec = read_mem(hProcess, 0x0627D914 + i * 41, 41)
        if mem_rec:
            f_open = struct.unpack_from('<f', mem_rec, 4)[0]
            f_high = struct.unpack_from('<f', mem_rec, 8)[0]
            f_low = struct.unpack_from('<f', mem_rec, 12)[0]
            f_close = struct.unpack_from('<f', mem_rec, 16)[0]
            print(f"  Block0[{i}]: O={f_open:.2f} H={f_high:.2f} L={f_low:.2f} C={f_close:.2f}")
            print(f"    {mem_rec.hex(' ')}")

    CloseHandle(hProcess)

if __name__ == '__main__':
    main()
