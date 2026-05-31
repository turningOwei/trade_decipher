#!/usr/bin/env python3
"""
Find candle data in isky.exe memory by scanning for Excel date + float patterns.
Broad scan approach: look for the 41-byte record structure anywhere in process memory.
"""
import struct
import ctypes
import ctypes.wintypes as wt
import datetime

kernel32 = ctypes.windll.kernel32
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PAGE_NOACCESS = 0x01
MEM_COMMIT = 0x1000

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ('dwSize', wt.DWORD), ('cntUsage', wt.DWORD),
        ('th32ProcessID', wt.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
        ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
        ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long),
        ('dwFlags', wt.DWORD), ('sz_exeFile', ctypes.c_char * 260),
    ]

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
        ('AllocationProtect', wt.DWORD), ('RegionSize', ctypes.c_size_t),
        ('State', wt.DWORD), ('Protect', wt.DWORD), ('Type', wt.DWORD),
    ]

def find_pid(name):
    hSnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    pe = PROCESSENTRY32(); pe.dwSize = ctypes.sizeof(pe)
    kernel32.Process32First(hSnap, ctypes.byref(pe))
    while True:
        try:
            exe = pe.sz_exeFile.decode('gbk', errors='ignore').strip()
            if name.lower() in exe.lower():
                kernel32.CloseHandle(hSnap); return pe.th32ProcessID
        except: pass
        if kernel32.Process32Next(hSnap, ctypes.byref(pe)) == 0: break
    kernel32.CloseHandle(hSnap)
    return None

def main():
    pid = find_pid('isky.exe')
    if not pid:
        pid = find_pid('isky_unpacked.exe')
    if not pid:
        print('isky.exe not running')
        return
    print(f'PID: {pid}')

    hProc = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)

    def read_mem(addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(hProc, addr, buf, size, ctypes.byref(n_read)) == 0:
            return None
        return buf.raw[:n_read.value]

    def read_u32(addr):
        data = read_mem(addr, 4)
        return struct.unpack('<I', data)[0] if data else None

    def read_double(addr):
        data = read_mem(addr, 8)
        return struct.unpack('<d', data)[0] if data else None

    # === Strategy 1: Follow the object chain ===
    container = read_u32(0x00C90B34)
    obj_addr = read_u32(container + 0x33D0)
    print(f'Container: 0x{container:08X}')
    print(f'Object:    0x{obj_addr:08X}')

    # Read the entire object — dump all fields
    obj_data = read_mem(obj_addr, 0x1000)  # 4KB
    if obj_data:
        print(f'\nObject dump (first 0x1000 bytes):')
        # Find non-zero dwords
        for i in range(0, min(len(obj_data), 0x1000), 4):
            val = struct.unpack_from('<I', obj_data, i)[0]
            if val != 0 and val != 0xFFFFFFFF:
                is_ptr = 0x00100000 <= val <= 0x10000000
                is_small = val < 100000
                label = ""
                if is_ptr: label = " ← pointer"
                elif is_small: label = f" ← small ({val})"
                if label:
                    print(f'  +0x{i:04X}: 0x{val:08X}{label}')

    # === Strategy 2: Look for stock info in the container ===
    print(f'\n=== Container at 0x{container:08X} ===')
    container_data = read_mem(container, 0x4000)
    if container_data:
        for i in range(0, min(len(container_data), 0x4000), 4):
            val = struct.unpack_from('<I', container_data, i)[0]
            if val != 0 and val != 0xFFFFFFFF:
                is_ptr = 0x00100000 <= val <= 0x10000000
                if is_ptr:
                    print(f'  +0x{i:04X}: 0x{val:08X} (pointer)')

    # === Strategy 3: Scan specific known data regions for Excel dates ===
    print(f'\n=== Scanning data regions for Excel dates (40000-50000) ===')

    regions_to_scan = [
        (0x01000000, 0x02000000, "heap 0x01xxxxxx"),
        (0x03000000, 0x05000000, "heap 0x03-05xxxxxx"),
        (0x06000000, 0x07000000, "heap 0x06xxxxxx"),
        (0x08000000, 0x09000000, "heap 0x08xxxxxx"),
    ]

    found_regions = []
    total_hits = 0

    for start, end, label in regions_to_scan:
        hits = 0
        for addr in range(start, end, 4096):
            chunk = read_mem(addr, 4096)
            if not chunk:
                continue
            # Look for Excel dates in the data
            for offset in range(0, len(chunk) - 8, 8):
                val = struct.unpack_from('<d', chunk, offset)[0]
                if 40000.0 <= val <= 50000.0:
                    # Check: is the value after it a reasonable float?
                    f0 = struct.unpack_from('<f', chunk, offset + 8)[0]
                    if 0 < f0 < 100000000:
                        hits += 1
                        if hits <= 5:
                            dt_epoch = (val - 25569.0) * 86400
                            dt = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=dt_epoch)
                            print(f'  {label} @ 0x{addr+offset:08X}: dt={val:.2f} ({dt}) f0={f0:.2f}')
                        if hits >= 500:
                            break
            if hits >= 500:
                break
        if hits > 0:
            print(f'  {label}: {hits} candidates')
            total_hits += hits
            found_regions.append((start, end, label, hits))

    print(f'\nTotal Excel date candidates: {total_hits}')

    # === Strategy 4: Scan for AC/AD markers in broader memory ===
    print(f'\n=== Scanning for AC/AD markers in committed regions ===')
    marker_count = 0
    addr = 0x00100000
    while addr < 0x10000000:
        mbi = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(hProc, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result == 0:
            break
        base = mbi.BaseAddress or 0
        if mbi.State == MEM_COMMIT and mbi.RegionSize > 1000:
            # Skip executable regions
            if mbi.Protect not in (0x10, 0x20, 0x40, 0x80):
                chunk = read_mem(base, min(mbi.RegionSize, 1024*1024))
                if chunk:
                    ac_pos = 0
                    while True:
                        idx = chunk.find(b'\xac\x7b\xe6\x40', ac_pos)
                        if idx == -1:
                            break
                        if idx >= 4:
                            counter = struct.unpack_from('<I', chunk, idx - 4)[0]
                            step = round(counter / 95443718)
                            if step < 1000:  # reasonable step count
                                rec = chunk[idx:idx+41]
                                if len(rec) >= 32:
                                    o = struct.unpack_from('<f', rec, 4)[0]
                                    c = struct.unpack_from('<f', rec, 16)[0]
                                    if 0 < o < 1e8 and 0 < c < 1e8:
                                        marker_count += 1
                                        if marker_count <= 20:
                                            print(f'  AC @ 0x{base+idx:08X} step={step} O={o:.2f} C={c:.2f}')
                        ac_pos = idx + 1

                    ad_pos = 0
                    while True:
                        idx = chunk.find(b'\xad\x7b\xe6\x40', ad_pos)
                        if idx == -1:
                            break
                        if idx >= 4:
                            counter = struct.unpack_from('<I', chunk, idx - 4)[0]
                            step = round(counter / 95443718)
                            if step < 1000:
                                rec = chunk[idx:idx+41]
                                if len(rec) >= 32:
                                    o = struct.unpack_from('<f', rec, 4)[0]
                                    h = struct.unpack_from('<f', rec, 8)[0]
                                    l = struct.unpack_from('<f', rec, 12)[0]
                                    c = struct.unpack_from('<f', rec, 16)[0]
                                    if 0 < o < 1e8 and 0 < c < 1e8:
                                        marker_count += 1
                                        if marker_count <= 20:
                                            print(f'  AD @ 0x{base+idx:08X} step={step} O={o:.2f} H={h:.2f} L={l:.2f} C={c:.2f}')
                        ad_pos = idx + 1

        next_addr = base + mbi.RegionSize
        if next_addr <= base:
            break
        addr = next_addr

    print(f'\nTotal AC/AD markers found: {marker_count}')

    kernel32.CloseHandle(hProc)

if __name__ == '__main__':
    main()
