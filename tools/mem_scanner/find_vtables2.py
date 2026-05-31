#!/usr/bin/env python3
"""
Find C++ object instances with vtable pointers.
Strategy: Scan memory for pointers that point to arrays of code pointers.
If addr -> pointer to code_region, and addr+4 -> another code_region pointer,
then addr might be a vtable and the object containing it is at some offset.

Actually, in C++, the typical layout is:
[object at addr]
  +0: vtable pointer -> points to [vtable: ptr1, ptr2, ptr3, ...]

So we scan for: value X at addr Y, where X is a data pointer,
and X points to an array of 3+ code-region pointers.
"""
import struct
import ctypes
import ctypes.wintypes as wt

kernel32 = ctypes.windll.kernel32
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PAGE_NOACCESS = 0x01
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000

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

def find_process(name):
    hSnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    pe32 = PROCESSENTRY32()
    pe32.dwSize = ctypes.sizeof(pe32)
    kernel32.Process32First(hSnap, ctypes.byref(pe32))
    while True:
        try:
            exe = pe32.sz_exeFile.decode('gbk', errors='ignore').strip()
            if name.lower() in exe.lower():
                kernel32.CloseHandle(hSnap)
                return pe32.th32ProcessID
        except: pass
        if kernel32.Process32Next(hSnap, ctypes.byref(pe32)) == 0:
            break
    kernel32.CloseHandle(hSnap)
    return None

def is_code_addr(addr):
    return 0x00400000 <= addr <= 0x009FFFFF

def main():
    pid = find_process('isky.exe')
    if not pid:
        pid = find_process('isky_unpacked.exe')
    if not pid:
        print('isky.exe not running')
        return
    print(f'PID: {pid}')

    hProcess = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)

    def read_mem(addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(hProcess, addr, buf, size, ctypes.byref(n_read)) == 0:
            return None
        return buf.raw[:n_read.value]

    def read_u32(addr):
        data = read_mem(addr, 4)
        return struct.unpack('<I', data)[0] if data else None

    # Strategy: look at the candle data region (0x0019F300+)
    # and scan the surrounding 0x0019xxxx memory for vtable-like structures
    # The candle data is stored in objects that have a vtable pointer.

    # First, dump memory map for 0x0019xxxx range
    print('\nMemory map 0x00190000-0x001AFFFF:')
    regions = []
    addr = 0x00190000
    while addr < 0x001B0000:
        mbi = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(hProcess, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result == 0:
            break
        base = mbi.BaseAddress or 0
        if mbi.State == MEM_COMMIT:
            regions.append(mbi)
            print(f'  0x{base:08X} size=0x{mbi.RegionSize:06X} prot=0x{mbi.Protect:02X} type={mbi.Type}')
        next_addr = base + mbi.RegionSize
        if next_addr == 0:
            break
        addr = next_addr

    # Now, in the region 0x00190000-0x001AFFFF, look for vtable pointers
    # A vtable pointer is a pointer to a region that itself contains function pointers
    print('\nSearching for vtable object patterns in 0x0019xxxx-0x001Bxxxx...')

    for region in regions:
        base = region.BaseAddress or 0
        size = region.RegionSize
        if size < 20:
            continue

        data = read_mem(base, min(size, 5*1024*1024))
        if not data or len(data) < 20:
            continue

        num_dwords = len(data) // 4
        vptr_hits = 0

        for i in range(num_dwords - 3):
            val = struct.unpack_from('<I', data, i * 4)[0]
            # If this points to somewhere in data region (not code), check if that target has code pointers
            if 0x00400000 <= val < 0x00400000 + 100:
                # Skip if it looks like a code pointer
                continue
            # Check: does val point to a table of 3+ code pointers?
            if val > 0x00100000 and val < 0x10000000:
                # Read the first 4 dwords at val
                target = read_mem(val, 16)
                if target:
                    t0, t1, t2, t3 = struct.unpack('<IIII', target)
                    code_count = sum(1 for t in [t0, t1, t2, t3] if is_code_addr(t) and t != 0)
                    if code_count >= 3:
                        abs_addr = base + i * 4
                        if vptr_hits < 50:
                            print(f'  0x{abs_addr:08X} -> vtable at 0x{val:08X}: '
                                  f'[{t0:08X}, {t1:08X}, {t2:08X}, {t3:08X}] '
                                  f'({code_count}/4 code ptrs)')
                        vptr_hits += 1

        print(f'  Region 0x{base:08X}: {vptr_hits} vtable pointer candidates')

    # Also check the known data region around 0x00EBxxxx (where strings were found)
    print('\nChecking 0x00E00000-0x00EFFFFF for vtable patterns...')
    for addr in range(0x00E00000, 0x00F00000, 0x10000):
        target = read_mem(addr, 16)
        if target:
            t0, t1, t2, t3 = struct.unpack('<IIII', target)
            code_count = sum(1 for t in [t0, t1, t2, t3] if is_code_addr(t) and t != 0)
            if code_count >= 3:
                print(f'  0x{addr:08X}: [{t0:08X}, {t1:08X}, {t2:08X}, {t3:08X}]')

    # Check around 0x00A0xxxx (global constants / data)
    print('\nChecking 0x00A00000-0x00AFFFFF for vtable patterns...')
    for addr in range(0x00A00000, 0x00B00000, 0x10000):
        target = read_mem(addr, 16)
        if target:
            t0, t1, t2, t3 = struct.unpack('<IIII', target)
            code_count = sum(1 for t in [t0, t1, t2, t3] if is_code_addr(t) and t != 0)
            if code_count >= 3:
                print(f'  0x{addr:08X}: [{t0:08X}, {t1:08X}, {t2:08X}, {t3:08X}]')

    kernel32.CloseHandle(hProcess)

if __name__ == '__main__':
    main()
