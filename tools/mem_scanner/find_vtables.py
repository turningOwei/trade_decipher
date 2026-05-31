#!/usr/bin/env python3
"""
Scan isky.exe process memory for real vtable structures.
Criteria:
- 10-80 consecutive code pointers (not huge lookup tables)
- Pointers point to function prologues (55 8B EC or similar)
- Diversity: pointers are NOT evenly spaced (skip page tables)
"""
import struct
import ctypes
import ctypes.wintypes as wt

kernel32 = ctypes.windll.kernel32
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_NOACCESS = 0x01
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ('dwSize', wt.DWORD),
        ('cntUsage', wt.DWORD),
        ('th32ProcessID', wt.DWORD),
        ('th32DefaultHeapID', ctypes.c_void_p),
        ('th32ModuleID', wt.DWORD),
        ('cntThreads', wt.DWORD),
        ('th32ParentProcessID', wt.DWORD),
        ('pcPriClassBase', ctypes.c_long),
        ('dwFlags', wt.DWORD),
        ('sz_exeFile', ctypes.c_char * 260),
    ]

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
        except:
            pass
        if kernel32.Process32Next(hSnap, ctypes.byref(pe32)) == 0:
            break
    kernel32.CloseHandle(hSnap)
    return None

def is_code_ptr(addr):
    return 0x00400000 <= addr <= 0x009FFFFF

# Common function prologue patterns (first 2 bytes)
PROLOGUES = {
    bytes([0x55, 0x8B]),  # push ebp; mov ebp, ...
    bytes([0x56, 0x8B]),  # push esi; mov esi, ...
    bytes([0x53, 0x8B]),  # push ebx; mov ebx, ...
    bytes([0x57, 0x8B]),  # push edi; mov edi, ...
    bytes([0x8B, 0xFF]),  # mov edi, edi (NOP-like)
    bytes([0xE9]),        # jmp (thunk)
    bytes([0x68]),        # push imm32
    bytes([0x83, 0xEC]),  # sub esp, imm8
    bytes([0xA1]),        # mov eax, [addr]
    bytes([0x51]),        # push ecx
    bytes([0x52]),        # push edx
    bytes([0x50]),        # push eax
    bytes([0x6A]),        # push imm8
    bytes([0xCC]),        # int3 (debug)
    bytes([0x90, 0x90]),  # nop nop
}

def main():
    pid = find_process('isky.exe')
    if not pid:
        pid = find_process('isky_unpacked.exe')
    if not pid:
        print('isky.exe not running')
        return
    print(f'Found isky.exe: PID {pid}')

    hProcess = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not hProcess:
        print(f'Failed to open process: {ctypes.GetLastError()}')
        return

    def read_mem(addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(hProcess, addr, buf, size, ctypes.byref(n_read)) == 0:
            return None
        return buf.raw[:n_read.value]

    def read_u32(addr):
        data = read_mem(addr, 4)
        if data:
            return struct.unpack('<I', data)[0]
        return None

    # Enumerate memory
    print('Enumerating memory...')
    regions = []
    addr = 0
    while True:
        mbi = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(hProcess, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result == 0:
            break
        base_val = mbi.BaseAddress if mbi.BaseAddress else 0
        regions.append(mbi)
        next_addr = base_val + mbi.RegionSize
        addr = next_addr
        if next_addr == 0 or next_addr > 0xFFFFFFFF:
            break

    committed = [r for r in regions if r.State == MEM_COMMIT]
    print(f'Total committed regions: {len(committed)}')

    # Scan for vtable candidates in non-executable data regions
    print('Scanning for vtable candidates...')
    vtable_candidates = []
    total_scanned = 0

    for region in committed:
        if region.Protect in (PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY):
            continue
        if region.Protect == PAGE_NOACCESS:
            continue
        if region.RegionSize < 40:
            continue

        base = region.BaseAddress if region.BaseAddress else 0
        size = region.RegionSize
        total_scanned += size

        chunk_size = min(size, 2 * 1024 * 1024)
        offset = 0
        while offset < size:
            to_read = min(chunk_size, size - offset)
            data = read_mem(base + offset, to_read)
            if not data or len(data) < 40:
                offset += to_read
                continue

            num_dwords = len(data) // 4
            i = 0
            while i < num_dwords:
                val = struct.unpack_from('<I', data, i * 4)[0]
                if is_code_ptr(val) and val != 0:
                    # Count consecutive code pointers
                    run = 1
                    while i + run < num_dwords and run < 100:
                        next_val = struct.unpack_from('<I', data, (i + run) * 4)[0]
                        if is_code_ptr(next_val) and next_val != 0:
                            run += 1
                        else:
                            break
                    if 10 <= run <= 80:
                        abs_addr = base + offset + i * 4
                        vtable_candidates.append((abs_addr, run, region.Protect))
                        i += run
                        continue
                i += 1

            offset += to_read

    print(f'Scanned {total_scanned // 1024 // 1024} MB')
    print(f'Found {len(vtable_candidates)} candidates (10-80 consecutive code pointers)')

    if not vtable_candidates:
        kernel32.CloseHandle(hProcess)
        return

    # Now filter: check if pointers point to function prologues
    print('\nFiltering by function prologue...')
    filtered = []
    for addr, count, prot in vtable_candidates:
        prologue_hits = 0
        # Check first 5 pointers for prologue patterns
        for j in range(min(5, count)):
            ptr = read_u32(addr + j * 4)
            if ptr:
                prologue_bytes = read_mem(ptr, 2)
                if prologue_bytes and prologue_bytes in PROLOGUES:
                    prologue_hits += 1
        if prologue_hits >= 3:
            filtered.append((addr, count, prot))

    print(f'After prologue filter: {len(filtered)} candidates')

    if filtered:
        filtered.sort(key=lambda x: x[1], reverse=True)
        print('\nTop 50 candidates:')
        for addr, count, prot in filtered[:50]:
            print(f'\n  0x{addr:08X}: {count} pointers (prot=0x{prot:02X})')
            for j in range(min(10, count)):
                ptr = read_u32(addr + j * 4)
                if ptr:
                    # Check if prologue
                    prologue_bytes = read_mem(ptr, 4)
                    prologue_hex = prologue_bytes.hex(' ') if prologue_bytes else '????'
                    print(f'    [{j:3d}] 0x{ptr:08X}  prologue: {prologue_hex}')

    kernel32.CloseHandle(hProcess)

if __name__ == '__main__':
    main()
