#!/usr/bin/env python3
"""Dump the complete vtable from process memory and cross-reference with decompiled functions."""
import struct
import ctypes
import ctypes.wintypes as wt

kernel32 = ctypes.windll.kernel32
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ('dwSize', wt.DWORD), ('cntUsage', wt.DWORD),
        ('th32ProcessID', wt.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
        ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
        ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long),
        ('dwFlags', wt.DWORD), ('sz_exeFile', ctypes.c_char * 260),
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

def main():
    pid = find_process('isky.exe')
    if not pid:
        print('isky.exe not running')
        return

    hProcess = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)

    def read_mem(addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(hProcess, addr, buf, size, ctypes.byref(n_read)) == 0:
            return None
        return buf.raw[:n_read.value]

    # Read vtable at 0x00A0D328 - 64 slots * 4 bytes = 256 bytes
    vtable_data = read_mem(0x00A0D328, 256)
    if not vtable_data:
        print('Failed to read vtable')
        return

    slots = struct.unpack('<64I', vtable_data)

    print("Complete VTable at 0x00A0D328 (64 slots):")
    print("="*60)
    for i, addr in enumerate(slots):
        offset = i * 4
        in_code = 0x00400000 <= addr <= 0x009FFFFF
        is_int3 = addr == 0xCCCCCCCC or addr == 0
        flag = "CODE" if in_code else ("INT3" if is_int3 else "DATA")
        print(f"  [{i:3d}] +0x{offset:03X}: 0x{addr:08X} ({flag})")

    kernel32.CloseHandle(hProcess)

if __name__ == '__main__':
    main()
