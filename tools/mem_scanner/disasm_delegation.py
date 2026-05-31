#!/usr/bin/env python3
"""Trace delegation chain: slots 0x88 and 0xA8 call internal functions 0x5b34e0 and 0x5b2b00."""
import struct
import ctypes
import ctypes.wintypes as wt
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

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

# Functions to trace
TARGETS = [
    (0x005B34E0, "Called from slot 0x88 (FetchCandleRecords)"),
    (0x005B2B00, "Called from slot 0xA8 (LoadRawCandleData)"),
    (0x005B2200, "Called from slot 0xB8 pipeline (prepare/sync)"),
]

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

    def read_string(addr):
        data = read_mem(addr, 128)
        if data:
            try:
                return data.split(b'\x00')[0].decode('ascii', errors='replace')
            except:
                return ''
        return ''

    cs = Cs(CS_ARCH_X86, CS_MODE_32)

    for func_addr, label in TARGETS:
        print(f"\n{'='*80}")
        print(f"  {label} @ 0x{func_addr:08X}")
        print(f"{'='*80}")

        code = read_mem(func_addr, 1024)
        if not code:
            print("  [FAILED to read]")
            continue

        insns = list(cs.disasm(code, func_addr))
        count = 0
        for insn in insns:
            extra = ""
            if insn.mnemonic in ('call', 'jmp'):
                extra = "  ; CALL/JMP"

            # Check for string refs or interesting constants
            for part in insn.op_str.split(','):
                part = part.strip().rstrip(']')
                if '0x' in part:
                    try:
                        val_str = part.split('0x')[-1]
                        val = int(val_str, 16)
                        if 0x00A0D000 <= val <= 0x00A0FFFF:
                            s = read_string(val)
                            if len(s) > 2:
                                extra += f'  ; str: "{s[:50]}"'
                        elif 0x00B63000 <= val <= 0x00B64000:
                            extra += f'  ; global: 0x{val:08X}'
                        elif val == 0x340:
                            extra += '  ; stride 0x340 (832 bytes)'
                        elif val == 0x29:
                            extra += '  ; stride 0x29 (41 bytes)'
                        elif val == 0x2d:
                            extra += '  ; stride 0x2D (45 bytes)'
                    except:
                        pass

            print(f"    {insn.address:08X}: {insn.mnemonic:<10s} {insn.op_str:<35s}{extra}")
            count += 1
            if insn.mnemonic == 'ret' and count > 5:
                break
            if count > 80:
                print("    ... (truncated at 80 insns)")
                break

    kernel32.CloseHandle(hProcess)

if __name__ == '__main__':
    main()
