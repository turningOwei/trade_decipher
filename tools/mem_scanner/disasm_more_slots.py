#!/usr/bin/env python3
"""Quick disassembly of remaining vtable slots that use stride 0x340 pattern."""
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

# Additional vtable slots to check
TARGETS = [
    (0x00421AD0, "Slot 0x00 (entry point)"),
    (0x005A9950, "Slot 0x60 (called with count, 2)"),
    (0x004102C0, "Slot 0x68 (low address, possibly utility)"),
    (0x00591B30, "Slot 0xB4 (adjacent to 0xB0 and 0xB8)"),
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

    cs = Cs(CS_ARCH_X86, CS_MODE_32)

    for func_addr, label in TARGETS:
        print(f"\n{'='*80}")
        print(f"  {label} @ 0x{func_addr:08X}")
        print(f"{'='*80}")

        code = read_mem(func_addr, 512)
        if not code:
            print("  [FAILED to read]")
            continue

        insns = list(cs.disasm(code, func_addr))
        count = 0
        for insn in insns:
            extra = ""
            if insn.mnemonic in ('call', 'jmp'):
                extra = "  ; CALL/JMP"
            # Check for stride constants
            if '0x340' in insn.op_str:
                extra += '  ; stride 0x340 (832 bytes)'
            if '0x29' in insn.op_str:
                extra += '  ; stride 0x29 (41 bytes)'
            if '0x2d' in insn.op_str or '0x2D' in insn.op_str:
                extra += '  ; stride 0x2D (45 bytes)'
            # Check for known function calls
            if '0x41c29' in insn.op_str.lower() or '0x41b49' in insn.op_str.lower():
                extra += '  ; CANDLE CONVERSION!'

            print(f"    {insn.address:08X}: {insn.mnemonic:<10s} {insn.op_str:<35s}{extra}")
            count += 1
            if insn.mnemonic == 'ret' and count > 5:
                break
            if count > 50:
                print("    ... (truncated)")
                break

    kernel32.CloseHandle(hProcess)

if __name__ == '__main__':
    main()
