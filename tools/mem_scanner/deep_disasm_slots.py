#!/usr/bin/env python3
"""Deep disassembly of slot 0xB8 (0x005A9EB0) and slot 0xB0 (0x00591DF0)"""
import struct
import ctypes
import ctypes.wintypes as wt
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

kernel32 = ctypes.windll.kernel32
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000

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

    def read_u32(addr):
        data = read_mem(addr, 4)
        return struct.unpack('<I', data)[0] if data else None

    def read_string(addr):
        """Read null-terminated string"""
        data = read_mem(addr, 256)
        if data:
            try:
                return data.split(b'\x00')[0].decode('ascii', errors='replace')
            except:
                return ''
        return ''

    cs = Cs(CS_ARCH_X86, CS_MODE_32)

    # Deep disassembly of specific functions
    targets = [
        (0x005A9EB0, "Slot 0xB8 (candle data writer?)"),
        (0x00591DF0, "Slot 0xB0 (candle data loader?)"),
        (0x005A9EA0, "Slot 0xB4 (trampoline/ret)"),
        (0x00421AD0, "Slot 0x00 (entry point)"),
        (0x00421B80, "Slot 0x60"),
        (0x004228B0, "Slot 0x80"),
    ]

    for func_addr, label in targets:
        print(f"\n{'='*80}")
        print(f"  {label} @ 0x{func_addr:08X}")
        print(f"{'='*80}")

        # Read larger chunk
        code = read_mem(func_addr, 512)
        if not code:
            print("  [FAILED to read]")
            continue

        insns = list(cs.disasm(code, func_addr))
        for insn in insns:
            op_str = insn.op_str
            extra = ""

            # Resolve direct memory addresses to strings if they're in the data region
            if insn.mnemonic in ('push', 'mov', 'lea', 'cmp', 'call'):
                # Look for absolute addresses in operands
                for token in ['0x9e7', '0xa0d', '0xb63', '0xc90', '0xa0a', '0xa0b']:
                    if token in op_str.lower():
                        # Extract the address
                        try:
                            parts = op_str.lower().split(token)
                            if parts:
                                # Try to find full hex number
                                start = op_str.lower().find(token)
                                if start >= 0:
                                    end = start
                                    while end < len(op_str) and op_str[end] in '0123456789abcdefx':
                                        end += 1
                                    hex_str = op_str[start:end]
                                    addr_val = int(hex_str, 16)
                                    if 0x00A0D000 <= addr_val <= 0x00A0FFFF:
                                        s = read_string(addr_val)
                                        if s and len(s) > 1:
                                            extra = f'  ; str: "{s[:50]}"'
                        except:
                            pass

            # Highlight known function calls
            if insn.mnemonic == 'call' and '0x' in op_str:
                extra = '  ; CALL'
            elif insn.mnemonic in ('jmp', 'jnz', 'jz', 'je', 'jne', 'jl', 'jle', 'jg', 'jge', 'ja', 'jae', 'jb', 'jbe'):
                extra = ''

            print(f"    {insn.address:08X}: {insn.mnemonic:<10s} {op_str:<35s}{extra}")

            # Stop at ret or too many instructions
            if insn.mnemonic == 'ret' and insn.address > func_addr + 50:
                break

        print(f"\n  Total instructions shown: {min(len(insns), 80)}")

    kernel32.CloseHandle(hProcess)

if __name__ == '__main__':
    main()
