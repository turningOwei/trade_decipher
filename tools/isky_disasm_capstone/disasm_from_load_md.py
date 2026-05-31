#!/usr/bin/env python3
"""
反汇编 load.md 中标注的关键函数。

从 running isky.exe 的内存中读取（因为 isky_unpacked.exe 的 ImageBase=0x400000，
但 isky.exe 运行时可能有不同的基址）。

关键地址（从 load.md）：
- 文件加载函数: VA 0x004fd128
- SSE 数据处理: VA 0x005e7620

isky.exe ImageBase 应该是 0x400000（从之前的内存扫描确认）
所以 RVA = VA - 0x400000
"""
import ctypes
import ctypes.wintypes
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
CloseHandle = ctypes.windll.kernel32.CloseHandle
CreateToolhelp32Snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot
Process32First = ctypes.windll.kernel32.Process32First
Process32Next = ctypes.windll.kernel32.Process32Next

PROCESS_ALL_ACCESS = 0x1F0FFF
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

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

def disasm_mem(hProcess, va, max_bytes=2000):
    """Disassemble from memory at given VA."""
    code = read_mem(hProcess, va, max_bytes)
    if not code:
        print(f"  READ FAILED at VA 0x{va:08X}")
        return

    print(f"\n{'='*80}")
    print(f"Function at VA 0x{va:08X}")
    print(f"{'='*80}")

    for insn in md.disasm(code, va):
        if insn.mnemonic in ('ret', 'retn'):
            print(f"  0x{insn.address:08X}: {insn.mnemonic} {insn.op_str}  <<< RETURN")
            # Show a few more instructions after return (might be another function)
            continue

        # Highlight SSE/XMM instructions
        is_sse = insn.mnemonic.startswith('movd') or insn.mnemonic.startswith('movups') or \
                 insn.mnemonic.startswith('punpck') or insn.mnemonic.startswith('mulss') or \
                 insn.mnemonic.startswith('cvtsi') or insn.mnemonic.startswith('addss') or \
                 insn.mnemonic.startswith('movss') or 'xmm' in insn.op_str.lower()

        # Highlight global variable access
        global_access = ''
        for addr, name in [
            (0x04f48f0f, 'file_handle'),
            (0x04f30000, 'data_region'),
        ]:
            if addr <= insn.address <= addr + 0x100000 or \
               (hasattr(insn, 'operands') and any(
                   op.type == 2 and op.mem.disp == addr
                   for op in insn.operands if op.type == 2)):
                global_access = f'  <<< {name}'
                break

        if insn.mnemonic in ('call', 'jmp', 'je', 'jne', 'jg', 'jl', 'ret', 'retn') or \
           is_sse or global_access:
            prefix = "  [SSE]" if is_sse else "       "
            print(f"  0x{insn.address:08X}: {insn.mnemonic:<10} {insn.op_str:<35}{prefix}{global_access}")

def main():
    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe not running!")
        return

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        return

    print("isky.exe PID:", pid)

    # From load.md:
    # File loader: VA 0x004fd128
    # SSE processor: VA 0x005e7620

    # Try these addresses from memory
    disasm_mem(hProcess, 0x004fd128, max_bytes=2000)
    disasm_mem(hProcess, 0x005e7620, max_bytes=3000)

    # Also try to find the same functions in the unpacked binary
    # (RVA should be the same since ImageBase = 0x400000)
    print(f"\n\n{'='*80}")
    print("Comparing with isky_unpacked.exe")
    print(f"{'='*80}")

    with open("f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe", "rb") as f:
        unpacked = f.read()

    # File loader at RVA 0xfd128
    rva = 0xfd128
    code = unpacked[rva:rva+2000]
    print(f"\nUnpacked at RVA 0x{rva:06X}:")
    for insn in md.disasm(code, 0x400000 + rva):
        if insn.mnemonic in ('call', 'ret', 'retn'):
            print(f"  0x{insn.address:08X}: {insn.mnemonic} {insn.op_str}")
        if insn.mnemonic in ('ret', 'retn'):
            break

    # SSE processor at RVA 0x1e7620
    rva = 0x1e7620
    code = unpacked[rva:rva+3000]
    print(f"\nUnpacked at RVA 0x{rva:06X}:")
    sse_count = 0
    for insn in md.disasm(code, 0x400000 + rva):
        is_sse = 'xmm' in insn.op_str.lower() or insn.mnemonic.startswith(('movd', 'movss', 'punpck', 'mulss', 'cvtsi', 'addss'))
        if insn.mnemonic in ('call', 'ret', 'retn') or is_sse:
            if is_sse:
                sse_count += 1
                if sse_count <= 50:
                    print(f"  0x{insn.address:08X}: {insn.mnemonic:<10} {insn.op_str:<35}")
        if insn.mnemonic in ('ret', 'retn') and sse_count > 5:
            print(f"  0x{insn.address:08X}: {insn.mnemonic} {insn.op_str}  <<< RETURN")
            break

    CloseHandle(hProcess)

if __name__ == '__main__':
    main()
