#!/usr/bin/env python3
"""
Dump critical MIN.DY2 parser functions from running isky.exe memory,
then compare with isky_unpacked.exe to find differences.

Functions to dump (from source analysis):
- 0x409CE1: File loader
- 0x409D30: File read loop
- 0x409E66: MIN.DY2 parser (header + field index)
- 0x4058AD: Main processing loop
- 0x4060CF: Record parser (type-6 path)
- 0x406FB2: File read function
- 0x408E3C: MIN handler (bit-stream decompression)
- 0x40A4EE: Magic check (byte-swap detection)
"""
import ctypes
import ctypes.wintypes
import struct
import os

# Windows API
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
    TH32CS_SNAPPROCESS = 0x00000002
    hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if hSnap == ctypes.c_void_p(-1).value:
        return 0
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
    if ret and bytes_read.value == size:
        return buf.raw
    return None

def find_func_end(code, max_search=20000):
    """Find function end by scanning for RET (0xC3) or RETN (0xC2 xx xx).
    Simple heuristic: scan for 0xC3 byte that's aligned."""
    for i in range(1, min(max_search, len(code))):
        if code[i] == 0xC3:
            # Check it's likely a real RET (not part of another instruction)
            # Look at the bytes before - if there's a CALL or JMP nearby, this is probably a return
            return i + 1
        elif code[i] == 0xC2:
            return i + 3  # RETN with 2-byte operand
    return min(max_search, len(code))

# Function ranges to dump (start, estimated_size)
FUNCTIONS = {
    "file_loader_0x409CE1":    (0x409CE1, 0x200),
    "file_read_loop_0x409D30": (0x409D30, 0x200),
    "parser_0x409E66":         (0x409E66, 0x800),
    "magic_check_0x40A4EE":    (0x40A4EE, 0x100),
    "main_loop_0x4058AD":      (0x4058AD, 0x800),
    "record_parser_0x4060CF":  (0x4060CF, 0x200),
    "file_read_0x406FB2":      (0x406FB2, 0x100),
    "min_handler_0x408E3C":    (0x408E3C, 0x800),
}

def main():
    print("=" * 60)
    print("Dump functions from isky.exe memory + compare with unpacked")
    print("=" * 60)

    unpacked_path = "f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe"
    base_addr = 0x400000

    # Read from unpacked file
    with open(unpacked_path, "rb") as f:
        unpacked_data = f.read()
    print(f"Unpacked file size: {len(unpacked_data)} bytes\n")

    # Get PID
    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe not running!")
        return
    print(f"isky.exe PID: {pid}\n")

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print("OpenProcess failed!")
        return

    os.makedirs("f:/code/trade_decipher/tools/isky_disasm_capstone/func_dump", exist_ok=True)

    diff_count = 0
    for name, (rva, est_size) in FUNCTIONS.items():
        addr = base_addr + rva

        # Read from memory
        mem_code = read_mem(hProcess, addr, est_size)
        if not mem_code:
            print(f"  {name}: FAILED to read from memory at 0x{addr:08X}")
            continue

        # Read from unpacked file
        file_offset = rva
        file_code = unpacked_data[file_offset:file_offset + est_size]

        # Compare
        if mem_code == file_code:
            print(f"  {name}: MATCH (0x{addr:08X}, {est_size} bytes)")
        else:
            diff_count += 1
            print(f"  {name}: DIFFER at 0x{addr:08X}!")

            # Find first difference
            for i in range(min(len(mem_code), len(file_code))):
                if mem_code[i] != file_code[i]:
                    first_diff = i
                    break
            print(f"    First diff at offset +{first_diff} (0x{first_diff:04X})")

            # Show context around first diff
            start = max(0, first_diff - 8)
            end = min(len(mem_code), first_diff + 16)
            print(f"    Memory: {mem_code[start:end].hex(' ')}")
            print(f"    File:   {file_code[start:end].hex(' ')}")

            # Save both versions
            with open(f"f:/code/trade_decipher/tools/isky_disasm_capstone/func_dump/{name}_mem.bin", "wb") as f:
                f.write(mem_code)
            with open(f"f:/code/trade_decipher/tools/isky_disasm_capstone/func_dump/{name}_file.bin", "wb") as f:
                f.write(file_code)

    CloseHandle(hProcess)

    if diff_count == 0:
        print(f"\nAll {len(FUNCTIONS)} functions MATCH between memory and unpacked file.")
        print("The binary code is identical - the difference is in runtime data/state, not code.")
    else:
        print(f"\n{diff_count}/{len(FUNCTIONS)} functions differ between memory and unpacked file.")

if __name__ == '__main__':
    main()
