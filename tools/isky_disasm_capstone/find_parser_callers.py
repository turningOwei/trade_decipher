#!/usr/bin/env python3
"""
Find what calls the MIN.DY2 parser (0x409E66) in the running isky.exe.

Approach:
1. Search all executable memory regions for CALL/ JMP to 0x409E66 or nearby.
2. Also search for references to 0xC9EF50 (the buffer pointer set by parser).
3. Find the actual call chain from UI to parser.

Also search for references to:
- 0xC9EF50 (buffer pointer set by parser at 0xA3AC)
- 0xC9EF24 (record count set by parser at 0xA368)
- 0xC9EF28 (MIN flag set by parser at 0xA36D)

These will tell us what code READS the parser's output.
"""
import ctypes
import ctypes.wintypes
import struct
import os

OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
VirtualQueryEx = ctypes.windll.kernel32.VirtualQueryEx
CloseHandle = ctypes.windll.kernel32.CloseHandle
CreateToolhelp32Snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot
Process32First = ctypes.windll.kernel32.Process32First
Process32Next = ctypes.windll.kernel32.Process32Next

PROCESS_ALL_ACCESS = 0x1F0FFF
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_READWRITE = 0x04
PAGE_READONLY = 0x02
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
    if ret and bytes_read.value > 0:
        return buf.raw[:bytes_read.value]
    return None

def disasm_near(data, offset, context=16):
    """Show disassembly context around an offset."""
    lines = []
    pos = max(0, offset - context)
    end = min(len(data), offset + 16)
    while pos < end:
        marker = " <-- " if pos == offset else "     "
        b = data[pos]
        if b == 0xE8:  # CALL rel32
            if pos + 5 <= len(data):
                rel = struct.unpack_from('<i', data, pos + 1)[0]
                target = pos + 5 + rel
                lines.append(f"  0x{pos:04X}:{marker}{data[pos:pos+5].hex(' ')}  CALL 0x{target:08X}")
                pos += 5
                continue
        elif b == 0xE9:  # JMP rel32
            if pos + 5 <= len(data):
                rel = struct.unpack_from('<i', data, pos + 1)[0]
                target = pos + 5 + rel
                lines.append(f"  0x{pos:04X}:{marker}{data[pos:pos+5].hex(' ')}  JMP  0x{target:08X}")
                pos += 5
                continue
        elif b == 0xC3:
            lines.append(f"  0x{pos:04X}:{marker}C3       RET")
            pos += 1
            continue
        elif b == 0xC2:
            if pos + 3 <= len(data):
                arg = struct.unpack_from('<H', data, pos + 1)[0]
                lines.append(f"  0x{pos:04X}:{marker}{data[pos:pos+3].hex(' ')}  RETN {arg}")
                pos += 3
                continue
        elif b == 0x68:  # PUSH imm32
            if pos + 5 <= len(data):
                val = struct.unpack_from('<I', data, pos + 1)[0]
                lines.append(f"  0x{pos:04X}:{marker}{data[pos:pos+5].hex(' ')}  PUSH 0x{val:08X}")
                pos += 5
                continue
        elif b == 0xC7 and pos + 1 < len(data) and data[pos+1] == 0x05:  # MOV [addr], imm32
            if pos + 10 <= len(data):
                addr_val = struct.unpack_from('<I', data, pos + 2)[0]
                imm_val = struct.unpack_from('<I', data, pos + 6)[0]
                lines.append(f"  0x{pos:04X}:{marker}{data[pos:pos+10].hex(' ')}  MOV [0x{addr_val:08X}], 0x{imm_val:08X}")
                pos += 10
                continue
        lines.append(f"  0x{pos:04X}:{marker}{data[pos:pos+1].hex(' ')}")
        pos += 1
    return lines

def is_executable(protect):
    return protect in (PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE)

def main():
    print("=" * 70)
    print("Find callers of MIN.DY2 parser and global variable references")
    print("=" * 70)

    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe not running!")
        return
    print(f"PID: {pid}\n")

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print("OpenProcess failed!")
        return

    base_addr = 0x400000

    # Targets to search for:
    # 1. CALL to 0x409E66 (parser)
    # 2. CALL to 0x409CE1 (file loader)
    # 3. References to 0xC9EF50 (buffer pointer)
    # 4. References to 0xC9EF24 (record count)
    # 5. References to 0xC9EF28 (MIN flag)

    targets = {
        "CALL parser 0x409E66": {
            "pattern": None,  # Will search for CALL rel32 targeting this
            "target_rva": 0x409E66,
            "type": "call",
        },
        "CALL file_loader 0x409CE1": {
            "target_rva": 0x409CE1,
            "type": "call",
        },
        "REF 0xC9EF50 (buffer)": {
            "target_addr": 0xC9EF50,
            "type": "ref",
        },
        "REF 0xC9EF24 (rec_count)": {
            "target_addr": 0xC9EF24,
            "type": "ref",
        },
        "REF 0xC9EF28 (min_flag)": {
            "target_addr": 0xC9EF28,
            "type": "ref",
        },
        "REF 0xC9EBF8 (record_buf)": {
            "target_addr": 0xC9EBF8,
            "type": "ref",
        },
    }

    results = {name: [] for name in targets}

    print("Scanning executable memory regions for references...\n")
    addr = 0x10000
    region_count = 0

    while addr < 0x80000000:
        mbi = MEMORY_BASIC_INFORMATION()
        ret = VirtualQueryEx(hProcess, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if ret == 0:
            break

        if mbi.State == MEM_COMMIT and is_executable(mbi.Protect):
            region_size = mbi.RegionSize
            if 0 < region_size < 0x2000000:
                chunk_size = min(region_size, 0x100000)  # 1MB chunks
                data = read_mem(hProcess, mbi.BaseAddress, chunk_size)
                if data:
                    region_count += 1
                    region_base = mbi.BaseAddress

                    # Search for CALL rel32 (E8) targeting specific RVAs
                    for name, info in targets.items():
                        if info["type"] == "call":
                            target_addr = base_addr + info["target_rva"]
                            target_bytes = struct.pack('<I', target_addr)
                            # Search for E8 xx xx xx xx where xx xx xx xx = target - (current + 5)
                            # We need to scan for E8 and check if the relative offset points to target
                            pos = 0
                            while True:
                                idx = data.find(b'\xe8', pos)
                                if idx == -1 or idx + 5 > len(data):
                                    break
                                rel = struct.unpack_from('<i', data, idx + 1)[0]
                                call_target = region_base + idx + 5 + rel
                                if call_target == target_addr:
                                    abs_addr = region_base + idx
                                    results[name].append(abs_addr)
                                    if len(results[name]) < 5:
                                        # Show context
                                        ctx_start = max(0, idx - 20)
                                        ctx_end = min(len(data), idx + 30)
                                        ctx_data = data[ctx_start:ctx_end]
                                        lines = disasm_near(ctx_data, idx - ctx_start, context=20)
                                        print(f"  {name} @ 0x{abs_addr:08X}:")
                                        for line in lines:
                                            if '<--' in line:
                                                print(f"    {line}")
                                pos = idx + 1

                        elif info["type"] == "ref":
                            target_addr = info["target_addr"]
                            target_bytes = struct.pack('<I', target_addr)
                            pos = 0
                            while True:
                                idx = data.find(target_bytes, pos)
                                if idx == -1:
                                    break
                                abs_addr = region_base + idx
                                results[name].append(abs_addr)
                                if len(results[name]) <= 3:
                                    ctx_start = max(0, idx - 20)
                                    ctx_end = min(len(data), idx + 20)
                                    ctx_data = data[ctx_start:ctx_end]
                                    lines = disasm_near(ctx_data, idx - ctx_start, context=20)
                                    print(f"  {name} @ 0x{abs_addr:08X}:")
                                    for line in lines:
                                        if '<--' in line:
                                            print(f"    {line}")
                                pos = idx + 4

        next_addr = mbi.BaseAddress + mbi.RegionSize if mbi.RegionSize > 0 else addr + 0x1000
        if next_addr <= addr:
            break
        addr = next_addr

        if region_count % 100 == 0 and region_count > 0:
            print(f"  Scanned {region_count} regions...")

    CloseHandle(hProcess)

    print(f"\n{'=' * 70}")
    print("Summary:")
    print(f"{'=' * 70}")
    for name, addrs in results.items():
        print(f"  {name}: {len(addrs)} references")
        if addrs:
            for a in addrs[:5]:
                print(f"    0x{a:08X}")
            if len(addrs) > 5:
                print(f"    ... and {len(addrs)-5} more")

if __name__ == '__main__':
    main()
