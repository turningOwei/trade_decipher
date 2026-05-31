#!/usr/bin/env python3
"""
Examine the raw hex data from the memory scan to find time encoding.

We already know the 41-byte record structure:
  +0:  magic float32 (7.202597)
  +4:  Open  float32
  +8:  High  float32
  +12: Low   float32
  +16: Close float32
  +20: field5 float32
  +24: field6 float32
  +28: field7 float32
  +32: zero (4 bytes)
  +36: trailer (4 bytes) + byte40 (1 byte) = 5 bytes

The time MUST be somewhere in these 41 bytes or in the surrounding context.
"""
import ctypes
import ctypes.wintypes
import struct

OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
VirtualQueryEx = ctypes.windll.kernel32.VirtualQueryEx
CloseHandle = ctypes.windll.kernel32.CloseHandle
CreateToolhelp32Snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot
Process32First = ctypes.windll.kernel32.Process32First
Process32Next = ctypes.windll.kernel32.Process32Next

PROCESS_ALL_ACCESS = 0x1F0FFF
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

def main():
    print("=" * 80)
    print("Extract COMPLETE 41-byte records with hex dump from isky.exe memory")
    print("=" * 80)

    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe not running!")
        return
    print(f"PID: {pid}\n")

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print("OpenProcess failed!")
        return

    # Known block addresses from previous scan
    # Block 2: 59 records at 0x0BE2E024-0x0BE2E96E
    # Let's re-scan to get all records and dump full hex

    ac_anchor = b'\xac\x7b\xe6\x40'
    ad_anchor = b'\xad\x7b\xe6\x40'

    all_records = []
    addr = 0x10000

    print("Scanning memory for anchor patterns...")
    region_count = 0

    while addr < 0x80000000:
        mbi = MEMORY_BASIC_INFORMATION()
        ret = VirtualQueryEx(hProcess, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if ret == 0:
            break

        if mbi.State == MEM_COMMIT:
            region_size = mbi.RegionSize
            if 0 < region_size < 0x2000000:
                chunk_size = min(region_size, 0x200000)
                data = read_mem(hProcess, mbi.BaseAddress, chunk_size)
                if data:
                    region_count += 1
                    for anchor_type, anchor in [('ac', ac_anchor), ('ad', ad_anchor)]:
                        search_start = 0
                        while True:
                            idx = data.find(anchor, search_start)
                            if idx == -1:
                                break
                            abs_addr = mbi.BaseAddress + idx
                            if idx + 41 <= len(data):
                                rec = data[idx:idx + 41]
                                magic = struct.unpack_from('<f', rec, 0)[0]
                                if abs(magic - 7.202597) < 0.0001:
                                    f_open = struct.unpack_from('<f', rec, 4)[0]
                                    f_high = struct.unpack_from('<f', rec, 8)[0]
                                    f_low = struct.unpack_from('<f', rec, 12)[0]
                                    f_close = struct.unpack_from('<f', rec, 16)[0]
                                    if (0.01 < f_open < 999999 and 0.01 < f_high < 999999
                                        and 0.01 < f_low < 999999 and 0.01 < f_close < 999999
                                        and f_low - 0.1 <= f_high + 0.1):

                                        # Capture 128 bytes of context before and after
                                        ctx_start = max(0, idx - 128)
                                        ctx_end = min(len(data), idx + 41 + 128)
                                        context = data[ctx_start:ctx_end]

                                        all_records.append({
                                            'addr': abs_addr,
                                            'type': anchor_type,
                                            'rec': rec,
                                            'context': context,
                                            'ctx_off': idx - ctx_start,
                                        })
                            search_start = idx + 1

        next_addr = mbi.BaseAddress + mbi.RegionSize if mbi.RegionSize > 0 else addr + 0x1000
        if next_addr <= addr:
            break
        addr = next_addr

        if region_count % 200 == 0 and region_count > 0:
            print(f"  Scanned {region_count} regions, found {len(all_records)} records...")

    CloseHandle(hProcess)

    # Deduplicate
    seen = set()
    unique = []
    for r in all_records:
        if r['addr'] not in seen:
            seen.add(r['addr'])
            unique.append(r)
    all_records = unique
    all_records.sort(key=lambda r: r['addr'])

    print(f"\nFound {len(all_records)} unique records\n")

    # Group by contiguous blocks
    blocks = []
    if all_records:
        current = [all_records[0]]
        for i in range(1, len(all_records)):
            if all_records[i]['addr'] - all_records[i-1]['addr'] == 41:
                current.append(all_records[i])
            else:
                if len(current) >= 2:
                    blocks.append(current)
                current = [all_records[i]]
        if len(current) >= 2:
            blocks.append(current)

    print(f"Contiguous blocks: {len(blocks)}\n")

    # For each block, dump ALL records with full hex
    for bi, block in enumerate(blocks):
        print(f"{'='*80}")
        print(f"BLOCK {bi}: {len(block)} records")
        print(f"Address range: 0x{block[0]['addr']:08X} - 0x{block[-1]['addr']:08X}")
        print(f"{'='*80}")

        for ri, r in enumerate(block):
            rec = r['rec']
            ctx = r['context']
            ctx_off = r['ctx_off']

            # Parse known fields
            magic = struct.unpack_from('<f', rec, 0)[0]
            f_open = struct.unpack_from('<f', rec, 4)[0]
            f_high = struct.unpack_from('<f', rec, 8)[0]
            f_low = struct.unpack_from('<f', rec, 12)[0]
            f_close = struct.unpack_from('<f', rec, 16)[0]
            f_f5 = struct.unpack_from('<f', rec, 20)[0]
            f_f6 = struct.unpack_from('<f', rec, 24)[0]
            f_f7 = struct.unpack_from('<f', rec, 28)[0]
            f_zero = struct.unpack_from('<I', rec, 32)[0]
            f_t36 = struct.unpack_from('<I', rec, 36)[0]
            f_b40 = rec[40]

            print(f"\n  [{ri:3d}] {r['type']} @0x{r['addr']:08X}")
            print(f"       O={f_open:.2f}  H={f_high:.2f}  L={f_low:.2f}  C={f_close:.2f}")
            print(f"       F5={f_f5:.1f}  F6={f_f6:.1f}  F7={f_f7:.1f}")
            print(f"       Zero32={f_zero}  T36={f_t36}  B40={f_b40}")

            # Full 41-byte hex
            hex_str = rec.hex(' ')
            print(f"       FULL: {hex_str}")

            # Context hex (64 bytes before, 41 record, 64 bytes after)
            pre = ctx[max(0, ctx_off-64):ctx_off]
            post = ctx[ctx_off+41:ctx_off+41+64]

            if any(b != 0 for b in pre[-32:]):
                print(f"       PRE:  {pre[-32:].hex(' ')}")
            if any(b != 0 for b in post[:32]):
                print(f"       POST: {post[:32].hex(' ')}")

            # Try different time interpretations for trailer bytes
            # Maybe T36 (4 bytes at offset 36) encodes time
            t36_bytes = rec[36:40]
            t36_u32 = struct.unpack_from('<I', rec, 36)[0]
            t36_i32 = struct.unpack_from('<i', rec, 36)[0]

            # Try MMDD format
            if t36_u32 > 0 and t36_u32 < 0xFFFFFFFF:
                mm = (t36_u32 >> 8) & 0xFF
                dd = t36_u32 & 0xFF
                hh = (t36_u32 >> 16) & 0xFF
                mm2 = (t36_u32 >> 24) & 0xFF
                if 1 <= mm <= 12 and 1 <= dd <= 31:
                    print(f"       TIME? MMDD: {mm:02d}/{dd:02d}  HH={hh}  extra={mm2}")

            # Try B40 as something
            if f_b40 > 0:
                print(f"       B40 as int: {f_b40}")
                print(f"       B40 as time-like: {f_b40 // 60}:{f_b40 % 60}")

        print()

if __name__ == '__main__':
    main()
