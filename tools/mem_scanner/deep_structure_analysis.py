#!/usr/bin/env python3
"""
深入分析原始蜡烛记录结构和转换逻辑
"""
import struct
import ctypes
import ctypes.wintypes as wt
import datetime

kernel32 = ctypes.windll.kernel32
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

STEP_INCREMENT = 95443718  # 0x05B05B06

def find_pid(name):
    TH32CS_SNAPPROCESS = 0x00000002
    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ('dwSize', wt.DWORD), ('cntUsage', wt.DWORD),
            ('th32ProcessID', wt.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
            ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
            ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long),
            ('dwFlags', wt.DWORD), ('sz_exeFile', ctypes.c_char * 260),
        ]
    hSnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    pe = PROCESSENTRY32()
    pe.dwSize = ctypes.sizeof(pe)
    kernel32.Process32First(hSnap, ctypes.byref(pe))
    while True:
        try:
            exe = pe.sz_exeFile.decode('gbk', errors='ignore').strip()
            if name.lower() in exe.lower():
                kernel32.CloseHandle(hSnap)
                return pe.th32ProcessID
        except:
            pass
        if kernel32.Process32Next(hSnap, ctypes.byref(pe)) == 0:
            break
    kernel32.CloseHandle(hSnap)
    return None

def excel_date_to_datetime(excel_date):
    if excel_date < 60:
        base = datetime.datetime(1899, 12, 31)
    else:
        base = datetime.datetime(1899, 12, 30)
    days = int(excel_date)
    frac = excel_date - days
    dt = base + datetime.timedelta(days=days)
    seconds = int(frac * 86400)
    return dt + datetime.timedelta(seconds=seconds)

def main():
    print("="*60)
    print("Deep Structure Analysis")
    print("="*60)

    pid = find_pid('isky.exe')
    if not pid:
        print('isky.exe not running')
        return

    hProc = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)

    def read_mem(addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(hProc, addr, buf, size, ctypes.byref(n_read)) == 0:
            return None
        return buf.raw[:n_read.value]

    # Known addresses from previous analysis
    # Raw records: around 0x084C8020 (stock 4 has 59 records)
    # Processed records: 0x0621BFD0

    print("\n=== Raw Record Deep Analysis ===")

    # Read stock 4 region (most records)
    raw_base = 0x084C8020
    print(f"Reading raw region at 0x{raw_base:08X}")

    raw_chunk = read_mem(raw_base, 3000)
    if raw_chunk:
        # Find AC/AD markers
        ac_positions = []
        ad_positions = []

        for i in range(0, len(raw_chunk) - 4):
            if raw_chunk[i:i+4] == b'\xac\x7b\xe6\x40':
                ac_positions.append(i)
            elif raw_chunk[i:i+4] == b'\xad\x7b\xe6\x40':
                ad_positions.append(i)

        print(f"Found {len(ac_positions)} AC markers, {len(ad_positions)} AD markers")

        # Analyze first few records
        all_positions = sorted(ac_positions + ad_positions)[:10]

        for pos in all_positions:
            print(f"\n--- Record at offset {pos} ---")
            # Read full 45-byte record (counter starts 4 bytes before marker)
            rec_start = pos - 4
            if rec_start < 0:
                rec_start = 0

            rec_bytes = raw_chunk[rec_start:rec_start+50]
            print(f"Raw bytes: {rec_bytes[:45].hex()}")

            # Parse 45-byte structure
            counter = struct.unpack_from('<I', rec_bytes, 0)[0]
            step = round(counter / STEP_INCREMENT)

            marker = rec_bytes[4]
            marker_name = 'AC' if marker == 0xAC else 'AD' if marker == 0xAD else f'{marker:02X}'

            # OHLCV at offsets 8-28 (float32)
            open_p = struct.unpack_from('<f', rec_bytes, 8)[0]
            high = struct.unpack_from('<f', rec_bytes, 12)[0]
            low = struct.unpack_from('<f', rec_bytes, 16)[0]
            close = struct.unpack_from('<f', rec_bytes, 20)[0]
            volume = struct.unpack_from('<f', rec_bytes, 24)[0]
            turnover = struct.unpack_from('<f', rec_bytes, 28)[0]

            # Additional fields
            f6 = struct.unpack_from('<f', rec_bytes, 32)[0]
            f7 = struct.unpack_from('<f', rec_bytes, 36)[0]
            trailer = struct.unpack_from('<I', rec_bytes, 40)[0]

            print(f"  Counter: 0x{counter:08X} = {counter} (step {step})")
            print(f"  Marker: 0x{marker:02X} ({marker_name})")
            print(f"  OHLC: O={open_p:.2f} H={high:.2f} L={low:.2f} C={close:.2f}")
            print(f"  Volume: {volume:.0f}, Turnover: {turnover:.0f}")
            print(f"  Extra: f6={f6:.2f}, f7={f7:.2f}, trailer=0x{trailer:08X}")

            # Time mapping
            if step < 120:
                mins = 570 + step
            else:
                mins = 780 + (step - 120)
            print(f"  Time: {mins//60:02d}:{mins%60:02d}")

    print("\n=== Processed Record Deep Analysis ===")

    proc_base = 0x0621BFD0
    print(f"Reading processed region at 0x{proc_base:08X}")

    proc_chunk = read_mem(proc_base, 500)
    if proc_chunk:
        # Parse 5 consecutive 41-byte records
        for i in range(5):
            offset = i * 41
            rec_bytes = proc_chunk[offset:offset+41]

            print(f"\n--- Processed Record {i} ---")
            print(f"Raw bytes: {rec_bytes.hex()}")

            excel_dt = struct.unpack_from('<d', rec_bytes, 0)[0]
            dt = excel_date_to_datetime(excel_dt)

            f0 = struct.unpack_from('<f', rec_bytes, 8)[0]
            f1 = struct.unpack_from('<f', rec_bytes, 12)[0]
            f2 = struct.unpack_from('<f', rec_bytes, 16)[0]
            f3 = struct.unpack_from('<f', rec_bytes, 20)[0]
            f4 = struct.unpack_from('<f', rec_bytes, 24)[0]
            f5 = struct.unpack_from('<f', rec_bytes, 28)[0]
            f6 = struct.unpack_from('<f', rec_bytes, 32)[0]
            status = rec_bytes[40]

            print(f"  Excel date: {excel_dt:.6f} -> {dt}")
            print(f"  Fields: f0={f0:.2f} f1={f1:.2f} f2={f2:.2f} f3={f3:.2f}")
            print(f"          f4={f4:.2f} f5={f5:.2f} f6={f6:.2f}")
            print(f"  Status byte: 0x{status:02X}")

    print("\n=== Field Mapping Analysis ===")
    print("From previous analysis, processed record field mapping:")
    print("  +0x00: double Excel datetime")
    print("  +0x08: float open")
    print("  +0x0C: float high")
    print("  +0x10: float low")
    print("  +0x14: float close")
    print("  +0x18: float field5 (swapped)")
    print("  +0x1C: float field6")
    print("  +0x20: float field4 (swapped)")
    print("  +0x24: float extra")
    print("  +0x28: byte  status")

    print("\n=== Comparing Raw vs Processed ===")
    # Read both at same index and compare
    if raw_chunk and proc_chunk:
        # First raw AD record (step 0)
        # First processed record (09:34:59)
        print("\nComparing first records:")
        print("  Raw:     step 0 (09:30) - values depend on specific stock")
        print("  Processed: 09:34:59 - likely aggregated from raw")

    kernel32.CloseHandle(hProc)

    print("\n" + "="*60)
    print("Analysis Complete!")
    print("="*60)

if __name__ == '__main__':
    main()