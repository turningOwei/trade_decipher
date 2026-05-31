#!/usr/bin/env python3
"""
验证数据转换流程：原始 AC/AD 数据 -> 处理后 Excel 日期格式
"""
import struct
import ctypes
import ctypes.wintypes as wt
import csv
import os
import datetime

kernel32 = ctypes.windll.kernel32
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000

STEP_INCREMENT = 95443718  # 0x05B05B06
TZ_OFFSET = 28800  # 8 hours in seconds
EXCEL_EPOCH = 25569.0  # days from 1899-12-30 to 1970-01-01
SECS_PER_DAY = 86400.0

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ('dwSize', wt.DWORD), ('cntUsage', wt.DWORD),
        ('th32ProcessID', wt.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
        ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
        ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long),
        ('dwFlags', wt.DWORD), ('sz_exeFile', ctypes.c_char * 260),
    ]

def find_pid(name):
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

def step_to_time(step):
    """中国A股交易时间映射"""
    if step < 120:
        mins = 570 + step  # 09:30 +
    else:
        mins = 780 + (step - 120)  # 13:00 +
    return f'{mins//60:02d}:{mins%60:02d}'

def counter_to_excel_date(counter, base_date_timestamp):
    """
    尝试将原始计数器转换为 Excel 日期
    base_date_timestamp: 当天的 Unix 时间戳（秒）
    """
    step = counter / STEP_INCREMENT
    # 计算秒数偏移
    seconds_offset = int(step * 60)  # 每步 = 1分钟
    total_seconds = base_date_timestamp + seconds_offset - TZ_OFFSET
    excel_date = total_seconds / SECS_PER_DAY + EXCEL_EPOCH
    return excel_date

def main():
    print("="*60)
    print("Data Transformation Verification")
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

    # Load processed candles from CSV
    processed_data = []
    with open('data/export/processed_analysis.csv', 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            processed_data.append({
                'datetime': datetime.datetime.strptime(row['datetime'], '%Y-%m-%d %H:%M:%S'),
                'excel_date': float(row['excel_date']),
                'open': float(row['open']),
                'close': float(row['close']),
                'addr': int(row['memory_addr'], 16),
            })

    # Load raw candles from CSV
    raw_data = []
    for i in range(1, 5):
        filepath = f'data/export/stock_{i}_analysis.csv'
        if os.path.exists(filepath):
            with open(filepath, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    raw_data.append({
                        'marker': row['marker'],
                        'step': int(row['step']),
                        'time': row['time'],
                        'counter': int(row['counter'], 16),
                        'open': float(row['open']),
                        'close': float(row['close']),
                        'addr': int(row['memory_addr'], 16),
                    })

    print(f"\nLoaded {len(raw_data)} raw records")
    print(f"Loaded {len(processed_data)} processed records")

    # Find overlapping time periods
    # Raw data: step 0-44 maps to 09:30-10:14 on some date
    # Processed data: has datetime

    # Find processed records in the 09:30-10:15 range for any date
    morning_records = [
        p for p in processed_data
        if p['datetime'].hour in (9, 10) and p['datetime'].minute <= 15
    ]

    print(f"\nMorning records (09:30-10:15): {len(morning_records)}")

    # Compare raw vs processed for price similarity
    print("\nPrice comparison (raw vs processed):")

    raw_prices = set(round(r['close']) for r in raw_data if r['close'] > 0)
    proc_prices = set(round(p['close']) for p in processed_data)

    overlap = raw_prices & proc_prices
    print(f"  Raw close prices: {sorted(raw_prices)}")
    print(f"  Overlapping prices: {sorted(overlap)}")

    # Check if raw data matches today's processed data
    today = datetime.datetime.now().date()
    today_processed = [p for p in processed_data if p['datetime'].date() == today]

    if today_processed:
        print(f"\nToday's processed records: {len(today_processed)}")
        print("  Latest 5:")
        for p in today_processed[-5:]:
            print(f"    {p['datetime']} O={p['open']:.0f} C={p['close']:.0f}")

    # Verify stride pattern in processed data
    print("\nVerifying stride pattern (0x29 = 41 bytes):")
    if len(processed_data) > 10:
        addr_diffs = []
        for i in range(1, min(20, len(processed_data))):
            diff = processed_data[i]['addr'] - processed_data[i-1]['addr']
            addr_diffs.append(diff)

        print(f"  Address differences: {addr_diffs[:10]}")
        avg_stride = sum(addr_diffs) / len(addr_diffs)
        print(f"  Average stride: {avg_stride:.1f} bytes (expected: 41)")

        if abs(avg_stride - 41) < 1:
            print("  [OK] Stride matches expected 41-byte format!")
        else:
            print(f"  [WARN] Stride differs from expected 41 bytes")

    # Verify Excel date encoding
    print("\nExcel date verification:")
    for p in processed_data[:5]:
        dt_from_excel = excel_date_to_datetime(p['excel_date'])
        diff_seconds = (dt_from_excel - p['datetime']).total_seconds()
        print(f"  Excel: {p['excel_date']:.6f}")
        print(f"    Parsed: {dt_from_excel}")
        print(f"    Stored: {p['datetime']}")
        print(f"    Diff: {diff_seconds:.1f} seconds")

    # Deep dive: read raw 45-byte record structure
    print("\n" + "="*60)
    print("Raw Record Structure Analysis")
    print("="*60)

    if raw_data:
        sample_addr = raw_data[0]['addr'] - 4  # counter is before marker
        print(f"\nReading raw record at 0x{sample_addr:08X}")

        raw_bytes = read_mem(sample_addr, 50)
        if raw_bytes:
            print(f"  Raw bytes (50): {raw_bytes[:50].hex()}")

            # Parse as 45-byte structure
            counter = struct.unpack_from('<I', raw_bytes, 0)[0]
            marker = raw_bytes[4]
            marker_bytes = raw_bytes[4:8]

            print(f"  Counter: 0x{counter:08X} ({counter}) -> step={counter/STEP_INCREMENT:.1f}")
            print(f"  Marker: 0x{marker:02X} ({'AC' if marker==0xAC else 'AD' if marker==0xAD else '?'})")
            print(f"  Marker bytes: {marker_bytes.hex()}")

            # OHLCV
            open_p = struct.unpack_from('<f', raw_bytes, 8)[0]
            high = struct.unpack_from('<f', raw_bytes, 12)[0]
            low = struct.unpack_from('<f', raw_bytes, 16)[0]
            close = struct.unpack_from('<f', raw_bytes, 20)[0]
            volume = struct.unpack_from('<f', raw_bytes, 24)[0]

            print(f"  Open: {open_p:.2f}")
            print(f"  High: {high:.2f}")
            print(f"  Low: {low:.2f}")
            print(f"  Close: {close:.2f}")
            print(f"  Volume: {volume:.0f}")

    # Deep dive: read processed 41-byte record structure
    print("\n" + "="*60)
    print("Processed Record Structure Analysis")
    print("="*60)

    if processed_data:
        sample_addr = processed_data[0]['addr']
        print(f"\nReading processed record at 0x{sample_addr:08X}")

        proc_bytes = read_mem(sample_addr, 50)
        if proc_bytes:
            print(f"  Raw bytes (50): {proc_bytes[:50].hex()}")

            # Parse as 41-byte structure
            excel_dt = struct.unpack_from('<d', proc_bytes, 0)[0]
            f0 = struct.unpack_from('<f', proc_bytes, 8)[0]  # open?
            f1 = struct.unpack_from('<f', proc_bytes, 12)[0]  # high?
            f2 = struct.unpack_from('<f', proc_bytes, 16)[0]  # low?
            f3 = struct.unpack_from('<f', proc_bytes, 20)[0]  # close?

            print(f"  Excel date: {excel_dt:.6f}")
            print(f"    -> datetime: {excel_date_to_datetime(excel_dt)}")
            print(f"  Field[0] (open?): {f0:.2f}")
            print(f"  Field[1] (high?): {f1:.2f}")
            print(f"  Field[2] (low?): {f2:.2f}")
            print(f"  Field[3] (close?): {f3:.2f}")

            # Check remaining bytes
            remaining = proc_bytes[24:41]
            print(f"  Remaining bytes (24-41): {remaining.hex()}")

    kernel32.CloseHandle(hProc)

    print("\n" + "="*60)
    print("Verification Complete!")
    print("="*60)

if __name__ == '__main__':
    main()