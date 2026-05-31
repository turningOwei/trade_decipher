#!/usr/bin/env python3
"""
Export candle data from isky.exe process memory.
Uses the vtable object structure discovered from memory analysis.

Known object fields:
  Object: *(DAT_00C90B34 + 0x33D0)
  +0xA48: data buffer pointer
  +0xA50: buffer record count
  +0x294: write position

Output record (41 bytes, 0x29 stride):
  +0x00: 8 bytes double — Excel datetime
  +0x08: 4 bytes float  — field0
  +0x0C: 4 bytes float  — field1
  +0x10: 4 bytes float  — field2
  +0x14: 4 bytes float  — field3
  +0x18: 4 bytes float  — field5
  +0x1C: 4 bytes float  — field6
  +0x20: 4 bytes float  — field4
  +0x24: 4 bytes float  — extra
  +0x28: 1 byte         — status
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
    pe = PROCESSENTRY32(); pe.dwSize = ctypes.sizeof(pe)
    kernel32.Process32First(hSnap, ctypes.byref(pe))
    while True:
        try:
            exe = pe.sz_exeFile.decode('gbk', errors='ignore').strip()
            if name.lower() in exe.lower():
                kernel32.CloseHandle(hSnap); return pe.th32ProcessID
        except: pass
        if kernel32.Process32Next(hSnap, ctypes.byref(pe)) == 0: break
    kernel32.CloseHandle(hSnap)
    return None

def excel_date_to_datetime(excel_date):
    """Convert Excel date number to Python datetime."""
    # Excel epoch: 1899-12-30, but with Windows bug for dates < 1900-03-01
    if excel_date < 60:
        base = datetime.datetime(1899, 12, 31)
    else:
        base = datetime.datetime(1899, 12, 30)
    days = int(excel_date)
    frac = excel_date - days
    dt = base + datetime.timedelta(days=days)
    seconds = int(frac * 86400)
    dt = dt + datetime.timedelta(seconds=seconds)
    return dt

def main():
    pid = find_pid('isky.exe')
    if not pid:
        pid = find_pid('isky_unpacked.exe')
    if not pid:
        print('isky.exe not running')
        return
    print(f'PID: {pid}')

    hProc = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)

    def read_mem(addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(hProc, addr, buf, size, ctypes.byref(n_read)) == 0:
            return None
        return buf.raw[:n_read.value]

    def read_u32(addr):
        data = read_mem(addr, 4)
        return struct.unpack('<I', data)[0] if data else None

    def read_float(addr):
        data = read_mem(addr, 4)
        return struct.unpack('<f', data)[0] if data else None

    def read_double(addr):
        data = read_mem(addr, 8)
        return struct.unpack('<d', data)[0] if data else None

    # === Step 1: Locate the candle processor object ===
    container = read_u32(0x00C90B34)
    print(f'DAT_00C90B34 = 0x{container:08X}')
    obj_addr = read_u32(container + 0x33D0)
    print(f'CandleProcessor object = 0x{obj_addr:08X}')

    if not obj_addr or obj_addr < 0x00100000:
        print('Invalid object address')
        return

    # === Step 2: Read object fields ===
    buf_count = read_u32(obj_addr + 0xA50)
    buf_ptr = read_u32(obj_addr + 0xA48)
    write_pos = read_u32(obj_addr + 0x294)
    field_292 = read_u32(obj_addr + 0x292)
    field_6C = read_u32(obj_addr + 0x6C)

    print(f'\nObject fields:')
    print(f'  +0x06C (data source): 0x{field_6C:08X}')
    print(f'  +0x292 (record offset): {field_292}')
    print(f'  +0x294 (write pos): {write_pos}')
    print(f'  +0xA48 (data buffer): 0x{buf_ptr:08X}')
    print(f'  +0xA50 (record count): {buf_count}')

    # === Step 3: Scan for candle data ===
    # Strategy: scan the data buffer region for Excel datetime + float patterns
    # Excel dates for 2024-2026 are in range ~45000-46000

    print(f'\n=== Searching for candle data ===')

    # Also check the stock info area
    # From previous session: stock array at 0x0605A9E0
    # And the container at DAT_00C90B34 has a stock count at +0x60

    stock_count_ptr = read_u32(container + 0x60)
    print(f'\nStock count pointer (container+0x60): 0x{stock_count_ptr:08X}')
    if stock_count_ptr and stock_count_ptr > 0x00100000:
        count_data = read_mem(stock_count_ptr, 8)
        if count_data:
            num_stocks = struct.unpack('<I', count_data[:4])[0]
            stock_array = struct.unpack('<I', count_data[4:])[0] if len(count_data) >= 8 else 0
            print(f'  Stock count: {num_stocks}')
            print(f'  Stock array: 0x{stock_array:08X}')

    # === Step 4: Try multiple known data regions ===
    regions_to_check = [
        (buf_ptr, buf_count, "data buffer (obj+0xA48)"),
        (0x00EB0000, 0, "data region 0x00EBxxxx"),
        (0x0605A9E0, 0, "stock info region"),
    ]

    all_candles = []

    for region_addr, expected_count, label in regions_to_check:
        if not region_addr or region_addr < 0x00100000:
            continue

        print(f'\n--- Scanning {label} @ 0x{region_addr:08X} ---')

        # Read a chunk and look for valid Excel dates
        chunk = read_mem(region_addr, 65536)
        if not chunk or len(chunk) < 41:
            print(f'  No data or too small')
            continue

        print(f'  Read {len(chunk)} bytes')

        # Scan with stride 0x29 (41 bytes) for candle records
        found = 0
        for offset in range(0, len(chunk) - 41, 41):
            excel_dt = struct.unpack_from('<d', chunk, offset)[0]
            # Valid Excel dates for trading data: 40000-50000 (roughly 2009-2037)
            if 40000 <= excel_dt <= 50000:
                f0 = struct.unpack_from('<f', chunk, offset + 0x08)[0]
                f1 = struct.unpack_from('<f', chunk, offset + 0x0C)[0]
                f2 = struct.unpack_from('<f', chunk, offset + 0x10)[0]
                f3 = struct.unpack_from('<f', chunk, offset + 0x14)[0]
                f5 = struct.unpack_from('<f', chunk, offset + 0x18)[0]
                f6 = struct.unpack_from('<f', chunk, offset + 0x1C)[0]
                f4 = struct.unpack_from('<f', chunk, offset + 0x20)[0]
                extra = struct.unpack_from('<f', chunk, offset + 0x24)[0]
                status = struct.unpack_from('<B', chunk, offset + 0x28)[0]

                # Check if values look like OHLCV (positive, reasonable ranges)
                if 0 < f0 < 1e8 and 0 < f1 < 1e8 and 0 < f2 < 1e8 and 0 < f3 < 1e8:
                    dt = excel_date_to_datetime(excel_dt)
                    candle = {
                        'datetime': dt,
                        'open': f0, 'high': f1, 'low': f2, 'close': f3,
                        'field4': f4, 'field5': f5, 'field6': f6,
                        'extra': extra, 'status': status,
                        'offset': f'0x{region_addr + offset:08X}'
                    }
                    all_candles.append(candle)
                    found += 1
                    if found <= 10:
                        print(f'  [{found}] {dt.strftime("%Y-%m-%d %H:%M:%S")} '
                              f'O={f0:.2f} H={f1:.2f} L={f2:.2f} C={f3:.2f} '
                              f'V={f5:.0f} addr=0x{region_addr+offset:08X}')

        if found > 10:
            print(f'  ... and {found - 10} more')
        print(f'  Total valid candles in this region: {found}')

    # === Step 5: Also scan raw format (45-byte records) in known DY2 data region ===
    print(f'\n--- Scanning for raw .DY2 format (45-byte) in known data region ---')
    raw_count = 0
    AC_MARKER = bytes([0xac])
    AD_MARKER = bytes([0xad])

    for base in [0x00EB0000, 0x00190000]:
        chunk = read_mem(base, 65536)
        if not chunk:
            continue
        print(f'  Region 0x{base:08X}: read {len(chunk)} bytes')
        for marker, mname in [(AC_MARKER, 'AC'), (AD_MARKER, 'AD')]:
            pos = 0
            found = 0
            while True:
                idx = chunk.find(marker, pos)
                if idx == -1:
                    break
                if idx + 41 <= len(chunk):
                    counter = struct.unpack_from('<I', chunk, idx - 4)[0] if idx >= 4 else 0
                    step = round(counter / 95443718)
                    rec = chunk[idx:idx+41]
                    if len(rec) >= 32:
                        f_open = struct.unpack_from('<f', rec, 4)[0]
                        f_high = struct.unpack_from('<f', rec, 8)[0]
                        f_low = struct.unpack_from('<f', rec, 12)[0]
                        f_close = struct.unpack_from('<f', rec, 16)[0]
                        f_vol = struct.unpack_from('<f', rec, 20)[0]
                        if 0 < f_open < 1e8 and 0 < f_close < 1e8:
                            if found < 5:
                                print(f'    {mname} step={step} O={f_open:.2f} C={f_close:.2f} @0x{base+idx:08X}')
                            found += 1
                pos = idx + 1
            if found:
                print(f'    Total {mname} markers with valid data: {found}')
                raw_count += found

    # === Step 6: Export to CSV ===
    print(f'\n=== Export results ===')
    print(f'Total processed candles found: {len(all_candles)}')
    print(f'Total raw candles found: {raw_count}')

    if all_candles:
        # Sort by datetime
        all_candles.sort(key=lambda c: c['datetime'])

        # Remove duplicates (same datetime)
        seen = set()
        unique = []
        for c in all_candles:
            key = (c['datetime'], c['open'], c['close'])
            if key not in seen:
                seen.add(key)
                unique.append(c)
        all_candles = unique

        os.makedirs('f:/code/trade_decipher/data/export', exist_ok=True)
        outfile = 'f:/code/trade_decipher/data/export/candles_exported.csv'
        with open(outfile, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['datetime', 'open', 'high', 'low', 'close', 'field4', 'field5(volume?)', 'field6(turnover?)', 'extra', 'status', 'memory_addr'])
            for c in all_candles:
                writer.writerow([
                    c['datetime'].strftime('%Y-%m-%d %H:%M:%S'),
                    f"{c['open']:.2f}", f"{c['high']:.2f}",
                    f"{c['low']:.2f}", f"{c['close']:.2f}",
                    f"{c['field4']:.2f}", f"{c['field5']:.2f}",
                    f"{c['field6']:.2f}", f"{c['extra']:.2f}",
                    c['status'], c['offset']
                ])

        print(f'Exported {len(all_candles)} unique candles to: {outfile}')
        print(f'\nFirst 5 candles:')
        for c in all_candles[:5]:
            print(f'  {c["datetime"]} O={c["open"]:.2f} H={c["high"]:.2f} L={c["low"]:.2f} C={c["close"]:.2f}')
        if len(all_candles) > 5:
            print(f'\nLast 5 candles:')
            for c in all_candles[-5:]:
                print(f'  {c["datetime"]} O={c["open"]:.2f} H={c["high"]:.2f} L={c["low"]:.2f} C={c["close"]:.2f}')

    kernel32.CloseHandle(hProc)

if __name__ == '__main__':
    main()
