#!/usr/bin/env python3
"""
Export candle data from isky.exe process memory.
Found real data at:
  - Excel dates in 0x060BCxxx region (processed candles)
  - AC/AD markers in 0x0624xxxx, 0x0677xxxx, 0x07E0xxxx regions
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

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ('dwSize', wt.DWORD), ('cntUsage', wt.DWORD),
        ('th32ProcessID', wt.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
        ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
        ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long),
        ('dwFlags', wt.DWORD), ('sz_exeFile', ctypes.c_char * 260),
    ]

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
        ('AllocationProtect', wt.DWORD), ('RegionSize', ctypes.c_size_t),
        ('State', wt.DWORD), ('Protect', wt.DWORD), ('Type', wt.DWORD),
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

    all_records = []
    stock_num = 0

    # ============================================================
    # Part 1: Scan for AC/AD markers (raw format) in ALL committed regions
    # ============================================================
    print('=== Scanning for AC/AD candle markers ===')
    ac_groups = []  # list of lists of candle dicts
    current_ac = []
    current_ad = []

    addr = 0x00100000
    while addr < 0x10000000:
        mbi = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(hProc, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result == 0:
            break
        base = mbi.BaseAddress or 0
        if mbi.State == MEM_COMMIT and mbi.RegionSize > 1000:
            if mbi.Protect not in (0x10, 0x20, 0x40, 0x80):
                chunk = read_mem(base, min(mbi.RegionSize, 2*1024*1024))
                if chunk:
                    # Find AC markers
                    ac_pos = 0
                    while True:
                        idx = chunk.find(b'\xac\x7b\xe6\x40', ac_pos)
                        if idx == -1:
                            break
                        if idx >= 4:
                            counter = struct.unpack_from('<I', chunk, idx - 4)[0]
                            step = round(counter / 95443718)
                            rec = chunk[idx:idx+41]
                            if len(rec) >= 32:
                                o = struct.unpack_from('<f', rec, 4)[0]
                                h = struct.unpack_from('<f', rec, 8)[0]
                                l = struct.unpack_from('<f', rec, 12)[0]
                                c = struct.unpack_from('<f', rec, 16)[0]
                                v = struct.unpack_from('<f', rec, 20)[0]
                                t = struct.unpack_from('<f', rec, 24)[0]
                                if 0 < o < 1e8 and 0 < c < 1e8 and (o + c + h + l) > 0:
                                    current_ac.append({
                                        'addr': base + idx,
                                        'step': step, 'counter': counter,
                                        'open': o, 'high': max(o,h,l,c),
                                        'low': min(o,h,l,c), 'close': c,
                                        'volume': v, 'turnover': t,
                                        'marker': 'AC',
                                    })
                        ac_pos = idx + 1

                    # Find AD markers
                    ad_pos = 0
                    while True:
                        idx = chunk.find(b'\xad\x7b\xe6\x40', ad_pos)
                        if idx == -1:
                            break
                        if idx >= 4:
                            counter = struct.unpack_from('<I', chunk, idx - 4)[0]
                            step = round(counter / 95443718)
                            rec = chunk[idx:idx+41]
                            if len(rec) >= 32:
                                o = struct.unpack_from('<f', rec, 4)[0]
                                h = struct.unpack_from('<f', rec, 8)[0]
                                l = struct.unpack_from('<f', rec, 12)[0]
                                c = struct.unpack_from('<f', rec, 16)[0]
                                v = struct.unpack_from('<f', rec, 20)[0]
                                t = struct.unpack_from('<f', rec, 24)[0]
                                if 0 < o < 1e8 and 0 < c < 1e8 and (o + c + h + l) > 0:
                                    current_ad.append({
                                        'addr': base + idx,
                                        'step': step, 'counter': counter,
                                        'open': o, 'high': h, 'low': l, 'close': c,
                                        'volume': v, 'turnover': t,
                                        'marker': 'AD',
                                    })
                        ad_pos = idx + 1

        next_addr = base + mbi.RegionSize
        if next_addr <= base:
            break
        addr = next_addr

    # Group AC/AD data into stocks by address proximity
    # Sort by address
    all_markers = sorted(current_ac + current_ad, key=lambda x: x['addr'])

    # Group by proximity (gap > 0x10000 = new stock)
    stocks = []
    current_stock = []
    prev_addr = 0
    for m in all_markers:
        if m['addr'] - prev_addr > 0x10000 and current_stock:
            stocks.append(current_stock)
            current_stock = []
        current_stock.append(m)
        prev_addr = m['addr']
    if current_stock:
        stocks.append(current_stock)

    print(f'\nFound {len(stocks)} stock groups from AC/AD markers')
    for i, stock in enumerate(stocks):
        markers = set(s['marker'] for s in stock)
        steps = [s['step'] for s in stock]
        closes = [s['close'] for s in stock]
        print(f'  Stock {i+1}: {len(stock)} records, markers={markers}, '
              f'steps={min(steps)}-{max(steps)}, close range={min(closes):.0f}-{max(closes):.0f}')
        # Show latest 5
        for s in stock[-5:]:
            print(f'    {s["marker"]} step={s["step"]:3d} '
                  f'O={s["open"]:>8.0f} H={s["high"]:>8.0f} L={s["low"]:>8.0f} C={s["close"]:>8.0f} '
                  f'V={s["volume"]:>12.0f} addr=0x{s["addr"]:08X}')

        # Convert step to time
        for s in stock:
            step = s['step']
            if step < 120:
                mins = 570 + step
            else:
                mins = 780 + (step - 120)
            time_str = f'{mins//60:02d}:{mins%60:02d}'
            s['time'] = time_str

    # ============================================================
    # Part 2: Scan for processed candle records (41-byte with Excel date)
    # ============================================================
    print(f'\n=== Scanning for processed candle records (41-byte) ===')
    processed_candles = []



    addr = 0x00100000
    while addr < 0x10000000:
        mbi = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(hProc, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result == 0:
            break
        base = mbi.BaseAddress or 0
        region_end = base + mbi.RegionSize
        if mbi.State == MEM_COMMIT and mbi.RegionSize > 1000 and mbi.Protect not in (0x01, 0x100):
            chunk = read_mem(base, min(mbi.RegionSize, 2 * 1024 * 1024))
            if chunk:
                # Scan the chunk with stride detection
                for stride_start in range(0, 41):
                    count = 0
                    pos = stride_start
                    while pos + 41 <= len(chunk):
                        excel_dt = struct.unpack_from('<d', chunk, pos)[0]
                        if 35000 <= excel_dt <= 55000:
                            f0 = struct.unpack_from('<f', chunk, pos + 8)[0]
                            f1 = struct.unpack_from('<f', chunk, pos + 12)[0]
                            f2 = struct.unpack_from('<f', chunk, pos + 16)[0]
                            f3 = struct.unpack_from('<f', chunk, pos + 20)[0]
                            if 0 < f0 < 1e8 and 0 < f1 < 1e8 and 0 < f2 < 1e8 and 0 < f3 < 1e8:
                                dt = excel_date_to_datetime(excel_dt)
                                processed_candles.append({
                                    'datetime': dt,
                                    'open': f0,
                                    'high': f1,
                                    'low': f2,
                                    'close': f3,
                                    'addr': base + pos,
                                })
                                count += 1
                                pos += 41
                                continue
                        pos += 1
                    if count > 5:
                        print(f'  Region 0x{base:08X}+{stride_start}: {count} candles detected')
                        break
        addr = region_end



    if processed_candles:
        # Deduplicate
        seen = set()
        unique = []
        for c in processed_candles:
            key = (c['datetime'], c['open'], c['close'])
            if key not in seen:
                seen.add(key)
                unique.append(c)
        processed_candles = unique
        processed_candles.sort(key=lambda c: c['datetime'])

        print(f'\n  Total unique processed candles: {len(processed_candles)}')
        print(f'  Date range: {processed_candles[0]["datetime"]} to {processed_candles[-1]["datetime"]}')
        print(f'  First 10:')
        for c in processed_candles[:10]:
            print(f'    {c["datetime"]} O={c["open"]:.2f} H={c["high"]:.2f} L={c["low"]:.2f} C={c["close"]:.2f}')

    # ============================================================
    # ============================================================
    # Part 3: Compute and export 1‑minute K‑line candles for the specified date range
    # ============================================================
    # Define user‑specified date range (inclusive)
    from datetime import timedelta, date
    start_date = date(2026, 5, 26)
    end_date = date(2026, 5, 27)

    candles_by_min = {}
    for c in processed_candles:
        c_date = c['datetime'].date()
        if c_date < start_date or c_date > end_date:
            continue
        minute_dt = c['datetime'].replace(second=0, microsecond=0)
        if minute_dt not in candles_by_min:
            candles_by_min[minute_dt] = {
                "open": c["open"],
                "high": c["high"],
                "low": c["low"],
                "close": c["close"],
                "volume": c.get("volume", 0.0),
            }
        else:
            grp = candles_by_min[minute_dt]
            grp["high"] = max(grp["high"], c["high"])
            grp["low"] = min(grp["low"], c["low"])
            grp["close"] = c["close"]
            grp["volume"] += c.get("volume", 0.0)

    # Output to CSV
    output_path = r"f:/vscodeWorkspace/trade_decipher/output/1m_kline.csv"
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["datetime", "open", "high", "low", "close", "volume"])
        for dt in sorted(candles_by_min):
            g = candles_by_min[dt]
            writer.writerow([dt.isoformat(sep=' '), f"{g['open']:.2f}", f"{g['high']:.2f}", f"{g['low']:.2f}", f"{g['close']:.2f}", f"{g['volume']:.2f}"])

    if candles_by_min:
        print(f"\nExported {len(candles_by_min)} 1‑minute candles to {output_path}")
    else:
        print("\nNo candle data found for the specified date range.")

    # ------------------------------------------------------------
    # Part 4: Attempt to locate raw tick data (timestamp, price, volume)
    # ------------------------------------------------------------
    
    print("\n=== Scanning for raw tick records (timestamp, price, volume) ===")
    
    tick_records = []
    # Define Unix timestamp range for May 26‑27 2026 (UTC)
    # Approximate timestamps:
    #   2026‑05‑26 00:00:00 UTC ≈ 1749811200
    #   2026‑05‑28 00:00:00 UTC ≈ 1749984000
    start_ts = 1749811200
    end_ts = 1749984000

    addr = 0x00100000
    while addr < 0x10000000:
        mbi = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(hProc, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result == 0:
            break
        base = mbi.BaseAddress or 0
        region_end = base + mbi.RegionSize
        if mbi.State == MEM_COMMIT and mbi.RegionSize > 1000 and mbi.Protect not in (0x01, 0x100):
            chunk = read_mem(base, min(mbi.RegionSize, 2 * 1024 * 1024))
            if chunk:
                # Scan with stride of 16 bytes (8+4+4) – also try 24‑byte stride (possible padding)
                for stride in (16, 24):
                    pos = 0
                    while pos + stride <= len(chunk):
                        try:
                            ts = struct.unpack_from('<d', chunk, pos)[0]
                        except Exception:
                            pos += 1
                            continue
                        if not (start_ts <= ts <= end_ts):
                            pos += 1
                            continue
                        price = struct.unpack_from('<f', chunk, pos + 8)[0]
                        volume = struct.unpack_from('<f', chunk, pos + 12)[0]
                        if 0 < price < 1e8 and 0 <= volume < 1e9:
                            dt = datetime.datetime.utcfromtimestamp(ts)
                            tick_records.append({
                                "datetime": dt,
                                "price": price,
                                "volume": volume,
                                "addr": base + pos,
                            })
                        pos += 1
        addr = region_end

    if tick_records:
        # Remove duplicates by timestamp
        seen_ts = set()
        unique_ticks = []
        for t in sorted(tick_records, key=lambda x: x['datetime']):
            if t['datetime'] not in seen_ts:
                seen_ts.add(t['datetime'])
                unique_ticks.append(t)
        print(f"\nFound {len(unique_ticks)} tick records within the target dates.")
        print("Time                Price      Volume    Addr")
        for t in unique_ticks:
            print(f"{t['datetime']:%Y-%m-%d %H:%M:%S}  {t['price']:9.2f} {t['volume']:9.2f}  0x{t['addr']:08X}")
    else:
        print("\nNo tick records found for the specified dates.")

    kernel32.CloseHandle(hProc)
    print('\nDone!')

if __name__ == '__main__':
    main()
