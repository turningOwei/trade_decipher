#!/usr/bin/env python3
"""
Comprehensive Candle Data Memory Analyzer for isky.exe
分析内存中的蜡烛图数据，结合 vtable 和格式分析结果
"""
import struct
import ctypes
import ctypes.wintypes as wt
import csv
import os
import datetime
import json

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

# Constants from vtable analysis
STRIDE_RAW = 0x2D      # 45 bytes - raw .DY2 file records
STRIDE_OUTPUT = 0x29   # 41 bytes - processed memory records
STRIDE_INPUT = 0x28    # 40 bytes - intermediate format
STRIDE_DATA = 0x340    # 832 bytes - per-period data block

STEP_INCREMENT = 95443718  # 0x05B05B06

# Global addresses from vtable.h
DAT_00C90B34 = 0x00C90B34  # Main container pointer
DAT_00C90C3C = 0x00C90C3C  # Secondary config
VTABLE_ADDR = 0x00A0D328   # VTable address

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

def step_to_time(step):
    """Convert step number to time string (Chinese A-share trading hours)."""
    if step < 120:
        # Morning session: 09:30-11:29
        mins = 570 + step  # 570 = 9*60 + 30
    else:
        # Afternoon session: 13:00-14:59
        mins = 780 + (step - 120)  # 780 = 13*60
    return f'{mins//60:02d}:{mins%60:02d}'

class CandleAnalyzer:
    def __init__(self, pid):
        self.pid = pid
        self.hProc = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
        )
        if not self.hProc:
            raise Exception(f"Failed to open process {pid}")

        self.raw_candles = []      # AC/AD format
        self.processed_candles = [] # 41-byte Excel date format
        self.vtable_data = []
        self.global_ptrs = {}

    def close(self):
        if self.hProc:
            kernel32.CloseHandle(self.hProc)

    def read_mem(self, addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(
            self.hProc, addr, buf, size, ctypes.byref(n_read)
        ) == 0:
            return None
        return buf.raw[:n_read.value]

    def read_u32(self, addr):
        data = self.read_mem(addr, 4)
        return struct.unpack('<I', data)[0] if data else None

    def read_float(self, addr):
        data = self.read_mem(addr, 4)
        return struct.unpack('<f', data)[0] if data else None

    def read_double(self, addr):
        data = self.read_mem(addr, 8)
        return struct.unpack('<d', data)[0] if data else None

    def analyze_vtable(self):
        """分析 VTable 结构"""
        print("\n" + "="*60)
        print("VTable Analysis @ 0x{:08X}".format(VTABLE_ADDR))
        print("="*60)

        vtable_raw = self.read_mem(VTABLE_ADDR, 64 * 4)
        if not vtable_raw:
            print("Failed to read vtable")
            return

        self.vtable_data = []
        for i in range(64):
            addr = struct.unpack_from('<I', vtable_raw, i * 4)[0]
            self.vtable_data.append({
                'slot': i,
                'offset': i * 4,
                'address': addr,
                'valid': 0x00400000 <= addr <= 0x00600000
            })

        valid_count = sum(1 for v in self.vtable_data if v['valid'])
        print(f"Valid function pointers: {valid_count}/64")

        # Key slots from analysis
        key_slots = {
            34: 'FetchCandleRecords',
            36: 'NotifyCandleUpdate',
            38: 'WriteCandleRecords',
            41: 'GetTotalRecordCount',
            42: 'LoadRawCandleData',
            44: 'CopyRawRecords',
            46: 'ProcessCandleData',  # Main processing pipeline
        }

        print("\nKey slots:")
        for slot, name in key_slots.items():
            v = self.vtable_data[slot]
            print(f"  Slot {slot} (+0x{slot*4:02X}): 0x{v['address']:08X} - {name}")

        return self.vtable_data

    def analyze_global_ptrs(self):
        """分析全局指针"""
        print("\n" + "="*60)
        print("Global Pointers Analysis")
        print("="*60)

        # Read main container
        container = self.read_u32(DAT_00C90B34)
        if container:
            self.global_ptrs['container'] = container
            print(f"DAT_00C90B34 (container): 0x{container:08X}")

            # Get CandleProcessor object
            processor_ptr_addr = container + 0x33D0
            processor_ptr = self.read_u32(processor_ptr_addr)
            if processor_ptr:
                self.global_ptrs['processor_ptr_addr'] = processor_ptr_addr
                self.global_ptrs['processor'] = processor_ptr
                print(f"  +0x33D0 → CandleProcessor: 0x{processor_ptr:08X}")

                # Read processor's vtable
                processor_vtable = self.read_u32(processor_ptr)
                if processor_vtable:
                    self.global_ptrs['processor_vtable'] = processor_vtable
                    print(f"    vtable @ 0x{processor_vtable:08X}")

                    # Verify it matches expected vtable
                    if processor_vtable == VTABLE_ADDR:
                        print(f"    [OK] VTable matches expected address!")
                    else:
                        print(f"    [WARN] VTable differs from expected 0x{VTABLE_ADDR:08X}")

        # Secondary config
        config = self.read_u32(DAT_00C90C3C)
        if config:
            self.global_ptrs['config'] = config
            print(f"DAT_00C90C3C (config): 0x{config:08X}")

            # Read some config fields
            scale = self.read_float(config + 0x13C)
            if scale:
                self.global_ptrs['scale_factor'] = scale
                print(f"  +0x13C scale factor: {scale}")

        return self.global_ptrs

    def scan_raw_candles(self):
        """扫描原始蜡烛图数据 (AC/AD 格式)"""
        print("\n" + "="*60)
        print("Scanning Raw Candle Data (AC/AD markers)")
        print("="*60)

        ac_records = []
        ad_records = []

        addr = 0x00100000
        scan_limit = 0x10000000

        while addr < scan_limit:
            mbi = MEMORY_BASIC_INFORMATION()
            result = kernel32.VirtualQueryEx(
                self.hProc, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)
            )
            if result == 0:
                break

            base = mbi.BaseAddress or 0
            if mbi.State == MEM_COMMIT and mbi.RegionSize > 1000:
                # Skip executable regions
                if mbi.Protect not in (0x10, 0x20, 0x40, 0x80):
                    chunk = self.read_mem(base, min(mbi.RegionSize, 2*1024*1024))
                    if chunk:
                        # Find AC markers: \xac\x7b\xe6\x40
                        pos = 0
                        while True:
                            idx = chunk.find(b'\xac\x7b\xe6\x40', pos)
                            if idx == -1:
                                break
                            if idx >= 4:
                                self._parse_raw_record(
                                    chunk, idx - 4, base + idx - 4, 'AC', ac_records
                                )
                            pos = idx + 1

                        # Find AD markers: \xad\x7b\xe6\x40
                        pos = 0
                        while True:
                            idx = chunk.find(b'\xad\x7b\xe6\x40', pos)
                            if idx == -1:
                                break
                            if idx >= 4:
                                self._parse_raw_record(
                                    chunk, idx - 4, base + idx - 4, 'AD', ad_records
                                )
                            pos = idx + 1

            next_addr = base + mbi.RegionSize
            if next_addr <= base:
                break
            addr = next_addr

        # Group by stock (address proximity)
        all_records = sorted(ac_records + ad_records, key=lambda x: x['addr'])
        stocks = []
        current_stock = []
        prev_addr = 0

        for rec in all_records:
            if rec['addr'] - prev_addr > 0x10000 and current_stock:
                stocks.append(current_stock)
                current_stock = []
            current_stock.append(rec)
            prev_addr = rec['addr']

        if current_stock:
            stocks.append(current_stock)

        print(f"\nFound {len(stocks)} stock groups")
        print(f"Total AC records: {len(ac_records)}")
        print(f"Total AD records: {len(ad_records)}")

        for i, stock in enumerate(stocks):
            markers = set(s['marker'] for s in stock)
            steps = [s['step'] for s in stock]
            closes = [s['close'] for s in stock]
            print(f"\nStock {i+1}: {len(stock)} records")
            print(f"  Markers: {markers}")
            print(f"  Steps: {min(steps)} - {max(steps)}")
            print(f"  Close range: {min(closes):.2f} - {max(closes):.2f}")
            print(f"  Address range: 0x{min(s['addr'] for s in stock):08X} - 0x{max(s['addr'] for s in stock):08X}")

            # Sample records
            print(f"  Sample records (latest 5):")
            for s in stock[-5:]:
                time_str = step_to_time(s['step'])
                print(f"    {s['marker']} step={s['step']:3d} ({time_str}) "
                      f"O={s['open']:>8.2f} H={s['high']:>8.2f} L={s['low']:>8.2f} C={s['close']:>8.2f} "
                      f"V={s['volume']:>12.0f}")

        self.raw_candles = stocks
        return stocks

    def _parse_raw_record(self, chunk, offset, addr, marker, records):
        """解析原始记录 (45字节)"""
        if offset + 45 > len(chunk):
            return

        counter = struct.unpack_from('<I', chunk, offset)[0]
        step = round(counter / STEP_INCREMENT)

        # Parse OHLCV
        open_p = struct.unpack_from('<f', chunk, offset + 8)[0]
        high = struct.unpack_from('<f', chunk, offset + 12)[0]
        low = struct.unpack_from('<f', chunk, offset + 16)[0]
        close = struct.unpack_from('<f', chunk, offset + 20)[0]
        volume = struct.unpack_from('<f', chunk, offset + 24)[0]
        turnover = struct.unpack_from('<f', chunk, offset + 28)[0]

        # Validate
        if 0 < open_p < 1e8 and 0 < close < 1e8:
            records.append({
                'addr': addr,
                'counter': counter,
                'step': step,
                'marker': marker,
                'open': open_p,
                'high': max(open_p, high, low, close),
                'low': min(open_p, high, low, close),
                'close': close,
                'volume': volume,
                'turnover': turnover,
            })

    def scan_processed_candles(self):
        """扫描处理后的蜡烛图数据 (41字节 Excel日期格式)"""
        print("\n" + "="*60)
        print("Scanning Processed Candle Data (41-byte Excel date)")
        print("="*60)

        processed = []

        # Known regions with Excel dates
        scan_regions = [
            (0x060B0000, 0x060C0000),
            (0x06200000, 0x06280000),
            (0x06770000, 0x06790000),
            (0x07E00000, 0x07E20000),
        ]

        for scan_start, scan_end in scan_regions:
            chunk = self.read_mem(scan_start, scan_end - scan_start)
            if not chunk:
                continue

            # Try stride 0x29 (41 bytes)
            for start_offset in range(0, 41):
                count = 0
                pos = start_offset

                while pos + 41 <= len(chunk):
                    excel_dt = struct.unpack_from('<d', chunk, pos)[0]

                    # Valid Excel date range (2025-2026)
                    if 45000 <= excel_dt <= 48000:
                        f0 = struct.unpack_from('<f', chunk, pos + 8)[0]
                        f1 = struct.unpack_from('<f', chunk, pos + 12)[0]
                        f2 = struct.unpack_from('<f', chunk, pos + 16)[0]
                        f3 = struct.unpack_from('<f', chunk, pos + 20)[0]

                        # Validate floats
                        if 0 < f0 < 1e8 and 0 < f3 < 1e8:
                            dt = excel_date_to_datetime(excel_dt)
                            processed.append({
                                'datetime': dt,
                                'excel_date': excel_dt,
                                'open': f0,
                                'high': f1,
                                'low': f2,
                                'close': f3,
                                'addr': scan_start + pos,
                            })
                            count += 1
                            pos += 41
                            continue
                    pos += 41

                if count > 5:
                    print(f"  Found {count} records at 0x{scan_start:08X}+{start_offset}")
                    break

        # Deduplicate
        seen = set()
        unique = []
        for c in processed:
            key = (c['datetime'].strftime('%Y-%m-%d %H:%M'), c['open'], c['close'])
            if key not in seen:
                seen.add(key)
                unique.append(c)

        unique.sort(key=lambda c: c['datetime'])

        if unique:
            print(f"\nTotal unique processed candles: {len(unique)}")
            print(f"Date range: {unique[0]['datetime']} to {unique[-1]['datetime']}")
            print(f"\nSample (first 10):")
            for c in unique[:10]:
                print(f"  {c['datetime']} O={c['open']:>8.2f} H={c['high']:>8.2f} "
                      f"L={c['low']:>8.2f} C={c['close']:>8.2f} @ 0x{c['addr']:08X}")

        self.processed_candles = unique
        return unique

    def analyze_data_flow(self):
        """分析数据流程"""
        print("\n" + "="*60)
        print("Data Flow Analysis")
        print("="*60)

        if not self.raw_candles or not self.processed_candles:
            print("Need both raw and processed candles for flow analysis")
            return

        # Compare raw vs processed
        raw_close_set = set()
        for stock in self.raw_candles:
            for rec in stock:
                raw_close_set.add(round(rec['close']))

        proc_close_set = set(round(c['close']) for c in self.processed_candles)

        overlap = raw_close_set & proc_close_set
        print(f"\nPrice overlap analysis:")
        print(f"  Raw closes: {len(raw_close_set)} unique values")
        print(f"  Processed closes: {len(proc_close_set)} unique values")
        print(f"  Overlap: {len(overlap)} values")

        if overlap:
            print(f"  Sample overlapping prices: {sorted(list(overlap))[:10]}")

        # Address analysis
        raw_addrs = []
        for stock in self.raw_candles:
            raw_addrs.extend([s['addr'] for s in stock])

        proc_addrs = [c['addr'] for c in self.processed_candles]

        print(f"\nAddress distribution:")
        print(f"  Raw candles: 0x{min(raw_addrs):08X} - 0x{max(raw_addrs):08X}")
        print(f"  Processed:   0x{min(proc_addrs):08X} - 0x{max(proc_addrs):08X}")

        # Check if they're in same memory regions
        raw_region_base = min(raw_addrs) & 0xFFFF0000
        proc_region_base = min(proc_addrs) & 0xFFFF0000

        if raw_region_base == proc_region_base:
            print(f"  [WARN] Both in same region: 0x{raw_region_base:08X}")
        else:
            print(f"  Different regions: raw=0x{raw_region_base:08X}, proc=0x{proc_region_base:08X}")

        return {
            'price_overlap': len(overlap),
            'raw_addr_range': (min(raw_addrs), max(raw_addrs)),
            'proc_addr_range': (min(proc_addrs), max(proc_addrs)),
        }

    def export_results(self, output_dir='data/export'):
        """导出分析结果"""
        os.makedirs(output_dir, exist_ok=True)

        # Export raw candles
        for i, stock in enumerate(self.raw_candles):
            outfile = os.path.join(output_dir, f'stock_{i+1}_analysis.csv')
            with open(outfile, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'marker', 'step', 'time', 'counter',
                    'open', 'high', 'low', 'close',
                    'volume', 'turnover', 'memory_addr'
                ])
                for s in stock:
                    writer.writerow([
                        s['marker'], s['step'], step_to_time(s['step']),
                        f"0x{s['counter']:08X}",
                        f"{s['open']:.2f}", f"{s['high']:.2f}",
                        f"{s['low']:.2f}", f"{s['close']:.2f}",
                        f"{s['volume']:.0f}", f"{s['turnover']:.0f}",
                        f"0x{s['addr']:08X}"
                    ])
            print(f"Exported stock {i+1} → {outfile}")

        # Export processed candles
        if self.processed_candles:
            outfile = os.path.join(output_dir, 'processed_analysis.csv')
            with open(outfile, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'datetime', 'excel_date', 'open', 'high', 'low', 'close', 'memory_addr'
                ])
                for c in self.processed_candles:
                    writer.writerow([
                        c['datetime'].strftime('%Y-%m-%d %H:%M:%S'),
                        c['excel_date'],
                        f"{c['open']:.2f}", f"{c['high']:.2f}",
                        f"{c['low']:.2f}", f"{c['close']:.2f}",
                        f"0x{c['addr']:08X}"
                    ])
            print(f"Exported processed → {outfile}")

        # Export analysis summary
        summary = {
            'timestamp': datetime.datetime.now().isoformat(),
            'pid': self.pid,
            'vtable': {
                'address': VTABLE_ADDR,
                'slots': len(self.vtable_data),
                'valid_slots': sum(1 for v in self.vtable_data if v['valid']),
            },
            'globals': self.global_ptrs,
            'raw_candles': {
                'stock_count': len(self.raw_candles),
                'total_records': sum(len(s) for s in self.raw_candles),
            },
            'processed_candles': len(self.processed_candles),
        }

        outfile = os.path.join(output_dir, 'analysis_summary.json')
        with open(outfile, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2, default=str)
        print(f"Exported summary → {outfile}")

def main():
    print("="*60)
    print("isky.exe Candle Data Memory Analyzer")
    print("="*60)

    pid = find_pid('isky.exe')
    if not pid:
        print('isky.exe not running. Please start the application first.')
        print('Location: D:/trade/analysis/isky.exe')
        return

    print(f"Found isky.exe with PID: {pid}")

    analyzer = CandleAnalyzer(pid)

    try:
        # Run all analyses
        analyzer.analyze_vtable()
        analyzer.analyze_global_ptrs()
        analyzer.scan_raw_candles()
        analyzer.scan_processed_candles()
        analyzer.analyze_data_flow()

        # Export results
        analyzer.export_results()

    finally:
        analyzer.close()

    print("\n" + "="*60)
    print("Analysis Complete!")
    print("="*60)

if __name__ == '__main__':
    main()