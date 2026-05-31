#!/usr/bin/env python3
"""
实时 vtable 验证 - 通过读取内存状态验证 vtable 调用链
不需要断点，直接分析内存中的对象状态
"""
import ctypes
import ctypes.wintypes as wt
import struct
import time
import json
import csv
import os
import datetime

kernel32 = ctypes.windll.kernel32
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

# VTable addresses
VTABLE_ADDR = 0x00A0D328
CONTAINER_PTR = 0x00C90B34
CONFIG_PTR = 0x00C90C3C

# Key vtable slots
VTABLE_SLOTS = {
    34: ('FetchCandleRecords', 0x005AA360),
    36: ('NotifyCandleUpdate', 0x005AA3A0),
    38: ('WriteCandleRecords', 0x005A89E0),
    41: ('GetTotalRecordCount', 0x005AA0D0),
    42: ('LoadRawCandleData', 0x005AA130),
    44: ('CopyRawRecords', 0x00591DF0),
    46: ('ProcessCandleData', 0x005A9EB0),
}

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

def read_mem(hProc, addr, size):
    buf = ctypes.create_string_buffer(size)
    n_read = ctypes.c_size_t()
    if kernel32.ReadProcessMemory(hProc, addr, buf, size, ctypes.byref(n_read)) == 0:
        return None
    return buf.raw[:n_read.value]

def read_u32(hProc, addr):
    data = read_mem(hProc, addr, 4)
    return struct.unpack('<I', data)[0] if data else None

def read_float(hProc, addr):
    data = read_mem(hProc, addr, 4)
    return struct.unpack('<f', data)[0] if data else None

class VTableLiveMonitor:
    """实时监控 vtable 状态"""

    def __init__(self, pid):
        self.pid = pid
        self.hProc = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
        )
        self.snapshots = []

    def close(self):
        if self.hProc:
            kernel32.CloseHandle(self.hProc)

    def read_vtable(self):
        """读取完整的 vtable"""
        vtable_raw = read_mem(self.hProc, VTABLE_ADDR, 64 * 4)
        if not vtable_raw:
            return None

        entries = []
        for i in range(64):
            addr = struct.unpack_from('<I', vtable_raw, i * 4)[0]
            entries.append({
                'slot': i,
                'offset': i * 4,
                'address': addr,
                'valid': 0x00400000 <= addr <= 0x00600000,
            })
        return entries

    def read_globals(self):
        """读取全局指针"""
        container = read_u32(self.hProc, CONTAINER_PTR)
        config = read_u32(self.hProc, CONFIG_PTR)

        result = {
            'container': container,
            'config': config,
        }

        if container:
            # Get CandleProcessor object pointer
            processor_ptr_addr = container + 0x33D0
            processor = read_u32(self.hProc, processor_ptr_addr)
            result['processor_ptr_addr'] = processor_ptr_addr
            result['processor'] = processor

            if processor:
                # Read processor's vtable
                processor_vtable = read_u32(self.hProc, processor)
                result['processor_vtable'] = processor_vtable

                # Verify vtable match
                result['vtable_match'] = processor_vtable == VTABLE_ADDR

        if config:
            # Read some config fields
            scale = read_float(self.hProc, config + 0x13C)
            result['scale_factor'] = scale

        return result

    def read_object_fields(self, obj_addr):
        """读取 CandleProcessor 对象字段"""
        fields = {}

        field_offsets = [
            (0x000, 'vtable_ptr'),
            (0x06C, 'data_source'),
            (0x118, 'record_count_factor'),
            (0x290, 'field_290'),
            (0x292, 'record_offset'),
            (0x294, 'write_position'),
            (0x310, 'hash_table_base'),
            (0x314, 'hash_table_data'),
            (0x338, 'lock_byte', 'byte'),
            (0xA48, 'data_buffer'),
            (0xA50, 'buffer_record_count'),
        ]

        for offset, name, *type_info in field_offsets:
            if type_info and type_info[0] == 'byte':
                data = read_mem(self.hProc, obj_addr + offset, 1)
                if data:
                    fields[name] = data[0]
            else:
                val = read_u32(self.hProc, obj_addr + offset)
                if val:
                    fields[name] = val

        return fields

    def read_candle_data(self, buffer_addr, count, stride=0x29):
        """读取蜡烛数据缓冲区"""
        if not buffer_addr or count <= 0:
            return []

        records = []
        for i in range(min(count, 100)):  # Limit to 100 for safety
            rec_addr = buffer_addr + i * stride
            rec_data = read_mem(self.hProc, rec_addr, 41)

            if rec_data and len(rec_data) >= 41:
                excel_dt = struct.unpack_from('<d', rec_data, 0)[0]
                f0 = struct.unpack_from('<f', rec_data, 8)[0]
                f1 = struct.unpack_from('<f', rec_data, 12)[0]
                f2 = struct.unpack_from('<f', rec_data, 16)[0]
                f3 = struct.unpack_from('<f', rec_data, 20)[0]

                # Validate
                if 45000 <= excel_dt <= 48000 and 0 < f0 < 1e8:
                    records.append({
                        'index': i,
                        'addr': rec_addr,
                        'excel_date': excel_dt,
                        'open': f0,
                        'high': f1,
                        'low': f2,
                        'close': f3,
                    })

        return records

    def take_snapshot(self):
        """获取当前状态的完整快照"""
        timestamp = datetime.datetime.now().isoformat()

        vtable = self.read_vtable()
        globals = self.read_globals()

        snapshot = {
            'timestamp': timestamp,
            'pid': self.pid,
            'vtable': vtable,
            'globals': globals,
        }

        # Read object fields if processor exists
        if globals.get('processor'):
            obj_fields = self.read_object_fields(globals['processor'])
            snapshot['object_fields'] = obj_fields

            # Try to read candle data
            buffer = obj_fields.get('data_buffer')
            count = obj_fields.get('buffer_record_count', 0)

            if buffer and count > 0:
                # Read count as value, not address
                candles = self.read_candle_data(buffer, min(count, 100))
                if candles:
                    snapshot['sample_candles'] = candles[:5]

        self.snapshots.append(snapshot)
        return snapshot

    def compare_snapshots(self, s1, s2):
        """比较两个快照的差异"""
        changes = {}

        # Compare globals
        for key in ['container', 'processor', 'processor_vtable']:
            if s1['globals'].get(key) != s2['globals'].get(key):
                changes[f'globals.{key}'] = {
                    'old': s1['globals'].get(key),
                    'new': s2['globals'].get(key),
                }

        # Compare object fields
        if 'object_fields' in s1 and 'object_fields' in s2:
            for key in s1['object_fields']:
                if s1['object_fields'].get(key) != s2['object_fields'].get(key):
                    changes[f'object.{key}'] = {
                        'old': s1['object_fields'].get(key),
                        'new': s2['object_fields'].get(key),
                    }

        return changes

    def monitor_changes(self, duration=60, interval=5):
        """监控状态变化"""
        print(f"\n=== Monitoring for {duration} seconds (interval: {interval}s) ===")
        print("Trigger candle processing in isky.exe to observe changes")
        print()

        # Take initial snapshot
        print("Taking initial snapshot...")
        initial = self.take_snapshot()
        self.print_snapshot_summary(initial)

        # Monitor loop
        start_time = time.time()
        last_snapshot = initial

        while time.time() - start_time < duration:
            time.sleep(interval)

            print(f"\n--- Snapshot at {int(time.time() - start_time)}s ---")
            current = self.take_snapshot()

            # Compare with last
            changes = self.compare_snapshots(last_snapshot, current)

            if changes:
                print(f"Changes detected: {len(changes)}")
                for key, change in changes.items():
                    old = change.get('old')
                    new = change.get('new')
                    if old:
                        print(f"  {key}: 0x{old:08X} -> 0x{new:08X}")
                    else:
                        print(f"  {key}: None -> 0x{new:08X}")
            else:
                print("No changes detected")

            last_snapshot = current

        return self.snapshots

    def print_snapshot_summary(self, snapshot):
        """打印快照摘要"""
        print("\nSnapshot Summary:")
        print(f"  Timestamp: {snapshot['timestamp']}")

        globals = snapshot.get('globals', {})
        print(f"  Container: 0x{globals.get('container', 0):08X}")
        print(f"  Processor: 0x{globals.get('processor', 0):08X}")

        vtable_match = globals.get('vtable_match')
        if vtable_match is not None:
            status = "[OK]" if vtable_match else "[MISMATCH]"
            print(f"  VTable match: {status}")

        obj_fields = snapshot.get('object_fields', {})
        if obj_fields:
            print("  Object fields:")
            for key, val in obj_fields.items():
                if isinstance(val, int):
                    print(f"    {key}: 0x{val:08X}")
                else:
                    print(f"    {key}: {val}")

        candles = snapshot.get('sample_candles', [])
        if candles:
            print(f"  Sample candles ({len(candles)}):")
            for c in candles:
                print(f"    [{c['index']}] O={c['open']:.2f} C={c['close']:.2f}")

    def save_results(self, filename='data/export/vtable_live_results.json'):
        """保存结果"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump({
                'pid': self.pid,
                'snapshots': self.snapshots,
                'snapshot_count': len(self.snapshots),
            }, f, indent=2, default=str)
        print(f"\nResults saved to {filename}")

def main():
    print("="*60)
    print("VTable Live Verification")
    print("="*60)

    pid = find_pid('isky.exe')
    if not pid:
        print('isky.exe not running')
        return

    print(f"Found isky.exe PID: {pid}")

    monitor = VTableLiveMonitor(pid)

    try:
        # Initial snapshot
        print("\n=== Initial State ===")
        initial = monitor.take_snapshot()
        monitor.print_snapshot_summary(initial)

        # Verify vtable
        print("\n=== VTable Verification ===")
        vtable = initial.get('vtable', [])
        if vtable:
            valid_count = sum(1 for v in vtable if v['valid'])
            print(f"Valid entries: {valid_count}/64")

            # Check key slots
            print("\nKey slots:")
            for slot, (name, expected_addr) in VTABLE_SLOTS.items():
                actual = vtable[slot]['address']
                match = actual == expected_addr
                status = "[OK]" if match else "[MISMATCH]"
                print(f"  Slot {slot} (+0x{slot*4:02X}): 0x{actual:08X} {status} ({name})")

        # Monitor changes
        monitor.monitor_changes(duration=30, interval=5)

        # Save results
        monitor.save_results()

        # Final summary
        print("\n" + "="*60)
        print("Final Summary")
        print("="*60)
        print(f"Snapshots taken: {len(monitor.snapshots)}")

        if monitor.snapshots:
            last = monitor.snapshots[-1]
            globals = last.get('globals', {})
            if globals.get('vtable_match'):
                print("VTable verification: PASSED")
            else:
                print("VTable verification: NEEDS REVIEW")

    finally:
        monitor.close()

    print("\nDone!")

if __name__ == '__main__':
    main()