#!/usr/bin/env python3
"""
动态调试验证脚本 - 使用 Windows Debug API 验证 vtable 调用链
不依赖 x64dbg GUI，直接使用 API 设置断点和捕获调用
"""
import ctypes
import ctypes.wintypes as wt
import struct
import time
import sys
import json

kernel32 = ctypes.windll.kernel32

# Debug constants
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004
PROCESS_ALL_ACCESS = 0x1F0FFF
THREAD_ALL_ACCESS = 0x1F03FF

# VTable addresses
VTABLE_ADDR = 0x00A0D328
PROCESS_CANDLE = 0x005A9EB0  # Slot 0xB8
FETCH_RECORDS = 0x005AA360   # Slot 0x88
LOAD_RAW = 0x005AA130        # Slot 0xA8
COPY_RAW = 0x00591DF0        # Slot 0xB0
WRITE_RECORDS = 0x005A89E0   # Slot 0x98

# Global pointers
CONTAINER_PTR = 0x00C90B34
CONFIG_PTR = 0x00C90C3C

class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [
        ('dwDebugEventCode', wt.DWORD),
        ('dwProcessId', wt.DWORD),
        ('dwThreadId', wt.DWORD),
        ('lpDebugEventInfo', ctypes.c_byte * 160),
    ]

class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ('ExceptionCode', wt.DWORD),
        ('ExceptionFlags', wt.DWORD),
        ('ExceptionRecord', ctypes.c_void_p),
        ('ExceptionAddress', ctypes.c_void_p),
        ('NumberParameters', wt.DWORD),
        ('ExceptionInformation', ctypes.c_ulonglong * 15),
    ]

CONTEXT_X86 = 0x00010000
CONTEXT_CONTROL = 0x00010001
CONTEXT_INTEGER = 0x00010002
CONTEXT_SEGMENTS = 0x00010004
CONTEXT_FLOATING_POINT = 0x00010008
CONTEXT_DEBUG_REGISTERS = 0x00010010
CONTEXT_FULL = CONTEXT_X86 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT

class CONTEXT(ctypes.Structure):
    _fields_ = [
        ('ContextFlags', wt.DWORD),
        ('Dr0', wt.DWORD), ('Dr1', wt.DWORD), ('Dr2', wt.DWORD), ('Dr3', wt.DWORD),
        ('Dr6', wt.DWORD), ('Dr7', wt.DWORD),
        ('FloatSave', ctypes.c_byte * 112),
        ('SegGs', wt.DWORD), ('SegFs', wt.DWORD), ('SegEs', wt.DWORD), ('SegDs', wt.DWORD),
        ('Edi', wt.DWORD), ('Esi', wt.DWORD), ('Ebx', wt.DWORD), ('Edx', wt.DWORD),
        ('Ecx', wt.DWORD), ('Eax', wt.DWORD),
        ('Ebp', wt.DWORD), ('Eip', wt.DWORD),
        ('SegCs', wt.DWORD), ('EFlags', wt.DWORD),
        ('Esp', wt.DWORD), ('SegSs', wt.DWORD),
        ('ExtendedRegisters', ctypes.c_byte * 512),
    ]

def find_pid(name):
    """Find process ID by name"""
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
    """Read process memory"""
    buf = ctypes.create_string_buffer(size)
    n_read = ctypes.c_size_t()
    if kernel32.ReadProcessMemory(hProc, addr, buf, size, ctypes.byref(n_read)) == 0:
        return None
    return buf.raw[:n_read.value]

def write_mem(hProc, addr, data):
    """Write process memory"""
    buf = ctypes.create_string_buffer(data)
    n_written = ctypes.c_size_t()
    return kernel32.WriteProcessMemory(hProc, addr, buf, len(data), ctypes.byref(n_written)) != 0

class VTableVerifier:
    """Verify vtable call chain using hardware breakpoints"""

    def __init__(self, pid):
        self.pid = pid
        self.hProc = None
        self.hThread = None
        self.breakpoints = {}
        self.call_records = []
        self.original_bytes = {}

    def attach(self):
        """Attach to process"""
        print(f"Attaching to process {self.pid}...")
        self.hProc = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, self.pid)
        if not self.hProc:
            print(f"Failed to open process: {ctypes.get_last_error()}")
            return False

        # Find main thread
        TH32CS_SNAPTHREAD = 0x00000004
        class THREADENTRY32(ctypes.Structure):
            _fields_ = [
                ('dwSize', wt.DWORD), ('cntUsage', wt.DWORD),
                ('th32ThreadID', wt.DWORD), ('th32OwnerProcessID', wt.DWORD),
                ('tpBasePri', wt.DWORD), ('tpDeltaPri', wt.DWORD),
                ('dwFlags', wt.DWORD),
            ]

        hSnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        te = THREADENTRY32()
        te.dwSize = ctypes.sizeof(te)
        kernel32.Thread32First(hSnap, ctypes.byref(te))

        while True:
            if te.th32OwnerProcessID == self.pid:
                self.hThread = kernel32.OpenThread(THREAD_ALL_ACCESS, False, te.th32ThreadID)
                if self.hThread:
                    print(f"Attached to thread {te.th32ThreadID}")
                    break
            if kernel32.Thread32Next(hSnap, ctypes.byref(te)) == 0:
                break
        kernel32.CloseHandle(hSnap)

        return self.hProc and self.hThread

    def set_software_bp(self, addr):
        """Set software breakpoint (INT3)"""
        # Read original byte
        orig = read_mem(self.hProc, addr, 1)
        if orig:
            self.original_bytes[addr] = orig[0]
            # Write INT3 (0xCC)
            if write_mem(self.hProc, addr, b'\xCC'):
                self.breakpoints[addr] = 'software'
                print(f"Software BP set at 0x{addr:08X}")
                return True
        return False

    def set_hardware_bp(self, addr, slot=0):
        """Set hardware breakpoint using DR registers"""
        # Get thread context
        ctx = CONTEXT()
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS
        if kernel32.GetThreadContext(self.hThread, ctypes.byref(ctx)) == 0:
            print(f"Failed to get thread context")
            return False

        # Set DR register
        if slot == 0:
            ctx.Dr0 = addr
        elif slot == 1:
            ctx.Dr1 = addr
        elif slot == 2:
            ctx.Dr2 = addr
        elif slot == 3:
            ctx.Dr3 = addr

        # Set DR7 (debug control)
        # Enable local breakpoint
        enable_bit = 1 << (slot * 2)
        # Type: 0 = execution (break on instruction)
        type_bits = 0 << (slot * 4 + 16)
        # Length: 0 = 1 byte
        len_bits = 0 << (slot * 4 + 18)
        ctx.Dr7 = ctx.Dr7 | enable_bit | type_bits | len_bits

        # Clear Dr6
        ctx.Dr6 = 0

        if kernel32.SetThreadContext(self.hThread, ctypes.byref(ctx)) == 0:
            print(f"Failed to set thread context")
            return False

        self.breakpoints[addr] = f'hardware_slot_{slot}'
        print(f"Hardware BP set at 0x{addr:08X} (slot {slot})")
        return True

    def get_thread_context(self):
        """Get current thread context"""
        ctx = CONTEXT()
        ctx.ContextFlags = CONTEXT_FULL
        kernel32.GetThreadContext(self.hThread, ctypes.byref(ctx))
        return ctx

    def read_stack(self, ctx, depth=5):
        """Read stack values"""
        stack = []
        for i in range(depth):
            val = read_mem(self.hProc, ctx.Esp + i * 4, 4)
            if val:
                stack.append(struct.unpack('<I', val)[0])
            else:
                stack.append(0)
        return stack

    def verify_vtable(self, ecx):
        """Verify that ecx points to object with correct vtable"""
        vtable_ptr = read_mem(self.hProc, ecx, 4)
        if vtable_ptr:
            vtable = struct.unpack('<I', vtable_ptr)[0]
            return vtable == VTABLE_ADDR, vtable
        return False, 0

    def analyze_call(self, ctx, func_addr):
        """Analyze function call context"""
        ecx = ctx.Ecx  # this pointer in __thiscall
        edx = ctx.Edx
        eax = ctx.Eax
        stack = self.read_stack(ctx, 8)

        # Verify vtable
        vtable_match, vtable_addr = self.verify_vtable(ecx)

        call_info = {
            'timestamp': time.time(),
            'function': f"0x{func_addr:08X}",
            'ecx_this': f"0x{ecx:08X}",
            'edx': f"0x{edx:08X}",
            'eax': f"0x{eax:08X}",
            'esp': f"0x{ctx.Esp:08X}",
            'eip': f"0x{ctx.Eip:08X}",
            'stack': [f"0x{s:08X}" for s in stack],
            'vtable_from_this': f"0x{vtable_addr:08X}",
            'vtable_match': vtable_match,
        }

        # Read object fields if vtable matches
        if vtable_match:
            fields = {}
            field_offsets = [0x06C, 0x118, 0x292, 0x294, 0x310, 0x338, 0xA48, 0xA50]
            for off in field_offsets:
                val = read_mem(self.hProc, ecx + off, 4)
                if val:
                    fields[f"+0x{off:03X}"] = f"0x{struct.unpack('<I', val)[0]:08X}"
            call_info['object_fields'] = fields

        self.call_records.append(call_info)
        return call_info

    def run_monitor(self, duration=60):
        """Monitor for breakpoint hits"""
        print(f"\n=== Starting monitoring for {duration} seconds ===")
        print("Trigger candle processing in isky.exe (switch period, refresh data)")
        print("Waiting for breakpoint hits...\n")

        start_time = time.time()
        hit_count = 0

        while time.time() - start_time < duration:
            # Small delay to avoid CPU spike
            time.sleep(0.1)

            # Get thread context periodically
            ctx = self.get_thread_context()
            eip = ctx.Eip

            # Check if at breakpoint
            for bp_addr in self.breakpoints:
                if eip == bp_addr or eip == bp_addr + 1:  # +1 for INT3
                    print(f"\n>>> Breakpoint hit at 0x{eip:08X}")
                    info = self.analyze_call(ctx, bp_addr)
                    hit_count += 1

                    print(f"    ECX (this): {info['ecx_this']}")
                    print(f"    VTable: {info['vtable_from_this']} (match: {info['vtable_match']})")
                    print(f"    Stack[0]: {info['stack'][0]}")
                    print(f"    Stack[1]: {info['stack'][1]}")

                    if 'object_fields' in info:
                        print("    Object fields:")
                        for k, v in info['object_fields'].items():
                            print(f"      {k}: {v}")

                    # Resume execution (skip INT3)
                    if eip == bp_addr:
                        ctx.Eip = bp_addr + 1
                        kernel32.SetThreadContext(self.hThread, ctypes.byref(ctx))

                    print("    Resuming execution...")

        print(f"\n=== Monitoring complete ===")
        print(f"Total hits: {hit_count}")

        return self.call_records

    def cleanup(self):
        """Restore original bytes and cleanup"""
        print("\nCleaning up...")

        # Restore original bytes
        for addr, orig_byte in self.original_bytes.items():
            write_mem(self.hProc, addr, bytes([orig_byte]))
            print(f"Restored byte at 0x{addr:08X}")

        # Clear hardware breakpoints
        ctx = CONTEXT()
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS
        kernel32.GetThreadContext(self.hThread, ctypes.byref(ctx))
        ctx.Dr0 = 0
        ctx.Dr1 = 0
        ctx.Dr2 = 0
        ctx.Dr3 = 0
        ctx.Dr7 = 0
        ctx.Dr6 = 0
        kernel32.SetThreadContext(self.hThread, ctypes.byref(ctx))

        # Close handles
        if self.hThread:
            kernel32.CloseHandle(self.hThread)
        if self.hProc:
            kernel32.CloseHandle(self.hProc)

    def save_results(self, filename='data/export/debug_results.json'):
        """Save debug results to JSON"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump({
                'pid': self.pid,
                'breakpoints': {f"0x{k:08X}": v for k, v in self.breakpoints.items()},
                'call_records': self.call_records,
            }, f, indent=2, default=str)
        print(f"Results saved to {filename}")

def main():
    print("="*60)
    print("VTable Dynamic Verification")
    print("="*60)

    pid = find_pid('isky.exe')
    if not pid:
        print('isky.exe not running. Please start it first.')
        print('Location: D:/trade/analysis/isky.exe')
        return

    print(f"Found isky.exe PID: {pid}")

    verifier = VTableVerifier(pid)

    try:
        if not verifier.attach():
            print("Failed to attach to process")
            return

        # Set hardware breakpoints (more reliable than software BP for attached process)
        print("\nSetting breakpoints on vtable functions:")

        # Use hardware breakpoints for key functions
        verifier.set_hardware_bp(PROCESS_CANDLE, slot=0)   # ProcessCandleData
        verifier.set_hardware_bp(FETCH_RECORDS, slot=1)    # FetchCandleRecords
        verifier.set_hardware_bp(LOAD_RAW, slot=2)         # LoadRawCandleData

        # Monitor for 60 seconds
        results = verifier.run_monitor(duration=60)

        # Save results
        verifier.save_results()

        # Summary
        print("\n" + "="*60)
        print("Summary")
        print("="*60)
        print(f"Total breakpoint hits: {len(results)}")

        if results:
            vtable_matches = sum(1 for r in results if r.get('vtable_match'))
            print(f"VTable matches: {vtable_matches}/{len(results)}")

            for r in results[:5]:
                print(f"\n  Function: {r['function']}")
                print(f"    this: {r['ecx_this']}")
                print(f"    VTable: {r['vtable_from_this']}")

    finally:
        verifier.cleanup()

    print("\nDone!")

if __name__ == '__main__':
    main()