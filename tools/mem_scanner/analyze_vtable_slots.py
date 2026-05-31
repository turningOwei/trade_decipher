#!/usr/bin/env python3
"""
Analyze vtable slot functions by reading them directly from isky.exe process memory.
For each slot, dump:
- First 64 bytes of code
- Cross-reference with decompiled functions
- Look for interesting patterns (string refs, data refs, known constants)
"""
import struct
import ctypes
import ctypes.wintypes as wt
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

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

def find_process(name):
    hSnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    pe32 = PROCESSENTRY32()
    pe32.dwSize = ctypes.sizeof(pe32)
    kernel32.Process32First(hSnap, ctypes.byref(pe32))
    while True:
        try:
            exe = pe32.sz_exeFile.decode('gbk', errors='ignore').strip()
            if name.lower() in exe.lower():
                kernel32.CloseHandle(hSnap)
                return pe32.th32ProcessID
        except: pass
        if kernel32.Process32Next(hSnap, ctypes.byref(pe32)) == 0:
            break
    kernel32.CloseHandle(hSnap)
    return None

# Vtable dumped from process memory at 0x00A0D328
VTABLE_ADDR = 0x00A0D328
VTABLE_SLOTS = {
    0x00: 0x00421AD0,
    0x04: 0x004258B0,
    0x08: 0x0041F7D0,
    0x0C: 0x00424950,
    0x10: 0x004208A0,
    0x14: 0x0041E6D0,
    0x18: 0x0041E8A0,
    0x1C: 0x0041EA70,
    0x20: 0x0041EC40,
    0x24: 0x0041EE10,
    0x28: 0x0041EFD0,
    0x2C: 0x0041F1A0,
    0x30: 0x004205B0,
    0x34: 0x004206B0,
    0x38: 0x00420A20,
    0x3C: 0x00420B90,
    0x40: 0x00420D00,
    0x44: 0x00420E70,
    0x48: 0x004211F0,
    0x4C: 0x00421360,
    0x50: 0x00421500,
    0x54: 0x004216A0,
    0x58: 0x00421830,
    0x5C: 0x004219C0,
    0x60: 0x00421B80,
    0x64: 0x00421D50,
    0x68: 0x00421EF0,
    0x6C: 0x00422090,
    0x70: 0x00422230,
    0x74: 0x004223D0,
    0x78: 0x00422570,
    0x7C: 0x00422710,
    0x80: 0x004228B0,
    0x84: 0x00422A50,
    0x88: 0x00422BF0,
    0x8C: 0x00422D90,
    0x90: 0x00422F30,
    0x94: 0x004230D0,
    0x98: 0x00423270,
    0x9C: 0x00423410,
    0xA0: 0x004235B0,
    0xA4: 0x00423750,
    0xA8: 0x004238F0,
    0xAC: 0x00423A90,
    0xB0: 0x00591DF0,  # Called at decompiled line 22704/22739
    0xB4: 0x005A9EA0,
    0xB8: 0x005A9EB0,  # Called at decompiled line 21584
    0xBC: 0x005AA120,
}

# Interesting constants to look for in function bodies
INTERESTING_CONSTS = {
    0x407BE67B: "AC/AD marker bytes",
    0x05B05B06: "COUNTER_STEP (DY2 counter)",
    0x00007080: "28800 (timezone offset seconds)",
    0x00000029: "Output stride (41 bytes)",
    0x00000028: "Input stride (40 bytes)",
    0x00400000: "Base counter reference",
    0x00000064: "100 (round number, maybe count)",
    0x00064000: "409600 (buffer size)",
    0x005A9EB0: "Slot 0xB8 function (self-ref?)",
    0x0041C290: "Core conversion function",
}

def main():
    pid = find_process('isky.exe')
    if not pid:
        pid = find_process('isky_unpacked.exe')
    if not pid:
        print('isky.exe not running')
        return
    print(f'PID: {pid}')

    hProcess = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)

    def read_mem(addr, size):
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t()
        if kernel32.ReadProcessMemory(hProcess, addr, buf, size, ctypes.byref(n_read)) == 0:
            return None
        return buf.raw[:n_read.value]

    def read_u32(addr):
        data = read_mem(addr, 4)
        return struct.unpack('<I', data)[0] if data else None

    cs = Cs(CS_ARCH_X86, CS_MODE_32)

    # Dump all vtable slot functions - first 80 bytes each, disassembled
    print("\n" + "="*80)
    print("VTable Slot Function Analysis")
    print("="*80)

    for slot_off, func_addr in sorted(VTABLE_SLOTS.items()):
        print(f"\n{'─'*80}")
        print(f"Slot +0x{slot_off:02X}: function at 0x{func_addr:08X}")
        print(f"{'─'*80}")

        # Read first 128 bytes
        code = read_mem(func_addr, 128)
        if not code:
            print("  [FAILED to read]")
            continue

        # Check for function prologue patterns
        if code[0] == 0x55 and code[1] == 0x8B:
            print("  Prologue: push ebp; mov ebp, esp (standard)")
        elif code[0] == 0x56 and code[1] == 0x8B:
            print("  Prologue: push esi; mov esi, ...")
        elif code[0] == 0x8B and code[1] == 0xFF:
            print("  Prologue: mov edi, edi (hot-patchable)")
        else:
            print(f"  Prologue: unusual (bytes: {code[0]:02x} {code[1]:02x})")

        # Disassemble first 30 instructions
        print("  Disassembly (first 30 insns):")
        try:
            insns = list(cs.disasm(code, func_addr))
            for insn in insns[:30]:
                op_str = insn.op_str
                # Highlight interesting operands
                highlight = ""
                for const, desc in INTERESTING_CONSTS.items():
                    if f"0x{const:x}" in op_str.lower() or f"{const}" in op_str:
                        highlight = f"  ; {desc}"
                        break
                if insn.mnemonic.startswith("call") or insn.mnemonic.startswith("jmp"):
                    highlight = "  ; CALL/JMP"
                elif insn.mnemonic.startswith("push") and "0x" in op_str:
                    # Check if pushed value is a string reference
                    try:
                        val = int(op_str.replace("0x", ""), 16)
                        if 0x00A0D000 <= val <= 0x00A10000:
                            str_data = read_mem(val, 64)
                            if str_data:
                                try:
                                    s = str_data.split(b'\x00')[0].decode('ascii', errors='replace')
                                    if s and len(s) > 2:
                                        highlight = f'  ; str: "{s[:40]}"'
                                except: pass
                    except: pass
                print(f"    {insn.address:08X}: {insn.mnemonic:<8s} {op_str:<30s}{highlight}")
        except Exception as e:
            print(f"    [Disasm error: {e}]")

        # Scan for references to interesting constants in first 256 bytes
        code_big = read_mem(func_addr, 256)
        if code_big and len(code_big) >= 4:
            found_refs = []
            for i in range(len(code_big) - 3):
                val = struct.unpack_from('<I', code_big, i)[0]
                for const, desc in INTERESTING_CONSTS.items():
                    if val == const:
                        found_refs.append((i, const, desc))
                        break
            if found_refs:
                print("  Interesting constants in function body:")
                for offset, const, desc in found_refs:
                    print(f"    +0x{offset:03X}: 0x{const:08X} ({desc})")

    kernel32.CloseHandle(hProcess)

if __name__ == '__main__':
    main()
