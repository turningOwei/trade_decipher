#!/usr/bin/env python3
"""
根据源码分析的直接数据获取。

从源码已知的关键全局变量：
  0xC9EF50 - MIN 数据缓冲区指针（parser 0x409E66 在 0xA3AC 设置）
  0xC9EF24 - 记录数量（parser 在 0xA368 设置）
  0xC9EF28 - MIN flag（parser 在 0xA36D 设置）
  0xC9EF54 - 字段索引计数（parser 在 0xA3D0 设置）
  0xC9EF58 - 数据大小（parser 在 0xA3D8 设置）

直接读取这些变量，然后从缓冲区取数据。不扫描，不搜索。
"""
import ctypes
import ctypes.wintypes
import struct
import csv

OpenProcess = ctypes.windll.kernel32.OpenProcess
ReadProcessMemory = ctypes.windll.kernel32.ReadProcessMemory
CloseHandle = ctypes.windll.kernel32.CloseHandle
CreateToolhelp32Snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot
Process32First = ctypes.windll.kernel32.Process32First
Process32Next = ctypes.windll.kernel32.Process32Next

PROCESS_ALL_ACCESS = 0x1F0FFF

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

def read_ptr(hProcess, addr):
    """Read a pointer value (DWORD for 32-bit)."""
    buf = ctypes.create_string_buffer(4)
    bytes_read = ctypes.c_size_t(0)
    ret = ReadProcessMemory(hProcess, ctypes.c_void_p(addr), buf, 4, ctypes.byref(bytes_read))
    if ret and bytes_read.value == 4:
        return struct.unpack('<I', buf.raw)[0]
    return None

def read_bytes(hProcess, addr, size):
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ret = ReadProcessMemory(hProcess, ctypes.c_void_p(addr), buf, size, ctypes.byref(bytes_read))
    if ret and bytes_read.value > 0:
        return buf.raw[:bytes_read.value]
    return None

def main():
    print("=" * 70)
    print("根据源码逻辑直接获取 MIN.DY2 数据")
    print("=" * 70)

    pid = find_pid("isky.exe")
    if pid == 0:
        print("isky.exe 未运行!")
        return

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print("OpenProcess 失败!")
        return

    # ====== 步骤1：读取全局变量 ======
    print("\n=== 读取 parser 全局变量 ===")

    globals_to_read = {
        "0xC9EF50 (MIN buf ptr)": 0xC9EF50,
        "0xC9EF24 (record count)": 0xC9EF24,
        "0xC9EF28 (MIN flag)": 0xC9EF28,
        "0xC9EF54 (field index count)": 0xC9EF54,
        "0xC9EF58 (data size)": 0xC9EF58,
        "0xC9EF1C (byte swap flag)": 0xC9EF1C,
        "0xC9EB58 (data buffer)": 0xC9EB58,
        "0xC9EB60 (position)": 0xC9EB60,
        "0xC9EB64 (data size limit)": 0xC9EB64,
        "0xC9EB68 (file offset)": 0xC9EB68,
        "0xC9EBF8 (record buf)": 0xC9EBF8,
    }

    values = {}
    for name, addr in globals_to_read.items():
        val = read_ptr(hProcess, addr)
        if val is not None:
            values[addr] = val
            print(f"  {name} = 0x{val:08X} ({val})")
        else:
            print(f"  {name} = READ FAILED")

    # ====== 步骤2：从 MIN 数据缓冲区读取记录 ======
    buf_ptr = values.get(0xC9EF50)
    if buf_ptr and buf_ptr != 0:
        print(f"\n=== MIN 数据缓冲区 @ 0x{buf_ptr:08X} ===")

        # Read header of the buffer
        header = read_bytes(hProcess, buf_ptr, 256)
        if header:
            print(f"  前 64 字节 hex: {header[:64].hex(' ')}")

            # Check for magic bytes
            if header[:4] == b'\x5f\x5f\x5f\x5f':
                print("  Magic: ____ (DY2 format)")
            elif header[:4] == b'\x02\x00\x00\x00':
                print("  Version: 2")

            # Try to parse as DY2 header
            version = struct.unpack_from('<I', header, 0)[0]
            magic = struct.unpack_from('<I', header, 4)[0]
            flags = struct.unpack_from('<I', header, 8)[0]
            field_count = struct.unpack_from('<I', header, 12)[0]
            field_idx_size = struct.unpack_from('<I', header, 16)[0]
            data_type = struct.unpack_from('<I', header, 20)[0]
            data_offset = struct.unpack_from('<I', header, 24)[0]
            data_regions = struct.unpack_from('<I', header, 28)[0]

            print(f"  version={version}, magic=0x{magic:08X}")
            print(f"  field_count={field_count}, field_idx_size={field_idx_size}")
            print(f"  data_type={data_type}, data_offset=0x{data_offset:06X}")
            print(f"  data_regions={data_regions}")

            # Data starts at data_offset from buffer base
            data_start = buf_ptr + data_offset
            print(f"\n  Data area starts at 0x{data_start:08X}")

            # Read first 500 bytes of data area
            data_area = read_bytes(hProcess, data_start, 500)
            if data_area:
                print(f"  Data area first 256 bytes:")
                for i in range(0, min(256, len(data_area)), 16):
                    h = data_area[i:i+16].hex(' ')
                    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data_area[i:i+16])
                    print(f"    0x{data_start+i:08X}: {h:<48s} {a}")

                # Check for 0xFF markers
                ff_positions = [i for i in range(len(data_area)) if data_area[i] == 0xFF]
                if ff_positions:
                    print(f"\n  0xFF markers found at offsets: {[hex(p) for p in ff_positions[:20]]}")
                    for ff_pos in ff_positions[:10]:
                        if ff_pos + 2 <= len(data_area):
                            ff_type = struct.unpack_from('<H', data_area, ff_pos)[0]
                            print(f"    0x{ff_pos:04X}: type=0x{ff_type:04X}")

                # Search for anchor patterns in data area
                ac_pos = data_area.find(b'\xac\x7b\xe6\x40')
                ad_pos = data_area.find(b'\xad\x7b\xe6\x40')
                if ac_pos != -1:
                    print(f"\n  ac anchor at data offset +{ac_pos} (0x{ac_pos:04X})")
                    rec = data_area[ac_pos:ac_pos+41]
                    if len(rec) == 41:
                        f_open = struct.unpack_from('<f', rec, 4)[0]
                        f_high = struct.unpack_from('<f', rec, 8)[0]
                        f_low = struct.unpack_from('<f', rec, 12)[0]
                        f_close = struct.unpack_from('<f', rec, 16)[0]
                        print(f"  O={f_open:.2f} H={f_high:.2f} L={f_low:.2f} C={f_close:.2f}")
                        print(f"  Full record: {rec.hex(' ')}")

    # ====== 步骤3：检查 record buffer (0xC9EBF8) ======
    rec_buf = values.get(0xC9EBF8)
    if rec_buf and rec_buf != 0:
        print(f"\n=== Record buffer @ 0x{rec_buf:08X} ===")
        rec_data = read_bytes(hProcess, rec_buf, 200)
        if rec_data:
            print(f"  {rec_data[:128].hex(' ')}")

    # ====== 步骤4：检查数据缓冲区本身 (0xC9EB58) ======
    data_buf = values.get(0xC9EB58)
    data_size = values.get(0xC9EB64)
    if data_buf and data_size:
        print(f"\n=== Data buffer @ 0x{data_buf:08X}, size={data_size} ===")
        # Read first part
        buf_data = read_bytes(hProcess, data_buf, min(data_size, 512))
        if buf_data:
            print(f"  First 256 bytes:")
            for i in range(0, min(256, len(buf_data)), 16):
                h = buf_data[i:i+16].hex(' ')
                a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in buf_data[i:i+16])
                print(f"    0x{data_buf+i:08X}: {h:<48s} {a}")

            # Search for anchors
            ac_p = buf_data.find(b'\xac\x7b\xe6\x40')
            ad_p = buf_data.find(b'\xad\x7b\xe6\x40')
            if ac_p != -1:
                print(f"  ac anchor at +{ac_p}")
            if ad_p != -1:
                print(f"  ad anchor at +{ad_p}")

    CloseHandle(hProcess)

if __name__ == '__main__':
    main()
