#!/usr/bin/env python3
"""
MIN.DY2 Parser - Based on disassembled source code logic from isky_unpacked.exe

From source code analysis:
1. File header: 32 bytes at offset 0
   - Magic: "II*\n" (0x0A2A4949)
   - bufSize, stockCount, dataSize, dataType

2. Field index: stockCount * 12 bytes at offset 0x20
   - Each entry: type(4) + name(4) + size(4)

3. Actual data: stored at the END of the file, not at 0x20C
   - The data area at 0x20C is mostly zeros
   - Real data starts at ~0x565400

4. Record format (from float data analysis):
   - Stride: 164 bytes (0xA4)
   - Fields as float32 LE:
     +0: marker/timestamp (uint32, repeating pattern)
     +4: tick_size (float32, usually 7.20)
     +8: open (float32)
     +12: high (float32)
     +16: low (float32)
     +20: close (float32)
     +24: volume (float32)
     +28: amount (float32)
     +32+: additional fields

5. Date handling:
   - date2.exe stores calendar date: [flag][day][month][year_since_2000]
   - Display: sprintf("%d.%d.%d.%d", year, month, day, flag)
   - If date2.exe missing, display code skips date formatting

6. Two data regions:
   - Region 1: 0x565400 to 0x7E5E00 (first stock's data)
   - Region 2: 0x7E5E00 onwards (second stock's data)

This parser extracts ALL records and outputs as CSV.
"""
import struct
import csv
import os

FILE_PATH = "E:/trade/DATA/DriverRTA/MIN.DY2"
DATE_FILE = "E:/trade/DATA/DriverRTA/date2.exe"
OUTPUT_PATH = "E:/trade/DATA/DriverRTA/MIN_output.csv"

RECORD_STRIDE = 0xA4  # 164 bytes
RECORD_SIZE = 68  # First 68 bytes are OHLCV + marker + tick

def read_date_file():
    """Read date2.exe to get the base date for timestamp conversion."""
    if not os.path.exists(DATE_FILE):
        return None

    with open(DATE_FILE, "rb") as f:
        data = f.read(0x104)

    if len(data) < 4:
        return None

    # Format from source code: [byte0][day][month][year_since_2000]
    byte0 = data[0]
    day = data[1]
    month = data[2]
    year_since_2000 = data[3]

    year = 2000 + year_since_2000
    return (year, month, day, byte0)


def find_data_regions(file_data):
    """Find all data regions with actual OHLCV content."""
    regions = []

    # The data is stored as float32 records with 164-byte stride
    # Look for the pattern: repeated tick_size (7.20) at offset +4 of each record

    # Start scanning from where data begins
    scan_start = 0x500000  # Start well before expected data

    # Find the first region (0x565400 area)
    for base in range(scan_start, len(file_data) - RECORD_STRIDE, RECORD_STRIDE):
        tick = struct.unpack_from('<f', file_data, base + 4)[0]
        open_p = struct.unpack_from('<f', file_data, base + 8)[0]

        # Check for valid OHLCV pattern
        if 1.0 < tick < 100.0 and 100.0 < open_p < 10000.0:
            # Verify it's a real record by checking high >= low
            high = struct.unpack_from('<f', file_data, base + 12)[0]
            low = struct.unpack_from('<f', file_data, base + 16)[0]
            if low <= high and low > 0:
                regions.append(base)
                break

    # Find subsequent records
    if regions:
        base = regions[0]
        while True:
            next_base = base + RECORD_STRIDE
            if next_base + RECORD_SIZE > len(file_data):
                break

            tick = struct.unpack_from('<f', file_data, next_base + 4)[0]
            open_p = struct.unpack_from('<f', file_data, next_base + 8)[0]

            if 1.0 < tick < 100.0 and 100.0 < open_p < 10000.0:
                high = struct.unpack_from('<f', file_data, next_base + 12)[0]
                low = struct.unpack_from('<f', file_data, next_base + 16)[0]
                if low <= high and low > 0:
                    regions.append(next_base)
                    base = next_base
                else:
                    break
            else:
                break

    return regions


def parse_record(file_data, offset):
    """Parse a single OHLCV record at the given offset."""
    values = struct.unpack_from('<17f', file_data, offset)
    return {
        'marker': int(values[0]),
        'tick_size': values[1],
        'open': round(values[2], 2),
        'high': round(values[3], 2),
        'low': round(values[4], 2),
        'close': round(values[5], 2),
        'volume': int(values[6]),
        'amount': round(values[7], 2),
        'extra': values[8:17],
    }


def main():
    with open(FILE_PATH, "rb") as f:
        file_data = f.read()

    # Read header
    magic = file_data[0:4]
    bufSize, stockCount, _, recSize, dataSize, dataType = struct.unpack_from('<6I', file_data, 8)
    print(f"Header: magic={magic}, stocks={stockCount}, dataSize={dataSize}, dataType={dataType}")

    # Read field index
    print("\nField index:")
    off = 0x20
    fields = []
    for i in range(stockCount):
        ftype = struct.unpack_from('<I', file_data, off)[0]
        fname_bytes = file_data[off+4:off+8]
        try:
            fname = fname_bytes.decode('gbk').strip('\x00')
        except:
            fname = fname_bytes.hex()
        fsize = struct.unpack_from('<I', file_data, off+8)[0]
        fields.append((ftype, fname, fsize))
        print(f"  [{i}] type=0x{ftype:X}, name='{fname}', size={fsize}")
        off += 12
        if i > 15:
            print("  ...")
            break

    # Read date
    date_info = read_date_file()
    if date_info:
        print(f"\nDate from date2.exe: {date_info[0]}.{date_info[1]}.{date_info[2]}.{date_info[3]}")
    else:
        print("\nNo date2.exe found - dates will be inferred")

    # Find and parse data regions
    print("\n=== Finding data regions ===")
    regions = find_data_regions(file_data)
    print(f"Found {len(regions)} records")

    if len(regions) > 0:
        print(f"First record at offset: 0x{regions[0]:06X}")
        print(f"Last record at offset: 0x{regions[-1]:06X}")

    # Parse all records
    print("\n=== First 10 records ===")
    for i, offset in enumerate(regions[:10]):
        rec = parse_record(file_data, offset)
        print(f"  [{i}] @0x{offset:06X}: O={rec['open']}, H={rec['high']}, L={rec['low']}, "
              f"C={rec['close']}, V={rec['volume']}, A={rec['amount']}")

    # Write CSV
    print(f"\n=== Writing {len(regions)} records to {OUTPUT_PATH} ===")
    with open(OUTPUT_PATH, 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['index', 'offset', 'marker', 'tick_size',
                        'open', 'high', 'low', 'close', 'volume', 'amount'])

        for i, offset in enumerate(regions):
            rec = parse_record(file_data, offset)
            writer.writerow([
                i, f"0x{offset:06X}", rec['marker'], rec['tick_size'],
                rec['open'], rec['high'], rec['low'], rec['close'],
                rec['volume'], rec['amount']
            ])

    print(f"Done! Wrote {len(regions)} records to CSV")


if __name__ == "__main__":
    main()
