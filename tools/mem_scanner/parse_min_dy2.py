#!/usr/bin/env python3
"""
Parse MIN.DY2 file and export OHLCV candle data to CSV.

File structure (from reverse engineering of isky_unpacked.exe + data analysis):
  - 32-byte header: version=2, sep=0x5F5F5F5F, buf_size=65536, num_stocks=41,
    rec_size=1024, rec_bytes=16, data_size=5636608, data_type=2 (MIN)
  - Stock index: 28 bytes per stock (offset 0x20)
  - Zero-filled padding: 0x49C to 0x560200
  - Data region: from 0x560200

Candle record layout (45 bytes = 4-byte header + 41-byte record):
  4-byte header (BEFORE record start): step counter (increment: 95,443,718 = 0x05B05B06)
  +0:  AC (0xAC) or AD (0xAD) anchor byte
  +1..+3: 0x7B 0xE6 0x40 (constant marker, float32 = 7.202597)
  +4..+7: Open  (float32 LE)
  +8..+11: High (float32 LE)
  +12..+15: Low  (float32 LE)
  +16..+19: Close (float32 LE)
  +20..+23: Volume (float32 LE)
  +24..+27: Turnover/Amount (float32 LE)
  +28..+31: field_7 (float32 LE) — appears to be close * volume / close_range
  +32..+35: field_8 (float32 LE) — appears to be related to turnover
  +36..+39: field_9 (uint32 LE) — forward reference: next+1 counter high 3 bytes (integrity check)
  +40: padding byte

Time encoding (CONFIRMED from data analysis):
  - The 4-byte counter encodes ONLY the step index within the trading day.
  - step = counter // 95,443,718
  - Counter values exhibit byte-repetition patterns (0x11111111, 0x22222222, etc.)
    at multiples of 3 — this is a mathematical artifact of 0x05B05B06 multiplication.
  - AD records: counter starts at step 0 (09:30, market open)
  - AC records: counter uses the SAME step numbering (not offset)
  - The date is NOT encoded in the counter. Date comes from file modification time.

  Trading session: 09:30-11:30 (120 candles), 13:00-15:00 (120 candles)
  Total: 240 one-minute candles per full trading day.

AC vs AD distinction (CONFIRMED):
  - At the same step, AC and AD have DIFFERENT OHLC values.
  - This file contains partial trading data (steps 0-43 = 09:30-10:13).
  - AC and AD represent two different data views for the same time period.
  - The exact semantic difference requires the main isky.exe binary to decode.

Trailer field (+36) analysis (CONFIRMED):
  - trailer[i] = (counter[i+2] >> 8) & 0xFFFFFF) << 8
  - This is a forward reference / integrity check for a circular buffer.
  - NOT a date field. Last record has trailer=0x00000000 (end marker).
"""
import struct
import csv
import os
import datetime

MIN_DY2_PATH = "E:/trade/DATA/DriverRTA/MIN.DY2"
OUTPUT_CSV = "F:/code/trade_decipher/data/min_candles.csv"

AC_MARKER = bytes([0xac, 0x7b, 0xe6, 0x40])
AD_MARKER = bytes([0xad, 0x7b, 0xe6, 0x40])
DATA_START = 0x560200
RECORD_SIZE = 41  # bytes per record (without 4-byte header)
STRIDE = 41       # spacing between record starts
COUNTER_STEP = 95_443_718  # 0x05B05B06


def parse_stock_index(data):
    """Parse stock index from header region. Each entry is 28 bytes."""
    stocks = []
    offset = 0x20
    for i in range(41):
        rec_count = struct.unpack_from('<I', data, offset)[0]
        name_bytes = data[offset+12:offset+16]
        try:
            name = name_bytes.decode('gbk')
        except (UnicodeDecodeError, ValueError):
            name = name_bytes.hex()
        stocks.append({
            'index': i,
            'rec_count': rec_count,
            'name': name,
        })
        offset += 28
    return stocks


def find_all_candle_records(data):
    """Find all AC/AD candle records in the data region."""
    records = []
    pos = DATA_START

    while True:
        ac_idx = data.find(AC_MARKER, pos)
        ad_idx = data.find(AD_MARKER, pos)

        if ac_idx == -1 and ad_idx == -1:
            break

        if ac_idx == -1:
            idx, rtype = ad_idx, 'ad'
        elif ad_idx == -1:
            idx, rtype = ac_idx, 'ac'
        elif ac_idx < ad_idx:
            idx, rtype = ac_idx, 'ac'
        else:
            idx, rtype = ad_idx, 'ad'

        # Read 4-byte header (precedes the record at idx-4)
        header_le = struct.unpack_from('<I', data, idx - 4)[0]

        # Read record fields
        rec_data = data[idx:idx + RECORD_SIZE]
        open_val = struct.unpack_from('<f', rec_data, 4)[0]
        high_val = struct.unpack_from('<f', rec_data, 8)[0]
        low_val = struct.unpack_from('<f', rec_data, 12)[0]
        close_val = struct.unpack_from('<f', rec_data, 16)[0]
        volume = struct.unpack_from('<f', rec_data, 20)[0]
        turnover = struct.unpack_from('<f', rec_data, 24)[0]
        f7 = struct.unpack_from('<f', rec_data, 28)[0]
        f8 = struct.unpack_from('<f', rec_data, 32)[0]
        f9 = struct.unpack_from('<I', rec_data, 36)[0]  # uint32, not float

        records.append({
            'file_offset': idx,
            'type': rtype,
            'counter': header_le,
            'open': round(open_val, 2),
            'high': round(high_val, 2),
            'low': round(low_val, 2),
            'close': round(close_val, 2),
            'volume': round(volume, 2),
            'turnover': round(turnover, 2),
            'f7': round(f7, 2),
            'f8': round(f8, 2),
            'f9': f9,  # keep as uint32 (forward reference counter)
        })

        pos = idx + 1

    return records


def group_into_stocks(records):
    """
    Group records into stocks based on file offset gaps.
    Within a stock, records are contiguous (41-byte stride).
    Between stocks, there's a large gap in file offsets.
    """
    if not records:
        return []

    stocks = []
    current_stock = [records[0]]

    for i in range(1, len(records)):
        prev_offset = records[i-1]['file_offset']
        curr_offset = records[i]['file_offset']
        gap = curr_offset - prev_offset

        if gap > STRIDE + 100:
            stocks.append(current_stock)
            current_stock = [records[i]]
        else:
            current_stock.append(records[i])

    if current_stock:
        stocks.append(current_stock)

    return stocks


def step_to_time(step):
    """
    Convert step index to HH:MM within the trading day.

    Chinese A-share market:
    - Morning session: 09:30 - 11:30 (steps 0-119)
    - Afternoon session: 13:00 - 15:00 (steps 120-239)
    """
    morning_start = 9 * 60 + 30  # 09:30 = 570 min from midnight
    afternoon_start = 13 * 60     # 13:00 = 780

    if step < 120:
        total_minutes = morning_start + step
    else:
        total_minutes = afternoon_start + (step - 120)

    hours = total_minutes // 60
    minutes = total_minutes % 60
    return f"{hours:02d}:{minutes:02d}"


def counter_to_step(counter):
    """Extract step index from counter value using nearest-integer rounding.

    The counter accumulates a -1 rounding error per 3 steps due to
    how n * 0x05B05B06 is computed, so integer division undercounts.
    E.g. 0x11111111 / 95443718 = 2.99999999 → should be step 3, not 2.
    """
    return round(counter / COUNTER_STEP)


def get_file_date(filepath):
    """Get date from file modification time."""
    mtime = os.path.getmtime(filepath)
    dt = datetime.datetime.fromtimestamp(mtime)
    return dt.month, dt.day, dt


def write_csv(stocks, output_path, file_date=None):
    """Write all candle data to CSV."""
    if file_date:
        month, day, dt = file_date
        date_str = f"{month:02d}{day:02d}"
    else:
        date_str = "??????"

    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow([
            'stock_group', 'candle_index', 'record_type',
            'step', 'time', 'date',
            'open', 'high', 'low', 'close',
            'volume', 'turnover',
            'counter_hex', 'file_offset'
        ])

        total_candles = 0
        for stock_idx, records in enumerate(stocks):
            stock_label = f"stock_{stock_idx + 1}"

            for rec_idx, rec in enumerate(records):
                step = counter_to_step(rec['counter'])
                time_label = step_to_time(step)

                writer.writerow([
                    stock_label,
                    rec_idx,
                    rec['type'],
                    step,
                    time_label,
                    date_str,
                    rec['open'],
                    rec['high'],
                    rec['low'],
                    rec['close'],
                    rec['volume'],
                    rec['turnover'],
                    f"0x{rec['counter']:08X}",
                    f"0x{rec['file_offset']:06X}",
                ])
                total_candles += 1

    return total_candles


def main():
    print(f"Reading {MIN_DY2_PATH}...")
    with open(MIN_DY2_PATH, "rb") as f:
        data = f.read()
    print(f"  File size: {len(data):,} bytes ({len(data)/1024/1024:.2f} MB)")

    # Parse header
    version, sep, buf_size, num_stocks, rec_size, rec_bytes, data_size, data_type = \
        struct.unpack_from('<IIIIIIII', data, 0)
    type_names = {1: 'DAY', 2: 'MIN', 5: '5MIN', 8: 'DETAIL', 9: 'ORDER', 16: 'TRANSACTION'}
    print(f"  Version: {version}, Type: {type_names.get(data_type, str(data_type))}")
    print(f"  Stocks: {num_stocks}, Rec size: {rec_size}, Data size: {data_size}")

    # Parse stock index
    stocks_info = parse_stock_index(data)
    print(f"\nStock Index:")
    for s in stocks_info:
        if s['rec_count'] > 0:
            print(f"  [{s['index']:2d}] {s['name']:>8s}  records={s['rec_count']}")

    # Find all candle records
    print(f"\nScanning for candle records from 0x{DATA_START:06X}...")
    records = find_all_candle_records(data)
    print(f"  Found {len(records)} records")
    ac_count = sum(1 for r in records if r['type'] == 'ac')
    ad_count = sum(1 for r in records if r['type'] == 'ad')
    print(f"  AC: {ac_count}, AD: {ad_count}")

    # Group into stocks
    stock_groups = group_into_stocks(records)
    print(f"  Detected {len(stock_groups)} stock groups:")
    for i, grp in enumerate(stock_groups):
        ac_n = sum(1 for r in grp if r['type'] == 'ac')
        ad_n = sum(1 for r in grp if r['type'] == 'ad')
        steps = [counter_to_step(r['counter']) for r in grp]
        prices = [r['close'] for r in grp]
        print(f"    Group {i+1}: {len(grp)} records (AC={ac_n}, AD={ad_n}), "
              f"steps {min(steps)}-{max(steps)}, "
              f"close range: {min(prices):.0f}-{max(prices):.0f}")

    # Get file date
    file_date = get_file_date(MIN_DY2_PATH)
    print(f"  File date: {file_date[2].strftime('%Y-%m-%d')}")

    # Write CSV
    print(f"\nWriting CSV to {OUTPUT_CSV}...")
    total = write_csv(stock_groups, OUTPUT_CSV, file_date)
    print(f"  Wrote {total} candle records")
    print("Done!")


if __name__ == '__main__':
    main()
