#!/usr/bin/env python3
"""
Real-time MIN.DY2 candle monitor.
Polls the file for changes and displays the latest candle data.

Usage:
  python watch_candles.py              # default: poll every 1s
  python watch_candles.py --interval 2 # poll every 2s
  python watch_candles.py --file 5MIN.DY2
"""
import struct
import os
import sys
import time
import datetime
import argparse

MIN_DY2_PATH = "E:/trade/DATA/DriverRTA/MIN.DY2"
AC_MARKER = bytes([0xac, 0x7b, 0xe6, 0x40])
AD_MARKER = bytes([0xad, 0x7b, 0xe6, 0x40])
COUNTER_STEP = 95_443_718
DATA_START = 0x560200


def step_to_time(step):
    if step < 120:
        mins = 570 + step
    else:
        mins = 780 + (step - 120)
    return f"{mins//60:02d}:{mins%60:02d}"


def read_file_safe(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except (PermissionError, FileNotFoundError) as e:
        return None


def extract_candles(data):
    """Extract all candle records, grouped by stock."""
    # AD records
    pos = DATA_START
    stocks_ad = []
    current = []
    while True:
        idx = data.find(AD_MARKER, pos)
        if idx == -1:
            break
        if current and (idx - current[-1]["offset"]) > 100:
            stocks_ad.append(current)
            current = []
        counter = struct.unpack_from("<I", data, idx - 4)[0]
        step = round(counter / COUNTER_STEP)
        rec = data[idx : idx + 41]
        current.append(
            {
                "offset": idx,
                "step": step,
                "counter": counter,
                "open": round(struct.unpack_from("<f", rec, 4)[0], 2),
                "high": round(struct.unpack_from("<f", rec, 8)[0], 2),
                "low": round(struct.unpack_from("<f", rec, 12)[0], 2),
                "close": round(struct.unpack_from("<f", rec, 16)[0], 2),
                "volume": round(struct.unpack_from("<f", rec, 20)[0], 2),
                "turnover": round(struct.unpack_from("<f", rec, 24)[0], 2),
            }
        )
        pos = idx + 1
    if current:
        stocks_ad.append(current)

    # AC records
    pos = DATA_START
    stocks_ac = []
    current = []
    while True:
        idx = data.find(AC_MARKER, pos)
        if idx == -1:
            break
        if current and (idx - current[-1]["offset"]) > 100:
            stocks_ac.append(current)
            current = []
        counter = struct.unpack_from("<I", data, idx - 4)[0]
        step = round(counter / COUNTER_STEP)
        rec = data[idx : idx + 41]
        current.append(
            {
                "offset": idx,
                "step": step,
                "close": round(struct.unpack_from("<f", rec, 16)[0], 2),
            }
        )
        pos = idx + 1
    if current:
        stocks_ac.append(current)

    return stocks_ad, stocks_ac


def display(snap, prev_snap, file_mtime, interval):
    stocks_ad, stocks_ac = snap
    prev_ad, prev_ac = prev_snap if prev_snap else ([], [])

    now = datetime.datetime.now().strftime("%H:%M:%S")
    mtime_str = datetime.datetime.fromtimestamp(file_mtime).strftime("%H:%M:%S")

    # Check for new data
    new_candles = 0
    if prev_ad:
        for i, ad_list in enumerate(stocks_ad):
            prev_count = len(prev_ad[i]) if i < len(prev_ad) else 0
            new_candles += max(0, len(ad_list) - prev_count)

    # Clear screen / print header
    print(f"\n{'='*70}")
    print(f"  MIN.DY2 Real-time Monitor  [{now}]  File updated: {mtime_str}")
    if new_candles > 0:
        print(f"  *** NEW: +{new_candles} candles ***")
    print(f"{'='*70}")

    total = sum(len(s) for s in stocks_ad) + sum(len(s) for s in stocks_ac)
    print(f"  Total candles: {total}  |  Stocks: {len(stocks_ad)}")
    print()

    for i, (ad_list, ac_list) in enumerate(zip(stocks_ad, stocks_ac)):
        latest_ad = ad_list[-1]
        latest_ac = ac_list[-1] if ac_list else None
        ad_t = step_to_time(latest_ad["step"])
        ac_t = step_to_time(latest_ac["step"]) if latest_ac else "--:--"

        prev_ad_close = None
        prev_ac_close = None
        if prev_ad and i < len(prev_ad) and prev_ad[i]:
            prev_ad_close = prev_ad[i][-1]["close"]
        if prev_ac and i < len(prev_ac) and prev_ac[i]:
            prev_ac_close = prev_ac[i][-1]["close"]

        # Price change
        ad_change = latest_ad["close"] - prev_ad_close if prev_ad_close is not None else 0
        ad_sign = "+" if ad_change > 0 else ""
        ad_arrow = "▲" if ad_change > 0 else "▼" if ad_change < 0 else "─"

        ac_change = latest_ac["close"] - prev_ac_close if prev_ac_close is not None else 0
        ac_sign = "+" if ac_change > 0 else ""
        ac_arrow = "▲" if ac_change > 0 else "▼" if ac_change < 0 else "─"

        print(f"  Stock {i+1}:")
        print(
            f"    AD: {len(ad_list):>3} candles  latest={ad_t}"
            f"  O={latest_ad['open']:>8.0f} H={latest_ad['high']:>8.0f}"
            f" L={latest_ad['low']:>8.0f} C={latest_ad['close']:>8.0f}"
            f" V={latest_ad['volume']:>10.0f}  {ad_arrow} {ad_sign}{ad_change:.0f}"
        )
        if latest_ac:
            print(
                f"    AC: {len(ac_list):>3} candles  latest={ac_t}"
                f"  C={latest_ac['close']:>8.0f}  {ac_arrow} {ac_sign}{ac_change:.0f}"
            )
        print()

    print(f"  Polling every {interval}s... (Ctrl+C to stop)")


def main():
    parser = argparse.ArgumentParser(description="Real-time MIN.DY2 candle monitor")
    parser.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds")
    parser.add_argument("--file", type=str, default=None, help="DY2 file path")
    args = parser.parse_args()

    filepath = args.file or MIN_DY2_PATH
    if not os.path.exists(filepath):
        print(f"Error: {filepath} not found")
        sys.exit(1)

    prev_snap = None

    try:
        while True:
            data = read_file_safe(filepath)
            if data is None:
                time.sleep(args.interval)
                continue

            file_mtime = os.path.getmtime(filepath)
            snap = extract_candles(data)

            display(snap, prev_snap, file_mtime, args.interval)
            prev_snap = snap

            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n\nStopped.")


if __name__ == "__main__":
    main()
