#!/usr/bin/env python3
"""Export yesterday's K‑line data (both 1‑minute and 5‑minute periods) from isky.exe.

The UI now shows two buffers: a 1‑minute buffer (period == 1) and a 5‑minute
buffer (period == 5). The original script only processed period == 1, which is
why we only got a handful of records. This version:

* Still auto‑detects yesterday's date.
* Traverses all linked nodes (up to 100 nodes – increase if needed).
* Reads memory in safe chunks via ``read_buffer_all`` to avoid GetLastError 299.
* Collects **both** period 1 and period 5 records.
* Exports two CSV files – one for 1‑minute data and one for 5‑minute data.
* Leaves the data untouched (no price filtering) so high‑price contracts are
  retained.
"""

import struct
import csv
import logging
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter

try:
    import pymem
except ImportError:
    print("需要 pymem")
    exit(1)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

# ---------- Configuration ----------
TARGET_DATE = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
OUTPUT_DIR = Path(__file__).parent.parent.parent / "data" / "memory-data"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
TOTAL_READ_SIZE = 0x80000  # 512 KB – original size
CHUNK_SIZE = 0x10000       # 64 KB – safe chunk size
MAX_NODES = 100            # increase if the linked list is longer
# -----------------------------------

def read_buffer_all(pm, address, total_size=TOTAL_READ_SIZE, chunk_size=CHUNK_SIZE):
    """Read memory in small chunks to avoid GetLastError 299.
    Returns a ``bytes`` object whose length is ≤ ``total_size``.
    """
    data = bytearray()
    offset = 0
    while offset < total_size:
        try:
            chunk = pm.read_bytes(address + offset, chunk_size)
            data.extend(chunk)
        except Exception as e:
            logger.debug(f"Chunk read error at 0x{address + offset:X}: {e}")
        offset += chunk_size
    return bytes(data)

def read_ptr(pm, addr):
    return struct.unpack("<I", pm.read_bytes(addr, 4))[0]

def read_int(pm, addr):
    return struct.unpack("<i", pm.read_bytes(addr, 4))[0]

def parse_record(buf):
    """Parse a 41‑byte K‑line record.
    Returns a dict with the fields used later or ``None`` on failure.
    """
    try:
        instrument = buf[0:6].decode("gbk", errors="ignore").strip("\x00")
        ts = struct.unpack("<I", buf[6:10])[0]
        o = struct.unpack("<i", buf[10:14])[0] / 100.0
        h = struct.unpack("<i", buf[14:18])[0] / 100.0
        l = struct.unpack("<i", buf[18:22])[0] / 100.0
        c = struct.unpack("<i", buf[22:26])[0] / 100.0
        v = struct.unpack("<Q", buf[26:34])[0]
        return {
            "instrument": instrument,
            "timestamp": ts,
            "open": o,
            "high": h,
            "low": l,
            "close": c,
            "volume": v,
        }
    except Exception as e:
        logger.debug(f"Record parse error: {e}")
        return None

def export_yesterday():
    pm = pymem.Pymem("isky.exe")
    logger.info(f"PID: {pm.process_id}")

    # Locate main structures
    main_obj = read_ptr(pm, 0x00c90b34)
    variety_count = read_int(pm, main_obj + 0x60)
    variety_list = read_ptr(pm, main_obj + 0x94)
    logger.info(f"品种数量: {variety_count}")
    logger.info(f"目标日期: {TARGET_DATE}")

    # Separate containers for each period
    records_by_period = {1: [], 5: []}
    node_total = 0

    for i in range(variety_count):
        variety_ptr = read_ptr(pm, variety_list + i * 4)
        name = pm.read_bytes(variety_ptr + 8, 6).decode("gbk", errors="ignore").strip("\x00")
        logger.info(f"\n品种 '{name}'")

        ptr_1fc = read_ptr(pm, variety_ptr + 0x1fc)
        if not ptr_1fc:
            continue
        iVar1 = read_ptr(pm, ptr_1fc + 8)
        if not iVar1:
            continue
        head = read_ptr(pm, iVar1 + 0xc)
        if not head:
            continue

        visited = set()
        node = head
        while node and node not in visited and len(visited) < MAX_NODES:
            visited.add(node)
            next_node = read_ptr(pm, node)
            meta = read_ptr(pm, node + 8)
            node_total += 1

            if meta:
                period = pm.read_bytes(meta + 0x14, 1)[0]
                count = read_int(pm, meta + 0x18)
                buffer_addr = read_ptr(pm, meta + 0x24)
                logger.info(f"  Node[{len(visited)}] buffer=0x{buffer_addr:08X} period={period} count={count}")

                if period in (1, 5):  # we care about 1‑min and 5‑min buffers
                    raw = read_buffer_all(pm, buffer_addr)
                    for offset in range(0, len(raw), 41):
                        chunk = raw[offset: offset + 41]
                        if len(chunk) < 41:
                            break
                        rec = parse_record(chunk)
                        if not rec:
                            continue
                        dt = datetime.fromtimestamp(rec["timestamp"], tz=timezone.utc) + timedelta(hours=8)
                        date_str = dt.strftime("%Y-%m-%d")
                        if date_str == TARGET_DATE:
                            rec["datetime"] = dt.strftime("%Y-%m-%d %H:%M:%S")
                            rec["variety"] = name
                            records_by_period[period].append(rec)
            node = next_node

    pm.close_process()

    logger.info(f"遍历节点数: {node_total}")
    for p in records_by_period:
        logger.info(f"Period {p} 收集到的记录数: {len(records_by_period[p])}")

    # Export each period separately
    for period, recs in records_by_period.items():
        if not recs:
            logger.warning(f"Period {period} 没有找到昨天 ({TARGET_DATE}) 的数据")
            continue
        # 去重
        recs.sort(key=lambda x: x["datetime"])
        seen = set()
        unique = [r for r in recs if r["datetime"] not in seen and not seen.add(r["datetime"])]
        by_variety = Counter(r["variety"] for r in unique)
        logger.info(f"Period {period} 品种分布: {dict(by_variety)}")
        for variety_name, _ in by_variety.items():
            subset = [r for r in unique if r["variety"] == variety_name]
            csv_path = OUTPUT_DIR / f"isky_{period}min_{TARGET_DATE}_{variety_name}.csv"
            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=["datetime", "open", "high", "low", "close", "volume"])
                writer.writeheader()
                writer.writerows([
                    {
                        "datetime": r["datetime"],
                        "open": r["open"],
                        "high": r["high"],
                        "low": r["low"],
                        "close": r["close"],
                        "volume": r["volume"],
                    }
                    for r in subset
                ])
            logger.info(f"导出 {period}‑min {variety_name}: {csv_path} ({len(subset)} 条)")

    logger.info("完成!")

if __name__ == "__main__":
    export_yesterday()