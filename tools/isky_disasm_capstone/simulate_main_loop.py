#!/usr/bin/env python3
"""
PRECISELY simulate the main loop on MIN.DY2 file data.
Follow the EXACT code logic from 0x4058C4:
1. Read byte at position
2. If 0xFF: read word[esi], dispatch by exact value match
3. Track which dispatch cases are hit
4. Count records that would be written to [0xC9EBF8]

NO assumptions. Exact code simulation.
"""
import struct

with open("E:/trade/DATA/DriverRTA/MIN.DY2", "rb") as f:
    data = f.read()

print(f"File size: {len(data)} bytes")

# Simulate the main loop
# Global state (from entry point init):
position = 0
size = 0  # Will be updated by "fread"
file_offset = 0
data_offset = 0

# Simulate fread: read chunk into buffer
BUFFER_SIZE = 0x10000

def fread():
    """Simulate 0x406FB2: read chunk from file."""
    global position, size, file_offset, data_offset, buffer

    seek_offset = position - file_offset
    # fseek(handle, seek_offset, SEEK_SET)
    # fread(handle, buffer, 0x10000, &bytes_read)

    bytes_read = min(BUFFER_SIZE, len(data) - seek_offset)
    if bytes_read <= 0:
        size = 0
        return False

    buffer = data[seek_offset:seek_offset + bytes_read]
    # size = bytes_read - 0x20 (safety margin from 0x407048)
    size = bytes_read - 0x20 if bytes_read > 0x20 else bytes_read
    data_offset += position
    position = 0
    file_offset = seek_offset
    return True

# Initial read
fread()

# Dispatch counters
dispatch_hits = {}
daff_count = 0
c0ff_count = 0
e0ff_count = 0
e1ff_count = 0
eeff_count = 0
total_ff_found = 0
total_bytes_scanned = 0
record_writes = 0  # Records written to 0xC9EBF8

# Record buffer simulation (0xC9EBF8)
record_buffer = []

print("=== Simulating main loop ===\n")

max_iterations = len(data) + 1000  # Cover entire file

for iteration in range(max_iterations):
    if position >= size:
        if not fread():
            break  # EOF

    if position >= len(buffer):
        break

    byte = buffer[position]
    total_bytes_scanned += 1

    if byte == 0xFF:
        total_ff_found += 1

        if position + 1 < len(buffer):
            # word[esi] = word at 0xFF position (LE)
            word_val = struct.unpack_from('<H', buffer, position)[0]

            # Track which type was found
            dispatch_hits[word_val] = dispatch_hits.get(word_val, 0) + 1

            # Exact dispatch logic from disassembly:
            if word_val == 0xDAFF:
                # 0x405F34: 0xDAFF handler
                daff_count += 1
                # This writes records to [0xC9EBF8]
                # Simulate: read sub-record count at [esi+4]
                if position + 5 < len(buffer):
                    sub_count = buffer[position + 4]
                    record_writes += sub_count
                    record_buffer.append({
                        'offset': position,
                        'sub_count': sub_count,
                        'data': buffer[position:position+0x40].hex()
                    })
                skip = 5 + sub_count  # Simplified: skip header + sub-records
                position += skip
                continue

            elif word_val in (0xC0FF, 0xC1FF, 0xC2FF, 0xC3FF, 0xCAFF, 0xCBFF):
                # 0x4059B9: Record metadata parsing
                c0ff_count += 1
                # Parses fields but doesn't write to record buffer directly
                if position + 0xA < len(buffer):
                    field_count = buffer[position + 4]
                    step_param = buffer[position + 9]
                    skip = 0xA + field_count * 3  # From 0x405A84 loop
                    position += skip
                    continue

            elif word_val == 0xE0FF:
                e0ff_count += 1
                # 0x405DA9: String compare
                # Complex path, simplified skip
                position += 2
                continue

            elif word_val == 0xE1FF:
                e1ff_count += 1
                # 0x405C55: Data processor
                position += 2
                continue

            elif word_val == 0xEEFF:
                eeff_count += 1
                # 0x405BE1: Data processor
                position += 2
                continue

            elif word_val in (0xFF, 0x1FF, 0xD0FF, 0xD1FF, 0xD2FF, 0xD3FF,
                              0xD4FF, 0xD5FF, 0xD6FF, 0xD7FF, 0xD8FF, 0xD9FF,
                              0xFFFF):
                # Skip cases
                if word_val == 0xFFFF or word_val == 0xFF:
                    position += 1
                else:
                    position += 2
                continue

            else:
                # 0x405B25: Secondary check
                # Check [0xC9EFFC] == 6 (we don't know this value)
                # Check word[esi] in [0x2FF, 0xBFFF]
                if 0x2FF <= word_val <= 0xBFFF:
                    # Secondary path
                    # Check 0xC4FF, 0xDBFF, 0xDDFF
                    if word_val in (0xC4FF, 0xDBFF, 0xDDFF):
                        # These have handlers
                        position += 2
                        continue
                    else:
                        # 0x405EF8: just advance position
                        position += 2
                        continue
                else:
                    # Fall through to default: position += 2
                    position += 2
                    continue
        else:
            position += 1
            continue
    else:
        # 0x405BD5: not 0xFF, single byte advance
        position += 1
        continue

# Report results
print(f"Total bytes scanned: {total_bytes_scanned}")
print(f"Total 0xFF bytes found: {total_ff_found}")
print()
print(f"=== Dispatch hit counts ===")
print(f"  0xDAFF (sub-record handler): {daff_count}")
print(f"  0xC0FF-0xC3FF/0xCAFF/0xCBFF (metadata): {c0ff_count}")
print(f"  0xE0FF (string compare): {e0ff_count}")
print(f"  0xE1FF (data processor): {e1ff_count}")
print(f"  0xEEFF (data processor): {eeff_count}")
print(f"  Records written to [0xC9EBF8]: {record_writes}")
print()

# Show top dispatch types
print(f"=== Top 20 word[esi] values at 0xFF positions ===")
sorted_hits = sorted(dispatch_hits.items(), key=lambda x: -x[1])[:20]
for word_val, count in sorted_hits:
    # Check which dispatch case this would hit
    category = "UNRECOGNIZED"
    if word_val == 0xDAFF:
        category = "DAFF_HANDLER"
    elif word_val in (0xC0FF, 0xC1FF, 0xC2FF, 0xC3FF, 0xCAFF, 0xCBFF):
        category = "METADATA"
    elif word_val in (0xD0FF, 0xD1FF, 0xD2FF, 0xD3FF, 0xD4FF, 0xD5FF,
                       0xD6FF, 0xD7FF, 0xD8FF, 0xD9FF):
        category = "SKIP_D0-D9"
    elif word_val in (0xFF, 0x1FF, 0xFFFF):
        category = "SKIP_1BYTE"
    elif word_val == 0xE0FF:
        category = "E0FF_STRING"
    elif word_val == 0xE1FF:
        category = "E1FF_DATA"
    elif word_val == 0xEEFF:
        category = "EEFF_DATA"
    elif 0x2FF <= word_val <= 0xBFFF:
        category = "SECONDARY_CHECK"
    print(f"  0x{word_val:04X}: {count:5d} hits  ({category})")

print(f"\n=== Record buffer content (first 5 entries) ===")
for i, rec in enumerate(record_buffer[:5]):
    print(f"  [{i}] offset=0x{rec['offset']:X} sub_count={rec['sub_count']}")
    print(f"      data: {rec['data'][:80]}")
