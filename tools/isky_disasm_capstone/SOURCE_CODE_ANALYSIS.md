# Complete Data Flow Analysis from Source Code

## File Structure (MIN.DY2)
```
+0x00: version = 2
+0x04: magic "____" (0x5F5F5F5F)
+0x08: flags (0x00010000)
+0x0C: field count = 41
+0x10: field index size = 1024 (0x400)
+0x14: unknown = 16
+0x18: DATA OFFSET = 0x560200 (where actual data area begins)
+0x1C: data region count = 2

Field Index: at offset 0x20 (41 entries × 12 bytes each = 0x1F4 bytes)
Data Area: at offset 0x560200 (21,583,872 bytes = ~20.6 MB)
Total File: 0x866000 bytes (8,806,400 bytes = 8,600 KB)
```

## Key Global Variables
| Address | Purpose | Set By |
|---------|---------|--------|
| 0xC9EF24 | Record count | Parser 0x409E66 at 0xA368 |
| 0xC9EF28 | MIN flag (=1) | Parser 0x409E66 at 0xA36D |
| 0xC9EF50 | Buffer pointer (points to data area) | Parser 0x409E66 at 0xA3AC |
| 0xC9EF54 | Field index count | Parser 0x409E66 at 0xA3D0 |
| 0xC9EF58 | Data size | Parser 0x409E66 at 0xA3D8 |
| 0xC9EB48-50 | Stock metadata | Main processor 0x4058AD |
| 0xC9EB58 | File data pointer | Internal |
| 0xC9EB60 | Current position in data | Main processor 0x4058AD (loop counter) |
| 0xC9EB64 | Data size limit | Internal |
| 0xC9EEA8 | Lookup tables for extraction | Bit-stream decompression |
| 0xC9EEF4 | File handle | File loader 0x409CE1 |
| 0xC9EF1C | Byte-swap flag (1=MM format) | Magic check 0x40A4EE |
| 0xC9EF20 | File counter | File loader loop |
| 0xC9EF28 | MIN flag | Parser 0x409E66 |
| 0xC9EEF4 | File handle | File loader |

## Function Call Chain (Source Code Logic)

### 1. File Loading (0x409CE1)
```
0x409CE1: push esi; push edi; xor edi,edi
  - File object at 0xC9E9F8
  - Creates file object via [0xA0A6F4]
  - Opens file via [0xA0A6F0]
  - Calls 0x409D30 (file read loop)
  - Closes file via [0xA0A6EC]
```

### 2. File Reading Loop (0x409D30-0x409E63)
```
0x409D30: Reads file in chunks
  - Seek via [0xCA15CC] at 0x9D49
  - Read via [0xCA15D0] at 0x9D5F
  - Loop: seek → read → advance position
  - After read: calls 0x40A4EE (magic check) at 0x9D8E
  - Then calls 0x409E66 (parser) at 0x9DA9
  - Increments file counter: inc [0xC9EF20] at 0x9DB9
  - Checks MIN flag: cmp [0xC9EF28], 1 at 0x9DBF
```

### 3. Parser (0x409E66-0xA4A8)
```
0x409E66: Initialize globals
  - Sets many globals to 0 (0xCA15C8, 0xCA15C0, 0xC9EED0, etc.)
  - Constructs "MM" string, checks file magic at 0x9EEC-0x9F2E
  - If MM magic: sets 0xC9EF1C=1, byte-swaps field index
  - Reads file size via seek at 0x9F9F
  - Parses field index in loop (0x9FE1-0xA461)
  - Type dispatch for field values
  - At 0xA368: mov [0xC9EF24], eax  ← RECORD COUNT
  - At 0xA36D: mov [0xC9EF28], 1    ← MIN FLAG
  - At 0xA3AC: mov [0xC9EF50], eax  ← BUFFER POINTER
  - At 0xA3D8: mov [0xC9EF58], eax  ← DATA SIZE
  - Calls 0x409C0E (post-parse processing) at 0xA490
  - RET at 0xA4A8
```

### 4. Main Processing Loop (0x4058AD-0x405DFD)
```
This is THE KEY function. It:

A) Loop at 0x4058C4:
   - edi = [ebp+0x10] (argument, type selector)
   - Check: [0xC9EB60] < [0xC9EB64] (position < size)
   - Read byte: [0xC9EB58 + 0xC9EB60] (data[position])
   - If byte == 0xFF: parse record marker

B) Record marker dispatch (0x40592D-0x405B25):
   - Checks marker types: 0xD8FF, 0xD3FF, 0xC9FF, 0xC0FF-0xC3FF,
     0xCAFF, 0xCBFF, 0xD0FF-0xD9FF, 0xDAFF, 0xE0FF, 0xE1FF, 0xEEFF, 0xFFFF
   - For each type: extract record metadata (type, size, fields)
   - At 0x405A2A: mov [edi+0x24], eax (record stride)

C) Embedded file detection (0x405CA7-0x405CC3):
   - Scans for "II*" or "MM*" magic
   - If found: calls 0x409CE1 (file loader) at 0x405CD7

D) Type-1 processing (0x405D30-0x405D4E):
   - If [ebp-0x6C] == 1: calls 0x406084 (data processor)
   - Passes buffer pointers from [0xC9EBF0], [0xC9EB60]

E) Type-6 processing (0x405D50-0x405D91):
   - If [ebp-0x6C] == 6: calls 0x4060CF (record parser)
   - **CRITICAL**: passes [0xC9EF50 + esi] (buffer pointer + offset)
   - Then calls 0x406084 with result
   - [0xC9EF50] is the buffer pointer set by parser at 0xA3AC

F) Loop continuation (0x405D96-0x405DA4):
   - [0xC9EB60] += ebx + 2 (advance position)
   - jmp 0x4058C4 (back to loop)
```

### 5. Record Marker Parser (0x4060CF-0x40624B)
```
0x4060CF: Parse record markers from data stream
  - Reads 0xFF marker bytes
  - Type dispatch: 0xD2FF, 0xC2FF, 0xC0FF, 0xC1FF, 0xC3FF,
    0xD0FF-0xD9FF, 0xFFFF
  - Extracts: record type, size, field count, data offset
  - Returns: parsed record metadata in [esi] structure
```

### 6. Data Processing (0x406084-0x4060CC)
```
0x406084: Set processing parameters
  - [0xC9EB84-87]: type flags
  - [0xC9ED78]: parameter
  - [0xC9EB94]: parameter
```

### 7. Bit-Stream Extraction Pipeline (0x408xxx)
```
Function 0x408E3C (MIN handler):
  - Calls 0x4090CA (bit-stream decompression) ×2 with 3-bit, 2-bit fields
  - Calls 0x409A8E (bit extraction) to flush bit buffer
  - Uses [0xC9EEA8] lookup tables for values

Function 0x4086AB / 0x408996 (jump table handlers):
  - Huffman-like bit extraction
  - Read byte from context buffer [esi+0x30 + edx + 2]
  - XOR with shifted value from [esi+0x40]
  - AND with mask from [esi+0x4C] → lookup index
  - Word lookup from [ecx + eax*2] → decoded value
  - Writes WORD to output buffer

Function 0x408FA9 (post-extraction):
  - Writes word to [esi + edx*2] (output buffer)
  - Writes byte to [esi + edi] (secondary buffer)
  - Increments counter at [eax+0x1698]
```

## Critical Data Flow Connections

1. **Parser sets 0xC9EF50** (buffer pointer at 0xA3AC)
2. **Main processor reads 0xC9EF50** (at 0x405D5A and 0x405D6F)
3. **0xC9EF50 points to the data area** that contains the float32 records
4. **Record parser 0x4060CF** processes markers from this data area
5. **The extraction pipeline (0x408xxx)** is called for compressed field types
6. **Display function** reads the processed data and formats with sprintf

## MIN.DY2 Specific Analysis

- Header +0x18 = 0x560200: data area starts at file offset 0x560200
- Record count at 0xA368 = 13,156 (from field index parsing)
- Record stride = 164 bytes (0xA4)
- First data region: 0x560200 + header = 0x565400 (where float32 records start)
  - The gap 0x560200 to 0x565400 = 0x5200 = 21,024 bytes (metadata/index)
- 13,156 × 164 = 2,157,584 bytes → ends at ~0x775400
- Second region starts at 0x7E5E00: 713 records × 164 = 116,932 bytes → ends at ~0x802800

## Key Finding: Data is NOT bit-stream compressed

The source code shows TWO different data processing paths:
1. **Type-1**: Direct data processing (0x406084) — for simple/raw data
2. **Type-6**: Record parser (0x4060CF) — for structured records with markers

For MIN.DY2, the file contains float32 LE records with 0xFF markers.
The extraction pipeline (0x408E3C, 0x4086AB, 0x408996, etc.) is for
compressed bit-stream data, which is used by other file types but NOT
the primary data path for MIN.DY2's float32 records.

## Remaining Questions from Source Code

1. **Date initialization**: The display function at 0x4137A2 reads date bytes
   from [ebp-0x2C99..9C]. These come from the record data or from an
   external date file. Need to trace where these stack bytes are written.

2. **Timestamp to time mapping**: The float32 records contain a tick_size
   field and OHLCV data. The display function maps tick_size to MMDD HH:MM
   format. Need to find this conversion in the display function.

3. **How 0xC9EF50 connects to file offset 0x565400**: The parser sets
   0xC9EF50 to a buffer pointer. Need to verify this points to the correct
   location in the file data.
