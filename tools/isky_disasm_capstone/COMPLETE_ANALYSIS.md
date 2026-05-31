# Complete Source Code Analysis — isky_unpacked.exe Data Processing

## Function 0x4058AD (main processing loop)
**Prologue**: 0x4058AD, **RET**: 0x406081 (ret 0xc)
**Total size**: ~2000 bytes

### Flow:
```
0x4058AD: prologue (push ebp; mov ebp, esp; sub esp, 0x7c)
0x4058B6: [ebp-8] = 0xFFFFFFD5 (error default)
0x4058BD: [ebp-0x10] = 1

LOOP at 0x4058C4:
  0x4058C7: cmp [0xC9EB60], [0xC9EB64]  ; position < size?
  0x4058D2: jl continue
  0x4058D4: call 0x406FB2               ; cleanup (free memory)
  0x4058D9: cmp [0xC9EB78], -0x65
  0x4058E0: je exit_loop

  0x4058E6: eax = [0xC9EB58]            ; buffer base
  0x4058EB: edx = [0xC9EB60]            ; current position
  0x4058F1: cmp byte ptr [eax+edx], 0xFF ; check for record marker
  0x4058F5: lea esi, [eax+edx]          ; esi = pointer to current data

  If NOT 0xFF → jump to 0x405BD5 (skip, advance position)

  If 0xFF → read word at [esi+2], byte-swap it → ebx
  [ebp-0xC] = ebx (marker type)

  Type dispatch (if edi==1 && [ebp-0x10]==edi):
    0xD8FF → handle at 0x405929
    Otherwise → 0x40592D

  0x40592D: eax = word at [esi] (raw marker word)
  Compare against known markers:
    0xD3FF → 0x405AE7 (skip 2 bytes)
    0xC9FF → 0x4059B9 (parse record metadata)
    0x00FF → 0x405AE7 (skip)
    0x01FF → 0x405AE7 (skip)
    0xC0FF → 0x4059B9 (parse)
    0xC1FF → 0x4059B9 (parse)
    0xC2FF → 0x4059B9 (parse)
    0xC3FF → 0x4059B9 (parse)
    0xCAFF → 0x4059B9 (parse)
    0xCBFF → 0x4059B9 (parse)
    0xD0FF → 0x405AE7 (skip)
    0xD1FF → 0x405AE7 (skip)
    0xD2FF → 0x405AE7 (skip)
    0xD4FF-0xD9FF → various handlers
    0xDAFF → 0x405F34 (complex handler)
    0xE0FF → 0x405DA9 (string comparison handler)
    0xE1FF → 0x405C55 (embedded file handler)
    0xEEFF → 0x405BE1 (5-byte scan handler)
    0xFFFF → 0x405BD5 (skip 1 byte)
```

### Record metadata parser (0x4059B9):
For markers 0xC0-0xCB, 0xCA, 0xCB:
```
  Extract from data stream:
    [edi] = marker_type & 0xF          ; field type index
    [edi+0x10] = byte at [esi+4]       ; field count
    [edi+8] = word at [esi+5] byte-swapped  ; data size
    [edi+4] = word at [esi+7] byte-swapped  ; offset
    [edi+0xC] = byte at [esi+9]        ; stride parameter
    [edi+0x24] = computed stride       ; record stride (8 or 0x10)
```

### Type-1 processing (0x405D2C-0x405D4E):
```
  if [ebp-0x6C] == 1:
    eax = [0xC9EB60]
    ecx = [0xC9EBF0] + eax + edi
    push params → call 0x406084 (data processor)
```

### Type-6 processing (0x405D50-0x405D91):
```
  if [ebp-0x6C] == 6:
    eax = [0xC9EF50] + esi            ; buffer pointer + offset
    push params → call 0x4060CF (record parser)
    if result != 0 → skip to 0x405D96
    eax = [0xC9EF50] + [0xC9EBF0] + [0xC9EB60] + edi
    push params → call 0x406084 (data processor)
```

### Embedded file handler (0x405C55-0x405CD7):
```
  Scan for "II*" or "MM*" magic in data
  If found: call 0x409CE1 (file loader)
```

### String comparison handler (0x405DA9-0x405E2B):
```
  call 0x966897 with table at 0xAB25A0 (JPEG magic: JFIF, JFXX, Exif)
  If match → skip
  If no match → extract stock metadata:
    [0xC9EB48] = word at [esi+0xC] (stock code?)
    [0xC9EB4C] = word at [esi+0xE] (stock code?)
    [0xC9EB50] = byte at [esi+0xB] (type)
    [0xC9EB50] *= byte at [esi+0x10] * byte at [esi+0x11] * 3
```

### Loop advance (0x405EF8-0x405F06):
```
  [0xC9EB60] += ebx + 2               ; advance position past record
  jmp 0x4058C7                        ; back to loop
```

## Key Sub-functions

### 0x4060CF (record marker parser):
Called by type-6 processing. Parses 0xFF markers from the data stream.

### 0x406084 (data processor):
Sets processing parameters:
- [0xC9EB84-87]: type flags
- [0xC9ED78]: parameter
- [0xC9EB94]: parameter

### 0x409CE1 (file loader):
Opens file, reads data, calls 0x409E66 (parser).

### 0x409E66 (parser):
Parses .DY2 header, field index, sets:
- [0xC9EF24] = record count
- [0xC9EF28] = MIN flag
- [0xC9EF50] = buffer pointer (data area)
- [0xC9EF58] = data size

## Global Variables

| Address | Purpose |
|---------|---------|
| 0xC9EB48 | Stock metadata (code/name) |
| 0xC9EB4C | Stock metadata |
| 0xC9EB50 | Stock metadata (type) |
| 0xC9EB58 | File data buffer pointer |
| 0xC9EB60 | Current position in data |
| 0xC9EB64 | Data size limit |
| 0xC9EB78 | Error flag |
| 0xC9EB84 | Processing type flags |
| 0xC9EBF0 | Data offset |
| 0xC9ED78 | Processing parameter |
| 0xC9EF24 | Record count |
| 0xC9EF28 | MIN flag |
| 0xC9EF50 | Buffer pointer (data area start) |
| 0xC9EF54 | Field index count |
| 0xC9EF58 | Data size |
| 0xC9EE10 | Counter |
| 0xC9EEA8 | Lookup tables |
| 0xC9EFFC | Type selector |

## Critical Finding: 0x408xxx extraction functions are DEAD CODE

The functions at 0x408177, 0x408451, 0x4086AB, 0x408996, 0x408E18, 0x408E3C have
**ZERO references** in the binary. They are never called by any instruction.

The main processing loop (0x4058AD) handles all data through:
1. Direct byte/word reading from [0xC9EB58 + 0xC9EB60]
2. Record marker dispatch (0xFF markers)
3. Type-1: call 0x406084 (parameter setter)
4. Type-6: call 0x4060CF (record parser) then 0x406084

## MIN.DY2 Data Flow

1. File loaded by 0x409CE1 → 0x409D30 → 0x409E66
2. Parser extracts header: data offset 0x560200, 41 fields, 2 data regions
3. Parser sets 0xC9EF50 = buffer pointer to data area
4. Main loop (0x4058AD) processes records:
   - Scans for 0xFF markers
   - Parses marker type and metadata
   - For type-6 records: calls 0x4060CF to parse, then 0x406084 to process
   - Advances position by marker_size + 2
5. Data is float32 LE values (based on file analysis)

## Display Function

The display function (previously identified at 0x4137A2) reads processed data and
formats it. The binary contains format strings:
- "%02d:%02d %4d" at 0xA1B07C (time format: MMDD HH:MM)
- "%.7g", "%.2lf", "%+.2f" for numeric values

## Remaining Gaps

1. The exact code path from 0x406084 (data processor) to float32 output
2. How [ebp-0x2C99..9C] date bytes are initialized in the display function
3. The connection between type-6 processing and the actual OHLCV float32 records
4. Whether the display function is in a separate DLL or the main EXE
