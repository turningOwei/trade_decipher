# VTable Analysis: isky.exe Candle Processing Class

## Overview

The vtable at address **0x00A0D328** contains 64 function pointers for a candle data processing class.
The object is accessed through the global container: `DAT_00c90b34 + 0x33d0` → object pointer → vtable at offset 0.

### Key Objects

| Global Address | Description |
|---|---|
| `DAT_00c90b34` | Main global object container pointer |
| `DAT_00c90b34 + 0x33d0` | Pointer to the candle processing object |
| `DAT_00c90c3c` | Secondary global (config/state data) |
| `DAT_00c90c3c + 0x13c` | Float parameter passed to slot 0xB8 |
| `0xB63140` | Base counter for time conversion |
| `0xB63550` | Rounding constant (0.5) |
| `0xB63560` | Date storage |

## Complete VTable (64 slots, 0x00A0D328)

All 64 entries point to valid code addresses in the 0x004xxxxx-0x005xxxxx range.

| Slot | Offset | Address | Name | Decomp? | Notes |
|---|---|---|---|---|---|
| 0 | +0x000 | 0x00421AD0 | `QueryOrLookup` | Partial | No std prologue; uses stride 0x340 (832 bytes) |
| 1 | +0x004 | 0x005912F0 | — | — | Unknown |
| 2 | +0x008 | 0x00420A90 | — | Yes | Unknown |
| 3 | +0x00C | 0x005ABAA0 | — | — | Unknown |
| 4 | +0x010 | 0x004211C0 | — | Yes | Unknown |
| 5 | +0x014 | 0x005AB6F0 | — | — | Unknown |
| 6 | +0x018 | 0x005ABA00 | — | Yes | Unknown |
| 7 | +0x01C | 0x00421650 | — | Yes | Unknown |
| 8 | +0x020 | 0x005A93E0 | — | Yes | Unknown |
| 9 | +0x024 | 0x00593B40 | — | — | Unknown |
| 10 | +0x028 | 0x005A94A0 | — | Yes | Unknown |
| 11 | +0x02C | 0x00591650 | — | — | Unknown |
| 12 | +0x030 | 0x005AE800 | — | — | High address (0x5AE) |
| 13 | +0x034 | 0x00421B20 | — | Yes | Unknown |
| 14 | +0x038 | 0x005AE810 | — | Yes | High address (0x5AE) |
| 15 | +0x03C | 0x005A9840 | — | — | Unknown |
| 16 | +0x040 | 0x005AA6E0 | — | Yes | Unknown |
| 17 | +0x044 | 0x005A9C40 | — | Yes | Unknown |
| 18 | +0x048 | 0x005A9C20 | — | — | Unknown |
| 19 | +0x04C | 0x00590E00 | — | — | Unknown |
| 20 | +0x050 | 0x00590DA0 | — | — | Unknown |
| 21 | +0x054 | 0x005A9AB0 | — | Yes | Unknown |
| 22 | +0x058 | 0x005A9C00 | — | — | Unknown |
| 23 | +0x05C | 0x00590CD0 | — | Yes | Unknown |
| 24 | +0x060 | 0x005A9950 | — | Yes | Called as `(**(vtable + 0x60))(count, 2)` |
| 25 | +0x064 | 0x00421170 | — | — | Unknown |
| 26 | +0x068 | 0x004102C0 | — | Yes | Low address (0x410) — possibly utility |
| 27 | +0x06C | 0x005916C0 | — | Yes | Unknown |
| 28 | +0x070 | 0x005A91C0 | — | — | Unknown |
| 29 | +0x074 | 0x00590D70 | — | — | Unknown |
| 30 | +0x078 | 0x00590D80 | — | — | Unknown |
| 31 | +0x07C | 0x005AA150 | — | Yes | Unknown |
| 32 | +0x080 | 0x005AA270 | — | Yes | Unknown |
| 33 | +0x084 | 0x00421600 | — | — | Unknown |
| 34 | +0x088 | 0x005AA360 | **FetchCandleRecords** | No | Called in slot 0xB8; fetches candle data for comparison |
| 35 | +0x08C | 0x00421C30 | — | — | Unknown |
| 36 | +0x090 | 0x005AA3A0 | **NotifyCandleUpdate** | No | Called on DAT_00c90b34 container; notification callback |
| 37 | +0x094 | 0x005AA3E0 | — | Yes | Unknown |
| 38 | +0x098 | 0x005A89E0 | **WriteCandleRecords** | No | Called in slot 0xB8; writes processed candle records |
| 39 | +0x09C | 0x005A8A20 | — | Yes | Unknown |
| 40 | +0x0A0 | 0x00591AD0 | — | — | Unknown |
| 41 | +0x0A4 | 0x005AA0D0 | — | Yes | Calculates total record count (raw + offset) |
| 42 | +0x0A8 | 0x005AA130 | **LoadRawCandleData** | No | Loads raw candle data; returns record count |
| 43 | +0x0AC | 0x00592210 | — | — | Unknown |
| 44 | +0x0B0 | 0x00591DF0 | **CopyRawRecords** | **Yes** | Copies 45-byte raw candle records between buffers |
| 45 | +0x0B4 | 0x00591B30 | — | Yes | Unknown |
| 46 | +0x0B8 | 0x005A9EB0 | **ProcessCandleData** | **Yes** | Main candle processing pipeline (the key function!) |
| 47 | +0x0BC | 0x00591880 | — | — | Unknown |
| 48 | +0x0C0 | 0x005918A0 | — | Yes | Unknown |
| 49 | +0x0C4 | 0x005AE660 | — | Yes | High address (0x5AE) |
| 50 | +0x0C8 | 0x005ADAF0 | — | Yes | High address (0x5AD) |
| 51 | +0x0CC | 0x005AC690 | — | Yes | Unknown |
| 52 | +0x0D0 | 0x005AD200 | — | Yes | Unknown |
| 53 | +0x0D4 | 0x00421B10 | — | — | Unknown |
| 54 | +0x0D8 | 0x00421C20 | — | — | Unknown |
| 55 | +0x0DC | 0x004217E0 | — | — | Unknown |
| 56 | +0x0E0 | 0x005AC0C0 | — | Yes | Unknown |
| 57 | +0x0E4 | 0x005ABD40 | — | Yes | Unknown |
| 58 | +0x0E8 | 0x005ACC10 | — | — | Unknown |
| 59 | +0x0EC | 0x005A9E10 | — | — | Unknown |
| 60 | +0x0F0 | 0x00591850 | — | — | Unknown |
| 61 | +0x0F4 | 0x00591870 | — | — | Unknown |
| 62 | +0x0F8 | 0x005A9540 | — | Yes | Unknown |
| 63 | +0x0FC | 0x00593EC0 | — | — | Unknown |

## Key Named Functions (Detailed Analysis)

### Slot 46 (+0x0B8): FUN_005A9EB0 — `ProcessCandleData`

**Call site** (decompiled line 21584):
```c
(**(code **)(**(int **)(DAT_00c90b34 + 0x33d0) + 0xb8))
    (iVar4, uVar1, iVar2, param_1, 0, (int)*(float *)(DAT_00c90c3c + 0x13c));
```

**Signature**:
```c
void __thiscall ProcessCandleData(
    int*  this,          // ecx (vtable owner)
    int   periodType,    // param_2: 1, 2, 3 (5min, 15min, daily?)
    double* expectedDate,// param_3: expected candle timestamp for comparison
    int   mode,          // param_4: 0, 1, 2 (processing variant)
    int   flag5,         // param_5: enable flag
    int   flag6,         // param_6: another flag
    float param_7        // from DAT_00c90c3c + 0x13c (scaling factor)
)
```

**Internal flow**:
1. If mode == 1: calls **vtable+0x88** (FetchCandleRecords) to get existing data, compares with expected
2. Otherwise:
   - Calls **vtable+0xa8** (LoadRawCandleData) to load raw 45-byte records
   - Calls `FUN_005b2200` (prepare/sync operation)
   - Calls **vtable+0x88** (FetchCandleRecords) again for processed data
   - Writes records at **0x29 stride** (41 bytes = output format)
   - Calls `FUN_005af160` (record merger/comparison using 0x29 stride)
   - Calls **vtable+0x98** (WriteCandleRecords) for remaining records
3. If flag6 != 0: calls **vtable+0x90** on container (NotifyCandleUpdate)

**Key evidence of 0x29 stride at 0x5AA000**:
```asm
005AA000: imul eax, eax, 0x29    ; Output stride = 41 bytes
005AA00A: add  eax, edi
005AA00B: call 0x5af160          ; FUN_005af160 (record merger)
```

### Slot 44 (+0x0B0): FUN_00591DF0 — `CopyRawRecords`

**Call site** (decompiled line 22704/22739):
```c
local_30 = (**(code **)(*piVar13 + 0xb0))(iVar6, local_14, 0x64000, 0);
// and
iVar9 = (**(code **)(*local_24 + 0xb0))(iVar11, iVar4, 0x64000, 0);
```

**Signature**:
```c
int __thiscall CopyRawRecords(
    int*  this,          // ecx
    int   stockIndex,    // param_2: which stock's data
    int*  outBuffer,     // param_3: destination buffer
    int   outBufSize     // param_4: buffer size (0x64000 = 409600)
)
```

**Key characteristics**:
- Uses **0x2D stride** (45 bytes) — matches raw .DY2 file record size
- Atomic lock (`lock cmpxchg`) for thread safety
- Copies raw candle records from source object to output buffer
- Returns number of records copied
- Uses data at `param_2 + 0x1e8` (pointer to record buffer)
- Record count from `param_2 + 0x1ec` (ushort, with high/low byte math)

**Key loop** (copying 45-byte records):
```c
// Decompiled at 298853-298877
puVar11 = (undefined4 *)((uVar1 & 0xff) * 0x2d + *(int *)(param_2 + 0x1e8));
// Copy 45 bytes field-by-field to destination
puVar12 = (undefined4 *)((int)puVar12 + 0x2d);
```

### Slot 41 (+0x0A4): FUN_005AA0D0 — `GetTotalRecordCount`

From decompiled analysis:
```c
int GetTotalRecordCount(int* this, int param_2) {
    // Calculates record count based on bytes at +0x1ec and +0x1ee
    // Returns base_count + FUN_005b2b00(this->field_0x6c, param_2)
}
```

### FUN_005af160 — `MergeCandleRecords` (called from slot 0xB8)

Not a vtable slot itself, but a helper function called by the processing pipeline.

**Signature**:
```c
int MergeCandleRecords(
    double* outRecords,    // param_1: output buffer (41-byte records)
    double* srcRecords,    // param_2: source records
    int*    recordCount,   // param_3: in/out record count
    double* expectedRecs,  // param_4: expected/new records to merge
    int     count,         // param_5
    int     param_6
)
```

**Key behavior**:
- Uses **0x29 stride** throughout (41-byte output records)
- Compares Excel date timestamps between source and expected records
- Merges records based on chronological ordering
- Returns adjusted record count

## Record Formats

### Raw Format (.DY2 file, 45 bytes)
```
Offset | Size | Type   | Description
-------+------+--------+---------------------------
0x00   | 4    | uint32 | counter (step * 0x05B05B06)
0x04   | 1    | byte   | marker (0xAC or 0xAD)
0x05   | 3    | byte[] | padding
0x08   | 4    | float  | open
0x0C   | 4    | float  | high
0x10   | 4    | float  | low
0x14   | 4    | float  | close
0x18   | 4    | float  | volume
0x1C   | 4    | float  | turnover
0x20   | 4    | float  | field6
0x24   | 4    | float  | field7
0x28   | 4    | float  | field8
       |      |        | (Total: 45 bytes = 0x2D)
```

### Processed Format (memory, 41 bytes)
```
Offset | Size | Type   | Description
-------+------+--------+---------------------------
0x00   | 8    | double | Excel datetime
0x08   | 4    | float  | field0
0x0C   | 4    | float  | field1
0x10   | 4    | float  | field2
0x14   | 4    | float  | field3
0x18   | 4    | float  | field5 (swapped order)
0x1C   | 4    | float  | field6
0x20   | 4    | float  | field4 (swapped order)
0x24   | 4    | float  | additional field
0x28   | 1    | byte   | status byte
       |      |        | (Total: 41 bytes = 0x29)
```

## Data Flow

```
.DY2 File (45-byte records)
    │
    ▼
[CopyRawRecords]          ← Slot 0xB0: copies raw records to memory buffer
    │
    ▼
[LoadRawCandleData]       ← Slot 0xA8: loads raw candle data
    │
    ▼
[ProcessCandleData]       ← Slot 0xB8: main processing pipeline
    │
    ├── [FetchCandleRecords] ← Slot 0x88: fetches existing/expected data
    ├── [MergeCandleRecords] ← FUN_005af160: merges with 0x29 stride
    └── [WriteCandleRecords] ← Slot 0x98: writes processed records
    │
    ▼
[NotifyCandleUpdate]      ← Slot 0x90: callback/notification
    │
    ▼
Memory (41-byte processed records)
```

## Conversion Formula (from time_conversion_logic.md)

```c
// Time conversion in the processing pipeline:
excel_date = int_to_date(counter - 28800)  // 28800 = 8 hours (timezone)
if param_5 == 3:
    excel_date = round(excel_date)         // rounding for daily data

// Excel date encoding:
// double days_since_1970 = seconds / 86400.0 + 25569.0
```

## Missing Functions (Need Further Analysis)

The following vtable slots are called within the processing pipeline but are NOT in the decompiled output:

| Slot | Address | Name | Action Needed |
|---|---|---|---|
| 34 (+0x88) | 0x005AA360 | FetchCandleRecords | Ghidra decompile needed |
| 36 (+0x090) | 0x005AA3A0 | NotifyCandleUpdate | Ghidra decompile needed |
| 38 (+0x098) | 0x005A89E0 | WriteCandleRecords | Ghidra decompile needed |
| 42 (+0x0A8) | 0x005AA130 | LoadRawCandleData | Ghidra decompile needed |

These can be decompiled in Ghidra by opening `isky_unpacked.exe` and navigating to the addresses.

## Class Structure (Partial)

Based on field references in the decompiled code:

```cpp
class CandleProcessor {
public:
    virtual void* vtable[64];  // 0x00A0D328

    // Object fields (from decompiled code references):
    // +0x000: vtable pointer
    // +0x292: int (record offset/base)
    // +0x294: int (current position / write index)
    // +0xA48: pointer (data buffer)
    // +0xA50: int (record count)
    // ... more fields needed from deeper analysis
};

class CandleRecord {
    // Raw record: 45 bytes (0x2D)
    // Processed record: 41 bytes (0x29)
};
```

## Missing Functions (Need Further Analysis)

The following vtable slots delegate to internal functions that are NOT vtable entries:

### Delegation Chain

```
Slot 0x88 (FetchCandleRecords, 0x005AA360)
  → delegates to 0x005B34E0
    → validates param, computes data offset (stride 0x340 + 0xA58)
    → returns fetched candle record data

Slot 0xA8 (LoadRawCandleData, 0x005AA130)
  → delegates to 0x005B2B00
    → hash table lookup using MurmurHash-style constant 0xCC9E2D51
    → hash table at object +0x310, stride 0x5C (92 bytes)
    → returns record count for the key

Slot 0x98 (WriteCandleRecords, 0x005A89E0)
  → delegates to vtable+0x9C (slot 39, 0x005A8A20)
    → conditional: if param == 3, also calls vtable+0x104
    → returns 1

Slot 0x90 (NotifyCandleUpdate, 0x005AA3A0)
  → delegates to vtable+0x94 (slot 37, 0x005AA3E0)
    → conditional: if param == 3, also calls vtable+0x104
    → returns result
```

### Pipeline Helper Functions

| Address | Name | Called From | Notes |
|---|---|---|---|
| 0x005B2B00 | HashLookup | slot 0xA8 | MurmurHash-style lookup (constant 0xCC9E2D51), returns record count |
| 0x005B34E0 | FetchRecord | slot 0x88 | Validates params, computes data offset (stride 0x340 + 0xA58) |
| 0x005B2200 | AllocBuffer | slot 0xB8 pipeline | Allocates 45-byte stride buffer; manages at obj+0xA34 |
| 0x005AF160 | MergeRecords | slot 0xB8 pipeline | Merges 41-byte records by timestamp comparison |

### Additional Slot Analysis

| Slot | Offset | Address | Name | Notes |
|---|---|---|---|---|
| 0x00 | +0x000 | 0x00421AD0 | `QueryComputedValue` | Uses stride 0x340+0xA58; calls 0x421980; returns double or 0 |
| 0x60 | +0x060 | 0x005A9950 | `RefreshCandleData` | Uses stride 0x340; accesses DAT_00c90c3c+0x2A0; lock cmpxchg; iterates records |
| 0x68 | +0x068 | 0x004102C0 | `Stub/Trampoline` | Almost entirely `int3` padding; tiny `ret`; jump table at 0x4103D8 |
| 0xB4 | +0x0B4 | 0x00591B30 | `ProcessDifferentType` | Uses vtable+0x178 and vtable+0x17C (DIFFERENT object type!); 0x2D stride; SSE float ops |

**Important**: Slot 0xB4 calls vtable offsets 0x178 and 0x17C which are far beyond the 64-slot range (max 0xFC). This means slot 0xB4 operates on a **different class** with its own larger vtable. This suggests the candle processing pipeline involves multiple class types.

### Object Field Map (from internal function analysis)

| Offset | Size | Description | Referenced By |
|---|---|---|---|
| +0x000 | 4 | vtable pointer | All slots |
| +0x06C | 4 | data source pointer | slot 0x00, slot 0x88, slot 0xA8 |
| +0x118 | 4 | record count factor | 0x005B2B8D |
| +0x290 | 4 | (unknown) | — |
| +0x292 | 4 | record offset/base | slot 0xB8 |
| +0x294 | 4 | current write position | slot 0xB8 |
| +0x310 | 4 | hash table base | 0x005B2B39 |
| +0x314 | 4 | hash table data pointer | 0x005B2B4D |
| +0x338 | 1 | lock byte | 0x005B2B05-0x005B2B18 |
| +0xA34+ | 0x10 | per-entry buffer descriptor | 0x005B2200-0x005B2255 |
| +0xA48 | 4 | data buffer pointer | slot 0xB8 |
| +0xA50 | 4 | buffer record count | slot 0xB8 |

## Next Steps

1. **Decompile missing vtable functions** in Ghidra: 0x005AA360, 0x005AA3A0, 0x005A89E0, 0x005AA130
2. **x64dbg verification**: Set breakpoint at slot 0xB8 call, verify this pointer and vtable
3. **Map object fields**: Trace field accesses in slot 0xB8 and 0xB0 functions
4. **Find DY2→intermediate conversion**: The missing link between 45-byte file records and 40-byte intermediate records
