/*
 * isky_vtable.h — Generated from process memory dump at 0x00A0D328
 * Candle Processor Class VTable Definition
 *
 * Source: ReadProcessMemory from isky.exe (PID dump)
 * Date: 2026-04-30
 * Verified: All 64 entries confirmed as valid code pointers (0x004xxxxx–0x005xxxxx)
 */

#ifndef ISKY_VTABLE_H
#define ISKY_VTABLE_H

#include <stdint.h>

/* Global pointers (from process memory scan) */
#define DAT_00C90B34    0x00C90B34  /* Main container pointer */
#define DAT_00C90C3C    0x00C90C3C  /* Secondary config/state */
#define DAT_00B63140    0x00B63140  /* Base counter for time conversion */
#define DAT_00B63550    0x00B63550  /* Rounding constant (0.5) */
#define DAT_00B63560    0x00B63560  /* Date storage */
#define DAT_00A0D328    0x00A0D328  /* VTable address */

/* Record strides */
#define STRIDE_RAW      0x2D        /* 45 bytes — .DY2 file raw records */
#define STRIDE_OUTPUT   0x29        /* 41 bytes — processed memory records */
#define STRIDE_INPUT    0x28        /* 40 bytes — intermediate format */
#define STRIDE_DATA     0x340       /* 832 bytes — per-period data block */

/*
 * CandleProcessor — main vtable class
 * Accessed via: *(CandleProcessor**)(DAT_00C90B34 + 0x33D0)
 */
struct CandleProcessor_vt {
    /* Slot  0 (+0x000) */ void* (*query_computed)(void* obj, int period, int* out1, int* out2);
    /* Slot  1 (+0x004) */ void* (*v_004)(void*, int);
    /* Slot  2 (+0x008) */ void* (*v_008)(void*, int);
    /* Slot  3 (+0x00C) */ void* (*v_00C)(void*, int);
    /* Slot  4 (+0x010) */ void* (*v_010)(void*, int);
    /* Slot  5 (+0x014) */ void* (*v_014)(void*, int);
    /* Slot  6 (+0x018) */ void* (*v_018)(void*, int);
    /* Slot  7 (+0x01C) */ void* (*v_01C)(void*, int);
    /* Slot  8 (+0x020) */ void* (*v_020)(void*, int);
    /* Slot  9 (+0x024) */ void* (*v_024)(void*, int);
    /* Slot 10 (+0x028) */ void* (*v_028)(void*, int);
    /* Slot 11 (+0x02C) */ void* (*v_02C)(void*, int);
    /* Slot 12 (+0x030) */ void* (*v_030)(void*, int);
    /* Slot 13 (+0x034) */ void* (*v_034)(void*, int);
    /* Slot 14 (+0x038) */ void* (*v_038)(void*, int);
    /* Slot 15 (+0x03C) */ void* (*v_03C)(void*, int);
    /* Slot 16 (+0x040) */ void* (*v_040)(void*, int);
    /* Slot 17 (+0x044) */ void* (*v_044)(void*, int);
    /* Slot 18 (+0x048) */ void* (*v_048)(void*, int);
    /* Slot 19 (+0x04C) */ void* (*v_04C)(void*, int);
    /* Slot 20 (+0x050) */ void* (*v_050)(void*, int);
    /* Slot 21 (+0x054) */ void* (*v_054)(void*, int);
    /* Slot 22 (+0x058) */ void* (*v_058)(void*, int);
    /* Slot 23 (+0x05C) */ void* (*v_05C)(void*, int);
    /* Slot 24 (+0x060) */ void* (*refresh_candle_data)(int period, int flag);
    /* Slot 25 (+0x064) */ void* (*v_064)(void*, int);
    /* Slot 26 (+0x068) */ void* (*v_068)(void*, int, int);      /* Stub/trampoline */
    /* Slot 27 (+0x06C) */ void* (*v_06C)(void*, int);
    /* Slot 28 (+0x070) */ void* (*v_070)(void*, int);
    /* Slot 29 (+0x074) */ void* (*v_074)(void*, int);
    /* Slot 30 (+0x078) */ void* (*v_078)(void*, int);
    /* Slot 31 (+0x07C) */ void* (*v_07C)(void*, int);
    /* Slot 32 (+0x080) */ void* (*v_080)(void*, int);
    /* Slot 33 (+0x084) */ void* (*v_084)(void*, int);
    /* Slot 34 (+0x088) */ void* (*fetch_candle_records)(void*, int period, int* out_data, int* out_count);
    /* Slot 35 (+0x08C) */ void* (*v_08C)(void*, int);
    /* Slot 36 (+0x090) */ void* (*notify_candle_update)(void*, int period, int* data, int flag);
    /* Slot 37 (+0x094) */ void* (*v_094)(void*, int);
    /* Slot 38 (+0x098) */ void* (*write_candle_records)(void*, int period, int* data, int count, int flag);
    /* Slot 39 (+0x09C) */ void* (*v_09C)(void*, int);
    /* Slot 40 (+0x0A0) */ void* (*v_0A0)(void*, int);
    /* Slot 41 (+0x0A4) */ int    (*get_total_record_count)(void*, int period);
    /* Slot 42 (+0x0A8) */ int    (*load_raw_candle_data)(void*, int period, int* out_buf);
    /* Slot 43 (+0x0AC) */ void* (*v_0AC)(void*, int);
    /* Slot 44 (+0x0B0) */ int    (*copy_raw_records)(void* src, int stock_idx, int* out_buf, int buf_size);
    /* Slot 45 (+0x0B4) */ void* (*v_0B4)(void*, int);          /* NOTE: delegates to DIFFERENT class */
    /* Slot 46 (+0x0B8) */ void   (*process_candle_data)(void*, int period, double* expected, int mode, int flag5, int flag6, float scale);
    /* Slot 47 (+0x0BC) */ void* (*v_0BC)(void*, int);
    /* Slot 48 (+0x0C0) */ void* (*v_0C0)(void*, int);
    /* Slot 49 (+0x0C4) */ void* (*v_0C4)(void*, int);
    /* Slot 50 (+0x0C8) */ void* (*v_0C8)(void*, int);
    /* Slot 51 (+0x0CC) */ void* (*v_0CC)(void*, int);
    /* Slot 52 (+0x0D0) */ void* (*v_0D0)(void*, int);
    /* Slot 53 (+0x0D4) */ void* (*v_0D4)(void*, int);
    /* Slot 54 (+0x0D8) */ void* (*v_0D8)(void*, int);
    /* Slot 55 (+0x0DC) */ void* (*v_0DC)(void*, int);
    /* Slot 56 (+0x0E0) */ void* (*v_0E0)(void*, int);
    /* Slot 57 (+0x0E4) */ void* (*v_0E4)(void*, int);
    /* Slot 58 (+0x0E8) */ void* (*v_0E8)(void*, int);
    /* Slot 59 (+0x0EC) */ void* (*v_0EC)(void*, int);
    /* Slot 60 (+0x0F0) */ void* (*v_0F0)(void*, int);
    /* Slot 61 (+0x0F4) */ void* (*v_0F4)(void*, int);
    /* Slot 62 (+0x0F8) */ void* (*v_0F8)(void*, int);
    /* Slot 63 (+0x0FC) */ void* (*v_0FC)(void*, int);
};

/* Object field layout (partial, from disassembly analysis) */
struct CandleProcessor {
    CandleProcessor_vt* vtable;   /* +0x000 */
    /* ... fields 0x004–0x068 unknown ... */
    uint32_t  field_06C;          /* +0x06C data source pointer / key */
    /* ... fields 0x070–0x114 unknown ... */
    uint32_t  field_118;          /* +0x118 record count factor (used by hash lookup) */
    /* ... fields 0x11C–0x28F unknown ... */
    uint32_t  field_290;          /* +0x290 unknown */
    uint32_t  field_292;          /* +0x292 record offset/base */
    uint32_t  field_294;          /* +0x294 current write position */
    /* ... fields 0x295–0x30F unknown ... */
    uint32_t  hash_table_base;    /* +0x310 MurmurHash table (stride 0x5C) */
    uint32_t  hash_table_data;    /* +0x314 hash table data pointer */
    /* ... fields 0x318–0x337 unknown ... */
    uint8_t   lock_byte;          /* +0x338 atomic lock flag */
    /* ... fields 0x339–0xA33 unknown ... */
    /* Per-entry buffer descriptors at +0xA34 (stride 0x10 each): */
    struct {
        uint32_t alloc_size;      /* +0xA34 allocated buffer size */
        uint32_t buffer_ptr;      /* +0xA38 pointer to buffer data */
        uint32_t record_count;    /* +0xA3C number of records in buffer */
        uint32_t timestamp;       /* +0xA40 associated timestamp */
    } per_period[6];              /* indexed by period type (0–5) */
    uint32_t  data_buffer_ptr;    /* +0xA48 main data buffer */
    uint32_t  buffer_record_cnt;  /* +0xA50 records in main buffer */
    /* ... fields 0xA54–0x2FFF unknown ... */
};

/* Raw candle record from .DY2 file (45 bytes) */
#pragma pack(push, 1)
struct RawCandleRecord {
    uint32_t counter;     /* step * 0x05B05B06 */
    uint8_t  marker;      /* 0xAC or 0xAD */
    uint8_t  padding[3];
    float    open;
    float    high;
    float    low;
    float    close;
    float    volume;
    float    turnover;
    float    field6;
    float    field7;
    float    field8;
};
#pragma pack(pop)

/* Processed candle record in memory (41 bytes) */
#pragma pack(push, 1)
struct ProcessedCandleRecord {
    double   excel_datetime;  /* Excel date format */
    float    field0;
    float    field1;
    float    field2;
    float    field3;
    float    field5;          /* note: swapped order */
    float    field6;
    float    field4;          /* note: swapped order */
    float    extra;
    uint8_t  status;
};
#pragma pack(pop)

/* Helper: get the CandleProcessor instance from globals */
static inline struct CandleProcessor* get_candle_processor(void) {
    uint32_t container = *(uint32_t*)DAT_00C90B34;
    return *(struct CandleProcessor**)(container + 0x33D0);
}

/* Excel date conversion constants */
#define TZ_OFFSET_SEC   28800.0   /* 8 hours */
#define SECS_PER_DAY    86400.0
#define EXCEL_EPOCH     25569.0   /* days from 1899-12-30 to 1970-01-01 */

static inline double counter_to_excel_date(uint32_t counter) {
    return ((double)counter - TZ_OFFSET_SEC) / SECS_PER_DAY + EXCEL_EPOCH;
}

#endif /* ISKY_VTABLE_H */
