package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"time"
)

func main() {
	data, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println("=== MIN.DY2 数据结构完整解析 ===\n")

	// === Header ===
	magic := binary.LittleEndian.Uint32(data[0:4])
	sep := string(data[4:8])
	_ = binary.LittleEndian.Uint32(data[8:12])   // bufferSize
	stockCount := binary.LittleEndian.Uint32(data[12:16])
	_ = binary.LittleEndian.Uint32(data[16:20])  // recordSize (unused)
	recSize := binary.LittleEndian.Uint32(data[20:24])
	dataSize := binary.LittleEndian.Uint32(data[24:28])
	dataType := binary.LittleEndian.Uint32(data[28:32])

	fmt.Printf("Header: magic=%d sep=%q stocks=%d recSize=%d dataSize=%d type=%d\n",
		magic, sep, stockCount, recSize, dataSize, dataType)
	fmt.Printf("File size: %d bytes\n\n", len(data))

	// === Field Index (12-byte entries starting at 0x20) ===
	// [recCount:4][nameGBK:4][field3:4]
	type Field struct {
		Index    int
		Offset   uint32
		RecCount uint32
		Field3   uint32
		Name     string
	}

	fmt.Println("=== 字段索引 (12字节/条目) ===")
	var fields []Field
	for i := 0; i < 20; i++ {
		off := uint32(0x20 + i*12)
		if off+12 > uint32(len(data)) {
			break
		}
		recCount := binary.LittleEndian.Uint32(data[off : off+4])
		nameBytes := data[off+4 : off+8]
		field3 := binary.LittleEndian.Uint32(data[off+8 : off+12])

		name := gbkDecode(nameBytes)
		isName := false
		for _, b := range nameBytes {
			if b >= 0x80 {
				isName = true
			}
		}

		if isName {
			f := Field{
				Index:    len(fields),
				Offset:   off,
				RecCount: recCount,
				Field3:   field3,
				Name:     name,
			}
			fields = append(fields, f)
			fmt.Printf("  [%d] @0x%03x: recCount=%-5d  name=%-8s  field3=%d\n",
				f.Index, off, recCount, name, field3)
		}
	}

	// === Find data area ===
	// Header: 32 bytes, field index: 41 * 12 = 492 bytes
	// But file has 41 entries, let's check how many we found
	fmt.Printf("\nFound %d named fields\n", len(fields))

	// The data area should start after all field index entries
	// Let's scan for where actual data begins
	// From previous analysis, timestamps found around 0x260

	// Try: data starts right after field index
	indexEnd := uint32(0x20) + stockCount*12
	fmt.Printf("Field index ends at: 0x%06x (%d)\n", indexEnd, indexEnd)

	// Scan from indexEnd forward for the first non-zero region
	fmt.Println("\n=== 数据区起始扫描 ===")
	for offset := indexEnd; offset < indexEnd+0x200; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		if val > 0 {
			fmt.Printf("  First non-zero at 0x%06x: 0x%08x (%d)\n", offset, val, val)
			// Print the surrounding area
			fmt.Printf("    Data: ")
			for j := 0; j < 32; j++ {
				fmt.Printf("%02x ", data[offset+j])
			}
			fmt.Println()
			break
		}
	}

	// === Timestamp search ===
	fmt.Println("\n=== 时间戳搜索 ===")
	// The timestamps were found at 0x25c and 0x260
	// Let's scan a wider area for consecutive timestamps
	fmt.Println("扫描连续时间戳:")
	timestamps := []uint32{}
	for offset := uint32(0x200); offset < uint32(len(data))-4; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		if val > 1600000000 && val < 1800000000 {
			t := time.Unix(int64(val), 0)
			timestamps = append(timestamps, val)
			fmt.Printf("  @0x%06x: %d -> %s\n", offset, val,
				t.Format("2006-01-02 15:04:05"))
			if len(timestamps) >= 20 {
				break
			}
		}
	}

	// If timestamps are 4 bytes apart, they form a contiguous array
	if len(timestamps) >= 2 {
		fmt.Printf("\n时间戳间隔: %d bytes (应该为4)\n", 4)
		fmt.Printf("时间记录数: 至少 %d 条\n", len(timestamps))
	}

	// === Data layout hypothesis ===
	// Column-oriented: for each field, there's an array of values
	// Field 0 (时间): N records * 8 bytes (or 4 bytes)
	// Field 1 (开盘): N records * 4 bytes
	// etc.

	// Let's test: if time is at some offset, the price fields should be
	// at offset + N*4, offset + N*8, etc.

	// From the timestamps found at 0x25c and 0x260, the spacing is 4 bytes
	// This suggests 32-bit Unix timestamps (4 bytes each), not 8-byte
	// The field index said 时间 = 8 bytes recCount, but maybe that's field3

	// Actually, let's re-examine: the field index entries showed:
	// 时间: recCount=10, field3=8  -> the "8" might be the actual data size
	// 开盘: recCount=4, field3=4   -> 4 bytes per record

	// Hmm, recCount=10 doesn't make sense as a record count either
	// Let's think differently: maybe recCount IS the field3 from 12-byte entries
	// and the first field at 0x20 is NOT 时间

	// Actually looking at the output:
	// [0] @0x028: recCount=8   name=时间     field3=0
	// [1] @0x040: recCount=4   name=开盘     field3=0
	// So 时间 has recCount=8, 开盘 has recCount=4

	// If recCount=8 means 8 bytes per record for time field
	// And recCount=4 means 4 bytes per record for price fields

	// But the timestamp search found 32-bit values (4 bytes) that decode as valid dates
	// So maybe time is also 4 bytes (Unix timestamp int32)

	// Let's try: data is stored in blocks, one per field
	// Block 0: all timestamps (N * 4 bytes)
	// Block 1: all open prices (N * 4 bytes)
	// etc.

	// The "recCount" for 时间 is 8 - maybe it means 8 bytes total header for that block
	// Or maybe the time field stores [date:4][time:4] as two separate 32-bit values

	// Let's test with actual data
	fmt.Println("\n=== 数据块分析 ===")

	// If 时间 data starts at some offset, let's find it
	// The timestamps at 0x25c and 0x260 are 4 bytes apart
	// So time data array: [ts0][ts1][ts2]... each 4 bytes

	// For prices (开盘, 收盘, etc.), each field has N * 4 bytes
	// Let's look for price-like float32 values near the timestamps

	fmt.Println("时间戳附近的价格数据:")
	tsOffset := uint32(0x260) // First confirmed timestamp
	for delta := int32(-32); delta <= 64; delta += 4 {
		off := uint32(int32(tsOffset) + delta)
		if off+4 > uint32(len(data)) {
			continue
		}
		val := binary.LittleEndian.Uint32(data[off : off+4])
		f := math.Float32frombits(val)
		fmt.Printf("  @0x%06x (delta=%+3d): 0x%08x = int32:%d  float32:%.4f\n",
			off, delta, val, int32(val), f)
	}

	// Now let's figure out the full layout
	// With stockCount=41 fields (but only 10 named: 时间,开盘,最高,最低,收盘,总量,总额,持仓,买盘,标志)
	// Wait, stockCount=41 means 41 STOCKS, not 41 fields
	// The field index has separate entries for each stock?

	// Actually no - looking at the memory dump, the field index entries are:
	// [stockName:4][recCount:4][?:4] repeated 41 times
	// But we decoded them as field names (时间, 开盘, etc.) not stock names

	// The key insight: these ARE stock names in GBK encoding!
	// 时间 = not "time" but a stock name that happens to look like that
	// Actually 时间 DOES mean "time" in Chinese...

	// Let me reconsider: maybe the MIN.DY2 file structure is:
	// - 41 stocks, each with multiple time periods
	// - The field index lists the 41 stocks
	// - The data area has OHLCV data for each stock

	// But the names we decoded are: 时间,开盘,最高,最低,收盘,总量,总额,持仓,买盘,标志
	// These are clearly field/column names, not stock codes

	// The memory dumper output said:
	// [0] count=10  name=时间  field3=8
	// [1] count=8   name=开盘  field3=0
	// Wait, count=10 and count=8 don't match stock count=41

	// I think the confusion is: stockCount=41 in the header, but the field index
	// actually describes 10 fields (columns), not 41 stocks
	// The "stockCount" might actually be "fieldCount" for MIN data

	// Let me re-examine: 41 * 12 = 492 bytes of index
	// But only ~10 entries have valid GBK names
	// The remaining 31 entries have recCount=0 and name=\x08\x00\x00\x00

	// So: 10 real fields + 31 padding/unused entries = 41 total entries
	// This makes sense if the format reserves 41 entries but only uses 10

	fmt.Println("\n=== 重新解读: 41条目中实际使用10个字段 ===")
	fmt.Println("  10个有名称的字段 + 31个填充条目 = 41总条目")
	fmt.Println("  这解释了为什么stockCount=41但只有10个命名字段")

	// Now the real question: where is the data and how is it organized?
	// With 10 fields and recCount values: 8,4,4,4,4,4,4,4,4,1
	// Total data per "record": 8+4*8+1 = 41 bytes? No, that doesn't match recSize=16

	// The header says recSize=16, dataSize=5636608
	// 5636608 / 16 = 352288 records

	// With 41 stocks, that's 352288 / 41 = 8592 records per stock
	// For minute data, 8592 records = about 8592 minutes of trading data

	// Actually, the 41 might mean 41 time records per stock
	// And the field index describes 10 columns
	// Total data = 41 stocks * N time periods * 16 bytes per record

	// Let me just dump the actual data and see what makes sense
	fmt.Println("\n=== 实际数据记录解析 ===")

	// Let's try row-oriented: each record is 16 bytes
	// Record: [date:4][time:4][open:4][high:4] or similar
	// Data area starts at some offset after the field index

	// We know timestamps exist at 0x25c and 0x260
	// If row-oriented, each 16-byte record would have:
	// [timestamp:4][????:4][price:4][volume:4] or similar

	// Let's scan for more timestamps and see the pattern
	fmt.Println("所有时间戳位置:")
	allTimestamps := []uint32{}
	for offset := uint32(0x200); offset < uint32(len(data))-4; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		if val > 1600000000 && val < 1800000000 {
			allTimestamps = append(allTimestamps, offset)
		}
	}
	fmt.Printf("  找到 %d 个时间戳\n", len(allTimestamps))
	if len(allTimestamps) > 0 {
		// Check spacing between consecutive timestamps
		for i := 1; i < len(allTimestamps) && i <= 10; i++ {
			diff := allTimestamps[i] - allTimestamps[i-1]
			fmt.Printf("  时间戳[%d] - 时间戳[%d] = 0x%x - 0x%x = %d bytes\n",
				i, i-1, allTimestamps[i], allTimestamps[i-1], diff)
		}
	}
}

func gbkDecode(bytes []byte) string {
	result := ""
	for _, b := range bytes {
		if b == 0 {
			break
		}
		if b >= 0x20 && b < 0x7F {
			result += string(rune(b))
		} else {
			result += fmt.Sprintf("\\x%02x", b)
		}
	}
	return result
}
