package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	// Try to read from memory dump first, fallback to disk file
	data, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println("Cannot read MIN.DY2:", err)
		return
	}

	fmt.Println("=== MIN.DY2 完整数据解析 ===\n")

	// ============ HEADER (32 bytes) ============
	magic := binary.LittleEndian.Uint32(data[0:4])
	_ = string(data[4:8]) // separator "____"
	bufSize := binary.LittleEndian.Uint32(data[8:12])
	stockCount := binary.LittleEndian.Uint32(data[12:16])
	field10 := binary.LittleEndian.Uint32(data[16:20])
	recSize := binary.LittleEndian.Uint32(data[20:24])
	dataSize := binary.LittleEndian.Uint32(data[24:28])
	dataType := binary.LittleEndian.Uint32(data[28:32])

	fmt.Printf("=== 文件头部 ===\n")
	fmt.Printf("  Magic:        %d\n", magic)
	fmt.Printf("  Separator:    ____\n")
	fmt.Printf("  BufSize:      %d\n", bufSize)
	fmt.Printf("  StockCount:   %d\n", stockCount)
	fmt.Printf("  Field10:      %d\n", field10)
	fmt.Printf("  RecSize:      %d bytes\n", recSize)
	fmt.Printf("  DataSize:     %d bytes (%.2f MB)\n", dataSize, float64(dataSize)/(1024*1024))
	fmt.Printf("  DataType:     %d (1=DAY,2=MIN,3=5MIN,4=DETAIL)\n", dataType)
	fmt.Printf("  FileSize:     %d bytes\n\n", len(data))

	// ============ FIELD INDEX (12-byte entries at 0x20) ============
	// Structure: [recCount:4][nameGBK:4][field3:4]
	// Based on code analysis, this is a per-stock index with field names
	type FieldEntry struct {
		Offset   uint32
		RecCount uint32
		Name     string
		Field3   uint32
	}

	fmt.Println("=== 字段索引 (从 0x20 开始, 每12字节) ===")
	var fields []FieldEntry
	for i := 0; i < int(stockCount); i++ {
		off := uint32(0x20 + i*12)
		if off+12 > uint32(len(data)) {
			break
		}
		recCount := binary.LittleEndian.Uint32(data[off : off+4])
		nameBytes := data[off+4 : off+8]
		field3 := binary.LittleEndian.Uint32(data[off+8 : off+12])

		// Check if this is a valid field name (GBK encoded, high bytes)
		hasGBK := false
		for _, b := range nameBytes {
			if b >= 0x80 {
				hasGBK = true
				break
			}
		}

		if hasGBK {
			name := gbkDecode(nameBytes)
			f := FieldEntry{Offset: off, RecCount: recCount, Name: name, Field3: field3}
			fields = append(fields, f)
			fmt.Printf("  [%2d] @0x%03X: recCount=%-8d name=%-8s field3=%d\n",
				i, off, recCount, name, field3)
		}
	}
	fmt.Printf("  有效字段: %d / %d\n\n", len(fields), stockCount)

	// ============ DATA AREA ANALYSIS ============
	// Based on code analysis:
	// - The data is organized per-stock, with 16-byte records
	// - Each record contains time + OHLCV data
	// - The field index describes columns within each record
	//
	// From the disassembly at VA 0x004082BF (MIN/5MIN handler):
	// - Type 2 (MIN) uses 16-byte records
	// - Data starts after the field index area
	//
	// The key insight: the file stores data for each stock sequentially
	// Each stock has N records of 16 bytes
	// 16 bytes per record: likely [mmdd:2][hhmm:2][open:4][high:4][vol:4]
	// or [mmdd:2][hhmm:2][price:4][volume:4][amount:4]

	// The data area starts right after the field index
	indexEnd := uint32(0x20) + stockCount*12
	fmt.Printf("=== 数据区分析 (从 0x%06X 开始) ===\n", indexEnd)

	// Count actual data bytes
	dataStart := indexEnd
	nonZeroBytes := 0
	for i := dataStart; i < uint32(len(data)); i++ {
		if data[i] != 0 {
			nonZeroBytes++
		}
	}
	fmt.Printf("  非零字节: %d / %d (%.1f%%)\n", nonZeroBytes, len(data)-int(dataStart),
		float64(nonZeroBytes)/float64(len(data)-int(dataStart))*100)

	// The actual data seems to start around 0x560200 based on previous analysis
	// The rest is sparse/zero-padded
	// This suggests column-oriented storage where each field's data is at a specific offset

	// Based on the code analysis:
	// - The function at 0x0040A30E dispatches based on type
	// - For type 2 (MIN), it reads data from the file using the field index
	// - Each field's data is stored as an array of values
	//
	// The recCount in the field index is the number of records for that field
	// The field3 might be the data size per record

	// Let's look at the "时间" field data
	// 时间 has recCount=8 and field3=0 based on the first output
	// Wait, looking at the output more carefully:
	// [0] @0x028: recCount=8        name=时间     field3=0
	// [1] @0x040: recCount=4        name=开盘     field3=0
	// etc.

	// The recCount values are: 8, 4, 4, 4, 4, 4, 4, 4, 4, 1
	// These represent the DATA SIZE (bytes) for each field per record:
	// 时间 = 8 bytes (could be Windows FILETIME or double Unix timestamp)
	// 开盘/最高/最低/收盘/总量/总额/持仓/买盘 = 4 bytes each (float32 or int32)
	// 标志 = 1 byte

	// Total: 8 + 4*8 + 1 = 41 bytes per record
	// But header says recSize = 16...

	// Actually, the 16 might be for the ON-DISK layout, while the in-memory
	// structure uses the field sizes from the index.

	// Let me reconsider: the field index describes how the data is laid out
	// in the file. Each stock's data is stored column by column.
	// For each stock:
	//   time_data (N * 8 bytes)
	//   open_data (N * 4 bytes)
	//   high_data (N * 4 bytes)
	//   ...

	// OR: the entire file stores all stocks' data together
	// Total data = stockCount * recordsPerStock * recSize

	// With dataSize=5636608, recSize=16:
	// Total records = 5636608 / 16 = 352288
	// Records per stock = 352288 / 41 = 8592 (not a round number)

	// Hmm, 8592 minutes = about 5.96 trading days worth of 1-minute data
	// That seems reasonable for recent data

	// Let's try to find where the actual data records are
	// The field index is 41 * 12 = 492 bytes, starting at 0x20
	// So data starts at 0x20 + 492 = 0x20C

	// But earlier analysis showed data at 0x560200
	// The gap 0x20C to 0x560200 = 5636608 - 520 = 5636088 bytes of zeros?
	// That matches dataSize = 5636608 approximately

	// So the data area IS 0x20C to 0x20C + 5636608 = 0x56040C
	// But most of it is zeros, with actual data starting around 0x560200

	// Wait, 0x20C + 5636608 = 0x20C + 0x560200 = 0x56040C
	// And 0x560200 is very close to the end!
	// So the data is stored at the END of the data area, not the beginning

	// This makes sense: the file has a fixed-size data area of 5636608 bytes
	// The actual data is written from the end, or from the beginning with zeros
	// in between

	// Actually: 0x560200 - 0x20C = 5635572 bytes
	// 5636608 - 5635572 = 1036 bytes of actual data at the end

	// Hmm, that's only 1036/16 = 64.75 records. That's very few.

	// Let me re-examine. Maybe the data IS stored column-oriented,
	// and the 0x560200 offset is where the first field's data begins.

	// With field sizes:
	// 时间 = 8 bytes per record
	// 开盘-买盘 = 4 bytes each (8 fields * 4 = 32 bytes)
	// 标志 = 1 byte
	// Total per record: 8 + 32 + 1 = 41 bytes

	// But the file says recSize = 16. So maybe only some fields are stored.

	// Actually, let me look at the recCount values again:
	// For the field index, the FIRST DWORD is "recCount"
	// But in the context of the code at 0x0040A30E, it reads the field index
	// and uses the recCount to determine how many records to process

	// The key: recCount might be the NUMBER OF DATA RECORDS, not the field size

	// If recCount for "时间" = 8, it means there are 8 time records
	// And each record is stored somewhere in the data area

	// Let me re-read the code logic:
	// At 0x00403F70 (MIN handler):
	//   CMP EAX, 2 (check if type == 2)
	//   MOV ECX, [0xC9EAB8] (load some counter)
	//   Various conditional processing

	// The data area at 0x560200 has 8 bytes: 50 ad fb 05 b8 7b fa 05
	// As uint64 LE: 0x05fa7bb805fbad50
	// As two uint32: 0x05fbad50 = 100396368, 0x05fa7bb8 = 100305848

	// These don't look like timestamps or prices directly.

	// Let me try a completely different approach:
	// Read the data as 16-byte records starting from 0x20C

	fmt.Println("\n=== 尝试16字节记录解读 (从 0x20C 开始) ===")

	// The data area is 5636608 bytes, organized as records of 16 bytes
	// Total records: 352288
	// With 41 stocks, records per stock: 352288/41 ≈ 8592

	// Let's look at the first few records
	for stockIdx := 0; stockIdx < 3 && stockIdx < int(stockCount); stockIdx++ {
		fmt.Printf("\n--- 品种 %d ---\n", stockIdx)
		_ = dataStart + uint32(stockIdx)*16*10 // unused, for reference

		// Actually, with column-oriented storage, each stock's records are
		// not contiguous. Let me try the simplest interpretation:
		// All records are sequential, one after another

		for recIdx := 0; recIdx < 5; recIdx++ {
			off := dataStart + uint32(stockIdx*10+recIdx)*16
			if off+16 > uint32(len(data)) {
				break
			}
			fmt.Printf("  记录 %d @0x%06X:", recIdx, off)
			for j := uint32(0); j < 16; j++ {
				fmt.Printf(" %02x", data[off+j])
			}
			fmt.Println()
		}
	}

	// Since most of the data area is zeros, let's focus on the non-zero regions
	fmt.Println("\n=== 非零数据区域 ===")
	type Region struct {
		Start uint32
		End   uint32
	}
	var regions []Region
	inRegion := false
	regionStart := uint32(0)

	for offset := dataStart; offset < uint32(len(data)); offset++ {
		if data[offset] != 0 {
			if !inRegion {
				regionStart = offset
				inRegion = true
			}
		} else {
			if inRegion {
				regions = append(regions, Region{regionStart, offset})
				inRegion = false
			}
		}
	}
	if inRegion {
		regions = append(regions, Region{regionStart, uint32(len(data))})
	}

	// Show regions with at least 16 bytes
	fmt.Printf("  共 %d 个非零区域 (>=16字节):\n", len(regions))
	shown := 0
	for _, r := range regions {
		size := r.End - r.Start
		if size >= 16 && shown < 20 {
			pct := float64(size) / float64(len(data)) * 100
			fmt.Printf("    @0x%06X - 0x%06X (%6d bytes, %.2f%%)\n", r.Start, r.End, size, pct)
			// Dump first 32 bytes
			fmt.Printf("      ")
			for j := uint32(0); j < 32 && r.Start+j < r.End; j++ {
				fmt.Printf("%02x ", data[r.Start+j])
			}
			fmt.Println()
			shown++
		}
	}

	// Total non-zero data
	totalNonZero := uint32(0)
	for _, r := range regions {
		totalNonZero += r.End - r.Start
	}
	fmt.Printf("\n  总非零数据: %d bytes (%d records of 16 bytes)\n",
		totalNonZero, totalNonZero/16)

	// Now focus on the largest region
	if len(regions) > 0 {
		largest := regions[0]
		for _, r := range regions {
			if r.End-r.Start > largest.End-largest.Start {
				largest = r
			}
		}
		fmt.Printf("\n  最大区域: 0x%06X - 0x%06X (%d bytes)\n",
			largest.Start, largest.End, largest.End-largest.Start)

		// Try to interpret as 16-byte records
		fmt.Println("\n  最大区域的16字节记录:")
		recCount := (largest.End - largest.Start) / 16
		if recCount > 50 {
			recCount = 50
		}
		for i := uint32(0); i < recCount; i++ {
			off := largest.Start + i*16
			if off+16 > uint32(len(data)) {
				break
			}
			// First 4 bytes as potential MMDDHHMM time
			v0 := binary.LittleEndian.Uint16(data[off : off+2])
			v1 := binary.LittleEndian.Uint16(data[off+2 : off+4])
			v2 := binary.LittleEndian.Uint32(data[off+4 : off+8])
			v3 := binary.LittleEndian.Uint32(data[off+8 : off+12])
			v4 := binary.LittleEndian.Uint32(data[off+12 : off+16])

			mm := int(v0) / 100
			dd := int(v0) % 100
			hh := int(v1) / 100
			mi := int(v1) % 100

			timeStr := ""
			if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 && v0 > 0 && v1 > 0 {
				timeStr = fmt.Sprintf("  [%02d月%02d日 %02d:%02d]", mm, dd, hh, mi)
			}

			fmt.Printf("    [%3d] @0x%06X: %02x %02x %02x %02x | %08x | %08x | %08x%s\n",
				i, off,
				data[off], data[off+1], data[off+2], data[off+3],
				v2, v3, v4, timeStr)
		}
	}
}

// GBK decode - simplified, only handles common Chinese characters
func gbkDecode(bytes []byte) string {
	result := ""
	for i := 0; i < len(bytes); i++ {
		b := bytes[i]
		if b == 0 {
			break
		}
		if b >= 0x20 && b < 0x7F {
			result += string(rune(b))
		} else if i+1 < len(bytes) && b >= 0x80 && bytes[i+1] >= 0x40 {
			// Two-byte GBK character
			result += fmt.Sprintf("\\x%02x%02x", b, bytes[i+1])
			i++
		} else {
			result += fmt.Sprintf("\\x%02x", b)
		}
	}
	return result
}
