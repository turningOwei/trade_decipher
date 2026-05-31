package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
)

func main() {
	data, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println("Cannot read MIN.DY2:", err)
		return
	}
	fmt.Printf("MIN.DY2: %d bytes (0x%X)\n\n", len(data), len(data))

	// ========== HEADER (32 bytes) ==========
	magic := binary.LittleEndian.Uint32(data[0:4])
	sep := string(data[4:8])
	bufSize := binary.LittleEndian.Uint32(data[8:12])
	stockCount := binary.LittleEndian.Uint32(data[12:16])
	field10 := binary.LittleEndian.Uint32(data[16:20])
	recSize := binary.LittleEndian.Uint32(data[20:24])
	dataSize := binary.LittleEndian.Uint32(data[24:28])
	dataType := binary.LittleEndian.Uint32(data[28:32])

	fmt.Println("=== 文件头部 ===")
	fmt.Printf("  Magic=%d  Sep=%q  BufSize=%d\n", magic, sep, bufSize)
	fmt.Printf("  StockCount=%d  Field10=%d  RecSize=%d  DataType=%d\n",
		stockCount, field10, recSize, dataType)
	fmt.Printf("  DataSize=%d bytes (%.2f MB)\n", dataSize, float64(dataSize)/(1024*1024))

	// The file is 8,806,400 bytes.
	// Header(32) + index(41*12=492) = 524 bytes
	// data area: header says 5,636,608 bytes -> records of 16 bytes = 352,288 records
	// But file is bigger: 8,806,400 - 524 = 8,805,876 extra bytes
	// The extra bytes beyond dataSize might be padding or additional metadata

	totalRecords := dataSize / recSize
	fmt.Printf("  Total records (dataSize/recSize): %d\n", totalRecords)
	fmt.Printf("  Records per entry (/%d): %d\n", stockCount, totalRecords/uint32(stockCount))

	// ========== FIELD INDEX (12-byte entries starting at 0x20) ==========
	type FieldEntry struct {
		RecCount uint32
		Name     string
		Field3   uint32
	}

	fmt.Println("\n=== 字段索引 (0x20, 12字节/条目) ===")
	var fields []FieldEntry
	for i := uint32(0); i < stockCount; i++ {
		off := 0x20 + i*12
		if off+12 > uint32(len(data)) {
			break
		}
		recCount := binary.LittleEndian.Uint32(data[off : off+4])
		nameBytes := data[off+4 : off+8]
		field3 := binary.LittleEndian.Uint32(data[off+8 : off+12])

		name := gbkDecode(nameBytes)
		isValid := false
		for _, b := range nameBytes {
			if b >= 0x80 {
				isValid = true
				break
			}
		}

		if isValid {
			fields = append(fields, FieldEntry{recCount, name, field3})
			fmt.Printf("  [%2d] @0x%03X: recCount=%-6d name=%-10s field3=%d\n",
				i, off, recCount, name, field3)
		}
	}
	fmt.Printf("  Valid entries: %d / %d\n", len(fields), stockCount)

	// ========== Interpret the index ==========
	// The 41 entries have Chinese names like 时间, 开盘, 最高, etc.
	// These are FIELD NAMES (columns), not stock names.
	// The recCount values indicate the BYTE SIZE of each field:
	//   时间 = 8 bytes (likely 2x uint32 for MMDD and HHMM, or Windows FILETIME)
	//   price fields = 4 bytes each (float32 or int32)
	//   标志 = 1 byte

	// Total bytes per "logical record" = sum of all field sizes
	totalFieldBytes := uint32(0)
	for _, f := range fields {
		totalFieldBytes += f.RecCount
	}
	fmt.Printf("\n  Sum of field sizes: %d bytes per logical record\n", totalFieldBytes)
	fmt.Printf("  Header says RecSize: %d bytes\n", recSize)

	// If recCount = field size in bytes:
	// Column-oriented: for N records, total data = sum(field_size * N) for each field
	// N = dataSize / totalFieldBytes
	if totalFieldBytes > 0 {
		numRecords := dataSize / totalFieldBytes
		fmt.Printf("  If column-oriented: %d records total\n", numRecords)
		fmt.Printf("  Per stock (/%d): %.0f records\n", stockCount, float64(numRecords)/float64(stockCount))
	}

	// But header RecSize=16 suggests each physical record is 16 bytes
	// Row-oriented: total data = N * recSize
	// N = dataSize / recSize = 5,636,608 / 16 = 352,288
	// Per stock: 352,288 / 41 ≈ 8,592
	recordsPerStock := totalRecords / uint32(stockCount)
	fmt.Printf("  If row-oriented (recSize=%d): %d records per stock\n", recSize, recordsPerStock)
	fmt.Printf("  8,592 minutes ≈ %.1f trading days\n", float64(recordsPerStock)/240.0)

	// ========== TEST: Try column-oriented interpretation ==========
	// Each field's data is stored as a contiguous array
	// Field layout: [time_data: N*8][open_data: N*4][high_data: N*4]...
	// Data area starts at 0x20 + stockCount*12 = 0x20C

	indexEnd := uint32(0x20) + stockCount*12
	dataStart := indexEnd

	fmt.Printf("\n=== 数据区起始 @0x%06X ===\n", dataStart)

	// Check: is dataStart followed by zeros? How far?
	// If column-oriented, the first field (时间, 8 bytes/record) data starts here
	// Let's try to find time values

	// Approach 1: row-oriented, 16 bytes per record
	// Record: [MMDD:2][HHMM:2][price:4][volume:4][???4] or similar
	fmt.Println("\n=== 方案1: 行式存储, 16字节/记录 ===")

	// With 8,592 records per stock, test the first few records of stock 0
	testRecords := 10
	for recIdx := 0; recIdx < testRecords; recIdx++ {
		off := dataStart + uint32(recIdx)*recSize
		if off+16 > uint32(len(data)) {
			break
		}
		fmt.Printf("  Stock0 Rec%d @0x%06X:", recIdx, off)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", data[off+j])
		}

		// Try: [MMDD:2LE][HHMM:2LE][f1:4][f2:4][f3:4]
		mmdd := binary.LittleEndian.Uint16(data[off : off+2])
		hhmm := binary.LittleEndian.Uint16(data[off+2 : off+4])
		f1 := binary.LittleEndian.Uint32(data[off+4 : off+8])
		f2 := binary.LittleEndian.Uint32(data[off+8 : off+12])
		f3 := binary.LittleEndian.Uint32(data[off+12 : off+16])

		mm := int(mmdd) / 100
		dd := int(mmdd) % 100
		hh := int(hhmm) / 100
		mi := int(hhmm) % 100

		timeOK := mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 && mmdd > 0x0100
		if timeOK {
			fmt.Printf("  [MMDD=%02d/%02d HH:MM=%02d:%02d]", mm, dd, hh, mi)
		}
		fmt.Printf("  float: %.2f %.2f %.2f",
			math.Float32frombits(f1), math.Float32frombits(f2), math.Float32frombits(f3))
		fmt.Printf("  int32: %d %d %d", int32(f1), int32(f2), int32(f3))
		fmt.Println()
	}

	// Approach 2: maybe records per stock is different
	// Let's scan for MMDD patterns to find actual record boundaries
	fmt.Println("\n=== 方案2: 扫描 MMDD 模式定位记录 ===")

	// Search for valid MMDD patterns (as uint16 LE) in the data area
	type TimeRecord struct {
		Offset uint32
		MMDD   uint16
		HHMM   uint16
	}
	var timeRecords []TimeRecord
	for off := dataStart; off+4 < uint32(len(data)); off++ {
		mmdd := binary.LittleEndian.Uint16(data[off : off+2])
		mm := int(mmdd) / 100
		dd := int(mmdd) % 100
		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && mmdd > 0x0100 {
			hhmm := binary.LittleEndian.Uint16(data[off+2 : off+4])
			hh := int(hhmm) / 100
			mi := int(hhmm) % 100
			if hh <= 23 && mi <= 59 {
				timeRecords = append(timeRecords, TimeRecord{off, mmdd, hhmm})
			}
		}
		if len(timeRecords) > 200 {
			break
		}
	}
	fmt.Printf("  Found %d time candidates\n", len(timeRecords))
	if len(timeRecords) > 0 {
		// Check stride between consecutive records
		fmt.Println("  First 20:")
		for i := 0; i < 20 && i < len(timeRecords); i++ {
			t := &timeRecords[i]
			mm := int(t.MMDD) / 100
			dd := int(t.MMDD) % 100
			hh := int(t.HHMM) / 100
			mi := int(t.HHMM) % 100
			fmt.Printf("    @0x%06X: %02d/%02d %02d:%02d", t.Offset, mm, dd, hh, mi)
			if i > 0 {
				fmt.Printf("  stride=%d", t.Offset-timeRecords[i-1].Offset)
			}
			fmt.Println()
		}
	}

	// Approach 3: column-oriented
	// Field[0] = 时间, 8 bytes/record, starts at dataStart
	// Let's try to read it as uint64 or two uint32 per record
	fmt.Println("\n=== 方案3: 列式存储, 每字段独立数组 ===")

	// Total field bytes = 41
	// If column-oriented: data layout is
	// [时间_data: N*8][开盘_data: N*4][最高_data: N*4]...
	// Field i starts at: dataStart + sum(field[0..i-1].RecCount) * N
	// But we don't know N...

	// Alternative: field i starts at dataStart + (sum of field[0..i-1].RecCount)
	// Wait no, that would be the per-record offset, not the file offset

	// Actually, in a column-oriented file:
	// Field 0 data: offset dataStart, size = N * field[0].RecCount
	// Field 1 data: offset dataStart + N * field[0].RecCount, size = N * field[1].RecCount
	// ...
	// Total = sum(N * field[i].RecCount) = N * sum(field[i].RecCount) = N * totalFieldBytes
	// N = dataSize / totalFieldBytes

	if totalFieldBytes > 0 && dataSize%totalFieldBytes == 0 {
		N := dataSize / totalFieldBytes
		fmt.Printf("  N = %d records per stock (column-oriented)\n", N)

		// Field 0 (时间) starts at dataStart, has N*8 bytes
		// Try reading first 10 time values
		timeOff := dataStart
		fmt.Println("  时间字段 (8 bytes/record):")
		for i := 0; i < 10; i++ {
			off := timeOff + uint32(i)*8
			if off+8 > uint32(len(data)) {
				break
			}
			v0 := binary.LittleEndian.Uint32(data[off : off+4])
			v1 := binary.LittleEndian.Uint32(data[off+4 : off+8])
			fmt.Printf("    [%d] @0x%06X: %08x %08x | int: %d %d | float: %.4f %.4f\n",
				i, off, v0, v1, v0, v1,
				math.Float32frombits(v0), math.Float32frombits(v1))
		}
	} else {
		fmt.Printf("  dataSize not evenly divisible by totalFieldBytes (%d)\n", totalFieldBytes)
		fmt.Printf("  dataSize %% totalFieldBytes = %d\n", dataSize%totalFieldBytes)
	}

	// Approach 4: maybe the recCount IS the number of records per stock for that field
	// And field3 is the field size in bytes
	// Then each field has recCount records, each of field3 bytes
	// For 时间: recCount=8, field3=0 -> 8 records of 0 bytes? Doesn't make sense.

	// Let's also check: what if the FIRST index is stock index (not field index)?
	// Entry: [recCount:4][stock_name:4][???:4]
	// recCount = number of 16-byte records for that stock
	// The Chinese names are stock NAMES (like "沪铜", "沪金", etc.)
	// And fields (时间, 开盘, etc.) are implied column structure

	// Actually... the names we decoded were 时间, 开盘, 最高, etc.
	// These look like FIELD names not stock names.
	// Unless these are custom field names for a specific data type.

	// Let's check the DETAIL.DY2 header to compare
	fmt.Println("\n=== DETAIL.DY2 对比 ===")
	detail, err := os.ReadFile("E:/trade/DATA/DriverRTA/DETAIL.DY2")
	if err != nil {
		fmt.Println("  Cannot read:", err)
	} else {
		dMagic := binary.LittleEndian.Uint32(detail[0:4])
		dStocks := binary.LittleEndian.Uint32(detail[12:16])
		dRecSize := binary.LittleEndian.Uint32(detail[20:24])
		dDataSize := binary.LittleEndian.Uint32(detail[24:28])
		dDataType := binary.LittleEndian.Uint32(detail[28:32])
		fmt.Printf("  Magic=%d Stocks=%d RecSize=%d DataSize=%d Type=%d\n",
			dMagic, dStocks, dRecSize, dDataSize, dDataType)
		fmt.Printf("  FileSize=%d\n", len(detail))

		// DETAIL fields
		fmt.Println("  DETAIL field index:")
		for i := uint32(0); i < dStocks && i < 50; i++ {
			off := 0x20 + i*12
			if off+12 > uint32(len(detail)) {
				break
			}
			rc := binary.LittleEndian.Uint32(detail[off : off+4])
			name := gbkDecode(detail[off+4 : off+8])
			f3 := binary.LittleEndian.Uint32(detail[off+8 : off+12])
			isValid := false
			for _, b := range detail[off+4 : off+8] {
				if b >= 0x80 {
					isValid = true
					break
				}
			}
			if isValid {
				fmt.Printf("    [%2d] recCount=%-6d name=%-10s field3=%d\n", i, rc, name, f3)
			}
		}
	}

	// Approach 5: Check if there's a secondary data area
	// File size 8,806,400 > 32 + 492 + 5,636,608 = 5,637,132
	// Extra: 8,806,400 - 5,637,132 = 3,169,268 bytes
	// Maybe there's more data after the main data area

	fmt.Println("\n=== 文件尾部数据 ===")
	tailStart := dataStart + dataSize
	fmt.Printf("  Data area ends at: 0x%06X (file offset)\n", tailStart)
	fmt.Printf("  Remaining bytes: %d\n", len(data)-int(tailStart))
	if int(tailStart)+16 <= len(data) {
		fmt.Printf("  Tail data (first 256 bytes):\n")
		for offset := tailStart; offset < tailStart+256 && offset < uint32(len(data)); offset += 16 {
			fmt.Printf("    @0x%06X:", offset)
			end := offset + 16
			if end > uint32(len(data)) {
				end = uint32(len(data))
			}
			for j := offset; j < end; j++ {
				fmt.Printf(" %02x", data[j])
			}
			fmt.Println()
		}
	}
}

func gbkDecode(bytes []byte) string {
	result := ""
	for i := 0; i < len(bytes); i++ {
		b := bytes[i]
		if b == 0 {
			break
		}
		if b >= 0x20 && b < 0x7F {
			result += string(rune(b))
		} else if i+1 < len(bytes) && b >= 0x81 && bytes[i+1] >= 0x40 {
			result += fmt.Sprintf("\\x%02x%02x", b, bytes[i+1])
			i++
		} else {
			result += fmt.Sprintf("\\x%02x", b)
		}
	}
	return result
}
