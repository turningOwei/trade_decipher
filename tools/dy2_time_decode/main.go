package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"time"
)

func main() {
	data, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println("=== MIN.DY2 完整文件结构分析 ===\n")

	// Header (0x00 - 0x1F)
	fmt.Println("=== 文件头部 (0x00-0x1F) ===")
	magic := binary.LittleEndian.Uint32(data[0:4])
	sep := string(data[4:8])
	field08 := binary.LittleEndian.Uint32(data[8:12])
	stockCount := binary.LittleEndian.Uint32(data[12:16])
	field10 := binary.LittleEndian.Uint32(data[16:20])
	recSize := binary.LittleEndian.Uint32(data[20:24])
	dataSize := binary.LittleEndian.Uint32(data[24:28])
	dataType := binary.LittleEndian.Uint32(data[28:32])

	fmt.Printf("  [0x00] Magic:       %d\n", magic)
	fmt.Printf("  [0x04] Separator:   %q\n", sep)
	fmt.Printf("  [0x08] Buffer size: %d\n", field08)
	fmt.Printf("  [0x0C] 品种数量:    %d\n", stockCount)
	fmt.Printf("  [0x10] Record size: %d\n", field10)
	fmt.Printf("  [0x14] 记录大小:    %d bytes\n", recSize)
	fmt.Printf("  [0x18] 数据区大小:  %d bytes\n", dataSize)
	fmt.Printf("  [0x1C] 数据类型:    %d (1=日线, 2=分钟, 5=5分钟)\n", dataType)

	// The field index starts at 0x20
	// From memory dump we know the field names are at offset+4 of each 12-byte entry
	// And the data is stored in column-oriented format

	fmt.Println("\n=== 字段索引 (从 0x20 开始，每12字节一个字段) ===")

	// We need to figure out the actual entry size
	// From memory dump: field entries are 12 bytes each
	// [recCount:4][name:4][field3:4]
	// The names we decoded from memory:
	// 0x28: 时间 (time)
	// 0x44: 开盘 (open)
	// 0x5c: 最高 (highest)
	// etc.

	// But the memory dump showed entries at:
	// 0x20: recCount=10, ???, field3=8
	// 0x2c: recCount=3837571530, zeros, field3=0

	// Actually the 12-byte pattern from the disk file is:
	// [count:4][name:4][?:4]
	// But these don't align at 12-byte boundaries

	// Let me check if the structure is:
	// [count:4][?:4][name:4][?:4] = 16 bytes
	fmt.Println("\n尝试16字节条目格式:")
	for i := 0; i < 20; i++ {
		off := 0x20 + i*16
		if off+16 > len(data) {
			break
		}
		recCount := binary.LittleEndian.Uint32(data[off : off+4])
		field4 := binary.LittleEndian.Uint32(data[off+4 : off+8])
		nameBytes := data[off+8 : off+12]
		fieldC := binary.LittleEndian.Uint32(data[off+12 : off+16])

		name := gbkDecode(nameBytes)
		fmt.Printf("  [%2d] @0x%03x: count=%5d  field4=0x%08x  name=%-6s  fieldC=%d\n",
			i, off, recCount, field4, name, fieldC)
	}

	// Actually from the memory scan results, the entries were:
	// @0x0020: count=10, field2=1, field3=8
	// @0x0028: count=e4bcb1ca, name=时间, field3=0
	// This suggests 8-byte entries!

	fmt.Println("\n尝试8字节条目格式:")
	for i := 0; i < 30; i++ {
		off := 0x20 + i*8
		if off+8 > len(data) {
			break
		}
		recCount := binary.LittleEndian.Uint32(data[off : off+4])
		field4 := binary.LittleEndian.Uint32(data[off+4 : off+8])

		// Try to decode as name
		name := gbkDecode(data[off+4 : off+8])
		if recCount < 100 || (recCount < 0x10000 && field4 == 0) {
			fmt.Printf("  [%2d] @0x%03x: count=%-5d  name=%s\n",
				i, off, recCount, name)
		}
	}

	// Let's also try: [count:4][name:4] = 8 bytes, with no extra field
	// And the field names from memory are: 时间, 开盘, 最高, 最低, 收盘, 总量, 总额, 持仓, 买盘, 标志

	fmt.Println("\n=== 磁盘文件字段名称解码 ===")
	// The memory dump showed these at specific offsets:
	// DETAIL.DY2 at 0x04f3e564 has 45 stocks, MIN.DY2 at 0x04f3e8a4 has 41 stocks
	// Let's look at the field names in the DETAIL file since it has more fields

	detail, err := os.ReadFile("E:/trade/DATA/DriverRTA/DETAIL.DY2")
	if err == nil {
		fmt.Println("DETAIL.DY2 字段:")
		for i := 0; i < 50; i++ {
			off := 0x20 + i*8
			if off+8 > len(detail) {
				break
			}
			recCount := binary.LittleEndian.Uint32(detail[off : off+4])
			nameBytes := detail[off+4 : off+8]

			name := gbkDecode(nameBytes)
			// Only print if it looks like a real name (high byte chars)
			if nameBytes[0] >= 0x80 || recCount < 20 {
				fmt.Printf("  [%2d] @0x%03x: count=%-5d  name=%s\n",
					i, off, recCount, name)
			}
		}
	}

	// Now let's analyze the actual data records
	// The data area starts at some offset after the field index
	fmt.Println("\n=== 数据记录区分析 ===")

	// From the header: dataSize = 5636608, recSize = 16
	// The data area likely starts after the field index
	// Let's find where the data starts

	// The file is column-oriented: for each stock, for each field, the data is stored
	// Stock 0: field0_data, field1_data, ..., fieldN_data
	// Stock 1: field0_data, field1_data, ..., fieldN_data

	// Or it might be row-oriented: for each stock, each record is 16 bytes
	// with fields packed together

	// Let's look for the data area at offset 0x200+
	fmt.Printf("  File size: %d bytes\n", len(data))
	fmt.Printf("  Expected data: %d bytes (%d records of %d bytes each)\n",
		dataSize, dataSize/16, recSize)

	// Scan for non-zero data starting from offset 0x200
	fmt.Println("\n  扫描非零数据区:")
	for offset := 0x200; offset < 0x1000; offset += 0x40 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		if val > 0 {
			// Print surrounding data
			fmt.Printf("    @0x%06x:", offset)
			for j := 0; j < 16 && offset+j < len(data); j++ {
				fmt.Printf(" %02x", data[offset+j])
			}
			fmt.Println()
		}
	}

	// Now let's try to decode time records
	// The "时间" field has 8-byte records (count should match number of time records)
	// Windows FILETIME is 8 bytes (100-nanosecond intervals since 1601-01-01)

	fmt.Println("\n=== 尝试解析时间数据 ===")
	// The time data might be at a fixed offset after the field index
	// If there are 41 stocks with 12-byte field entries = 492 bytes of index
	// Plus 32-byte header = 524 bytes total header+index

	// For MIN data, let's look at the data area
	// If column-oriented: time data would be first
	// If row-oriented: each 16-byte record has time embedded

	// Let's try interpreting the data at offset 0x200 as time records
	for offset := 0x200; offset < 0x300; offset += 8 {
		if offset+8 > len(data) {
			break
		}
		val64 := binary.LittleEndian.Uint64(data[offset : offset+8])
		val32_0 := binary.LittleEndian.Uint32(data[offset : offset+4])
		val32_1 := binary.LittleEndian.Uint32(data[offset+4 : offset+8])

		// Try as Windows FILETIME
		if val64 > 0 {
			fileTime := windowsFileTimeToTime(val64)
			if !fileTime.IsZero() && fileTime.Year() >= 1990 && fileTime.Year() <= 2030 {
				fmt.Printf("  @0x%06x: FILETIME -> %s\n", offset, fileTime.Format("2006-01-02 15:04:05"))
			}

			// Try as date (YYYYMMDD) + time (HHMMSS)
			if val32_0 >= 19900000 && val32_0 <= 20300000 {
				date := int(val32_0)
				year := date / 10000
				month := (date % 10000) / 100
				day := date % 100
				fmt.Printf("  @0x%06x: Date=%d-%02d-%02d, time_val=0x%08x\n",
					offset, year, month, day, val32_1)
			}

			// Try as Unix timestamp
			if val32_0 > 900000000 && val32_0 < 2000000000 {
				t := time.Unix(int64(val32_0), 0)
				fmt.Printf("  @0x%06x: Unix=%d -> %s\n", offset, val32_0,
					t.Format("2006-01-02 15:04:05"))
			}
		}
	}
}

func windowsFileTimeToTime(ft uint64) time.Time {
	// Windows FILETIME: 100-nanosecond intervals since 1601-01-01
	// Unix epoch is 11644473600 seconds after 1601-01-01
	if ft == 0 {
		return time.Time{}
	}
	secs := int64(ft/10000000) - 11644473600
	nsecs := int64(ft%10000000) * 100
	return time.Unix(secs, nsecs)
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
