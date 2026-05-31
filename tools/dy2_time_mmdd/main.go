package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	data, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println("=== MIN.DY2 MMDD时间格式搜索 ===\n")

	// Header
	stockCount := binary.LittleEndian.Uint32(data[12:16])
	recSize := binary.LittleEndian.Uint32(data[20:24])
	dataSize := binary.LittleEndian.Uint32(data[24:28])
	dataType := binary.LittleEndian.Uint32(data[28:32])

	fmt.Printf("Header: stocks=%d recSize=%d dataSize=%d type=%d\n",
		stockCount, recSize, dataSize, dataType)
	fmt.Printf("File size: %d bytes\n\n", len(data))

	// Field index (12-byte entries)
	fmt.Println("=== 字段索引 ===")
	type Field struct {
		Index    int
		Offset   uint32
		RecCount uint32
		Field3   uint32
		Name     string
	}
	var fields []Field
	for i := 0; i < 60; i++ {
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
			f := Field{Index: len(fields), Offset: off, RecCount: recCount, Field3: field3, Name: name}
			fields = append(fields, f)
			fmt.Printf("  [%d] @0x%03x: recCount=%-5d name=%-8s field3=%d\n",
				f.Index, off, recCount, name, field3)
		}
	}
	fmt.Printf("共 %d 个命名字段, 总条目数=%d, 索引区结束于 0x%06x\n\n",
		len(fields), stockCount, uint32(0x20)+stockCount*12)

	// Time format: MMDD as uint16 or uint32
	// 0422 09:31 means: month=4, day=22, hour=9, minute=31
	// Could be stored as: [MMDD:2 bytes][HHMM:2 bytes] = 4 bytes per time record
	// Or as BCD: 0x0422 and 0x0931

	// Search for MMDD patterns
	fmt.Println("=== 搜索 MMDD 格式 (如 0422=0x01A6) ===")
	// MMDD as uint16: valid range 0x0101 to 0x1231
	// HHMM as uint16: valid range 0x0000 to 0x2359
	found := 0
	for offset := uint32(0x100); offset < uint32(len(data))-4; offset += 2 {
		mmdd := binary.LittleEndian.Uint16(data[offset : offset+2])
		hhmm := binary.LittleEndian.Uint16(data[offset+2 : offset+4])

		mm := int(mmdd) / 100
		dd := int(mmdd) % 100
		hh := int(hhmm) / 100
		mi := int(hhmm) % 100

		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 && hhmm > 0 {
			fmt.Printf("  @0x%06x: MMDD=%04d HHMM=%04d -> %02d月%02d日 %02d:%02d\n",
				offset, mmdd, hhmm, mm, dd, hh, mi)
			found++
			if found >= 30 {
				break
			}
		}
	}

	// Also try Big Endian for MMDD
	fmt.Println("\n=== 搜索 MMDD 格式 (Big Endian) ===")
	found = 0
	for offset := uint32(0x100); offset < uint32(len(data))-4; offset += 2 {
		mmdd := binary.BigEndian.Uint16(data[offset : offset+2])
		hhmm := binary.BigEndian.Uint16(data[offset+2 : offset+4])

		mm := int(mmdd) / 100
		dd := int(mmdd) % 100
		hh := int(hhmm) / 100
		mi := int(hhmm) % 100

		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 && hhmm > 0 {
			fmt.Printf("  @0x%06x: MMDD=%04d HHMM=%04d -> %02d月%02d日 %02d:%02d\n",
				offset, mmdd, hhmm, mm, dd, hh, mi)
			found++
			if found >= 30 {
				break
			}
		}
	}

	// Try BCD encoding: 0422 as 0x04 0x22, 0931 as 0x09 0x31
	fmt.Println("\n=== 搜索 BCD 格式 (0xMM 0xDD 0xHH 0xMM) ===")
	found = 0
	for offset := uint32(0x100); offset < uint32(len(data))-4; offset++ {
		b0 := data[offset]
		b1 := data[offset+1]
		b2 := data[offset+2]
		b3 := data[offset+3]

		mm := int(b0>>4)*10 + int(b0&0x0F)
		dd := int(b1>>4)*10 + int(b1&0x0F)
		hh := int(b2>>4)*10 + int(b2&0x0F)
		mi := int(b3>>4)*10 + int(b3&0x0F)

		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 {
			// Verify BCD: each nibble should be 0-9
			valid := true
			for _, b := range []byte{b0, b1, b2, b3} {
				if (b>>4) > 9 || (b&0x0F) > 9 {
					valid = false
					break
				}
			}
			if valid {
				fmt.Printf("  @0x%06x: BCD=%02x %02x %02x %02x -> %02d月%02d日 %02d:%02d\n",
					offset, b0, b1, b2, b3, mm, dd, hh, mi)
				found++
				if found >= 30 {
					break
				}
			}
		}
	}

	// Try raw uint32 as YYYYMMDD (e.g., 20240422)
	fmt.Println("\n=== 搜索 YYYYMMDD 格式 (uint32 LE) ===")
	found = 0
	for offset := uint32(0x100); offset < uint32(len(data))-4; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		year := int(val) / 10000
		month := (int(val) % 10000) / 100
		day := int(val) % 100
		if year >= 2020 && year <= 2026 && month >= 1 && month <= 12 && day >= 1 && day <= 31 {
			fmt.Printf("  @0x%06x: %d -> %d-%02d-%02d\n", offset, val, year, month, day)
			found++
			if found >= 20 {
				break
			}
		}
	}

	// Let's also look at the raw bytes around offset 0x25c where we found "timestamps" before
	fmt.Println("\n=== 偏移 0x250-0x280 原始数据 ===")
	for offset := uint32(0x250); offset < 0x280; offset += 16 {
		fmt.Printf("  @0x%06x:", offset)
		for j := uint32(0); j < 16 && offset+j < uint32(len(data)); j++ {
			fmt.Printf(" %02x", data[offset+j])
		}
		fmt.Println()
	}

	// Print as uint32
	fmt.Println("\n以 uint32 解读:")
	for offset := uint32(0x250); offset < 0x280; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		fmt.Printf("  @0x%06x: 0x%08x = %d\n", offset, val, val)
	}

	// Print as uint16
	fmt.Println("\n以 uint16 解读:")
	for offset := uint32(0x250); offset < 0x280; offset += 2 {
		val := binary.LittleEndian.Uint16(data[offset : offset+2])
		fmt.Printf("  @0x%06x: 0x%04x = %d", offset, val, val)
		// Check if it could be MMDD or HHMM
		mm := int(val) / 100
		dd := int(val) % 100
		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 {
			fmt.Printf("  <- 可能是 %02d月%02d日", mm, dd)
		}
		hh := int(val) / 100
		mi := int(val) % 100
		if hh >= 0 && hh <= 23 && mi >= 0 && mi <= 59 {
			fmt.Printf("  <- 可能是 %02d:%02d", hh, mi)
		}
		fmt.Println()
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
