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

	fmt.Println("=== MIN.DY2 数据区定位 ===\n")

	stockCount := binary.LittleEndian.Uint32(data[12:16])
	recSize := binary.LittleEndian.Uint32(data[20:24])
	dataSize := binary.LittleEndian.Uint32(data[24:28])

	fmt.Printf("Header: stocks=%d recSize=%d dataSize=%d\n", stockCount, recSize, dataSize)
	fmt.Printf("File size: %d bytes\n", len(data))

	// Scan for where data actually begins (non-zero region after index)
	fmt.Println("\n扫描非零区域:")
	indexEnd := uint32(0x20) + stockCount*12
	fmt.Printf("  索引区结束: 0x%06x\n", indexEnd)

	inData := false
	dataStart := uint32(0)
	nonZeroRegions := []struct{ start, end uint32 }{}

	for offset := indexEnd; offset < uint32(len(data)); offset++ {
		if data[offset] != 0 {
			if !inData {
				dataStart = offset
				inData = true
			}
		} else {
			if inData {
				nonZeroRegions = append(nonZeroRegions, struct{ start, end uint32 }{dataStart, offset})
				inData = false
			}
		}
	}
	if inData {
		nonZeroRegions = append(nonZeroRegions, struct{ start, end uint32 }{dataStart, uint32(len(data))})
	}

	fmt.Printf("  找到 %d 个非零区域:\n", len(nonZeroRegions))
	for i, r := range nonZeroRegions {
		size := r.end - r.start
		pct := float64(size) / float64(len(data)) * 100
		fmt.Printf("    [%d] 0x%06x - 0x%06x (%8d bytes, %.1f%%)\n", i, r.start, r.end, size, pct)
	}

	// Now analyze the first big data region
	if len(nonZeroRegions) > 0 {
		r := nonZeroRegions[0]
		fmt.Printf("\n=== 第一个数据区域分析 (0x%06x - 0x%06x) ===\n", r.start, r.end)

		// Dump first 256 bytes
		fmt.Println("\n前256字节 (hex):")
		for offset := r.start; offset < r.start+256 && offset < r.end; offset += 16 {
			fmt.Printf("  @0x%06x:", offset)
			for j := uint32(0); j < 16 && offset+j < r.end; j++ {
				fmt.Printf(" %02x", data[offset+j])
			}
			fmt.Println()
		}

		// Interpret as uint16 pairs
		fmt.Println("\n以 uint16 对解读:")
		for offset := r.start; offset < r.start+64 && offset+2 <= r.end; offset += 2 {
			val := binary.LittleEndian.Uint16(data[offset : offset+2])
			fmt.Printf("  @0x%06x: 0x%04x = %5d", offset, val, val)
			// MMDD check
			mm := int(val) / 100
			dd := int(val) % 100
			if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 {
				fmt.Printf("  <- MMDD: %02d月%02d日", mm, dd)
			}
			// HHMM check
			hh := int(val) / 100
			mi := int(val) % 100
			if hh >= 0 && hh <= 23 && mi >= 0 && mi <= 59 && val > 0 {
				fmt.Printf("  <- HHMM: %02d:%02d", hh, mi)
			}
			fmt.Println()
		}

		// Interpret as uint32
		fmt.Println("\n以 uint32 解读:")
		for offset := r.start; offset < r.start+64 && offset+4 <= r.end; offset += 4 {
			val := binary.LittleEndian.Uint32(data[offset : offset+4])
			fmt.Printf("  @0x%06x: 0x%08x = %d\n", offset, val, val)
		}
	}

	// Also check: maybe the data is packed with records of 16 bytes
	// starting at some specific offset. Let's try different offsets.
	fmt.Println("\n=== 尝试不同起始偏移的16字节记录 ===")

	// Check if data starts right after index (with possible padding)
	// Try offsets: indexEnd, 0x1000, 0x10000, etc.
	testOffsets := []uint32{indexEnd, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000}

	for _, baseOff := range testOffsets {
		if baseOff+48 > uint32(len(data)) {
			continue
		}
		// Read first 3 records (48 bytes)
		fmt.Printf("\n从 0x%06x 开始 (每16字节一条记录):\n", baseOff)
		for rec := 0; rec < 3; rec++ {
			off := baseOff + uint32(rec)*16
			if off+16 > uint32(len(data)) {
				break
			}
			fmt.Printf("  记录%d @0x%06x:", rec, off)
			for j := uint32(0); j < 16; j++ {
				fmt.Printf(" %02x", data[off+j])
			}
			fmt.Println()

			// Try interpreting first 4 bytes as uint16 MMDD + uint16 HHMM
			mmdd := binary.LittleEndian.Uint16(data[off : off+2])
			hhmm := binary.LittleEndian.Uint16(data[off+2 : off+4])
			mm := int(mmdd) / 100
			dd := int(mmdd) % 100
			hh := int(hhmm) / 100
			mi := int(hhmm) % 100
			if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 {
				fmt.Printf("          -> 时间: %02d月%02d日 %02d:%02d\n", mm, dd, hh, mi)
			}
		}
	}
}
