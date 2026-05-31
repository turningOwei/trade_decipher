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

	fmt.Println("=== MIN.DY2 数据结构深入分析 ===\n")

	// Header
	_ = binary.LittleEndian.Uint32(data[0:4])   // magic
	_ = binary.LittleEndian.Uint32(data[4:8])   // separator
	bufSize := binary.LittleEndian.Uint32(data[8:12])
	stockCount := binary.LittleEndian.Uint32(data[12:16])
	field10 := binary.LittleEndian.Uint32(data[16:20])
	recSize := binary.LittleEndian.Uint32(data[20:24])
	dataSize := binary.LittleEndian.Uint32(data[24:28])
	dataType := binary.LittleEndian.Uint32(data[28:32])

	fmt.Printf("magic=%d sep=%q bufSize=%d stocks=%d field10=%d recSize=%d dataSize=%d type=%d\n",
		2, "____", bufSize, stockCount, field10, recSize, dataSize, dataType)
	fmt.Printf("File size: %d (0x%X)\n", len(data), len(data))
	fmt.Printf("Expected end: 0x20C + %d = 0x%X\n", dataSize, 0x20C+dataSize)
	fmt.Println()

	// Key offsets to examine
	keyOffsets := []uint32{0x20C, 0x1000, 0x10000, 0x100000, 0x200000, 0x300000, 0x400000, 0x500000, 0x560000, 0x560200, 0x565000, 0x565400}

	for _, off := range keyOffsets {
		if off+32 > uint32(len(data)) {
			continue
		}
		// Count non-zero bytes in 256-byte window
		nz := 0
		for i := uint32(0); i < 256 && off+i < uint32(len(data)); i++ {
			if data[off+i] != 0 {
				nz++
			}
		}
		fmt.Printf("@0x%06X: non-zero=%d/256 | ", off, nz)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf("%02x ", data[off+j])
		}
		fmt.Println()
	}

	// Focus on the first data block at 0x560200
	fmt.Println("\n=== 数据区 @0x560200 详细分析 ===")
	base := uint32(0x560200)

	// Dump 512 bytes
	fmt.Println("\nHex dump:")
	for offset := base; offset < base+512; offset += 16 {
		fmt.Printf("  %06x:", offset)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", data[offset+j])
		}
		fmt.Println()
	}

	// Interpret as 16-byte records
	fmt.Println("\n16字节记录解读:")
	for rec := 0; rec < 32; rec++ {
		off := base + uint32(rec)*16
		fmt.Printf("  记录%2d @%06x:", rec, off)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", data[off+j])
		}

		// Try as [mmdd:2][hhmm:2][open:4][high:4][low:4][close:4] (hypothetical)
		// First 4 bytes could be time
		w0 := binary.LittleEndian.Uint16(data[off : off+2])
		w1 := binary.LittleEndian.Uint16(data[off+2 : off+4])
		_ = binary.LittleEndian.Uint32(data[off+4 : off+8])
		_ = binary.LittleEndian.Uint32(data[off+8 : off+12])
		_ = binary.LittleEndian.Uint32(data[off+12 : off+16])

		mm := int(w0) / 100
		dd := int(w0) % 100
		hh := int(w1) / 100
		mi := int(w1) % 100
		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 && w0 > 0 && w1 > 0 {
			fmt.Printf("  <- %02d/%02d %02d:%02d", mm, dd, hh, mi)
		}

		fmt.Println()
	}

	// Check the second data block at 0x565400
	fmt.Println("\n=== 数据块 @0x565400 ===")
	base2 := uint32(0x565400)
	fmt.Println("Hex dump:")
	for offset := base2; offset < base2+256; offset += 16 {
		fmt.Printf("  %06x:", offset)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", data[offset+j])
		}
		fmt.Println()
	}

	// Also check: the gap between 0x560200 and 0x565400 is 0x5200 = 20992 bytes
	// What's in between?
	fmt.Println("\n=== 0x560200到0x565400之间 ===")
	// Count non-zero bytes per 256-byte page
	for offset := uint32(0x560200); offset < 0x565400; offset += 0x100 {
		nz := 0
		for j := uint32(0); j < 256; j++ {
			if data[offset+j] != 0 {
				nz++
			}
		}
		if nz > 0 {
			fmt.Printf("  @%06x: %d/256 non-zero\n", offset, nz)
		}
	}

	// Compare with DETAIL.DY2 to understand the pattern
	fmt.Println("\n=== 对比 DETAIL.DY2 ===")
	detail, err := os.ReadFile("E:/trade/DATA/DriverRTA/DETAIL.DY2")
	if err != nil {
		fmt.Printf("  无法读取: %v\n", err)
		return
	}
	fmt.Printf("  DETAIL.DY2 size: %d (0x%X)\n", len(detail), len(detail))
	dStockCount := binary.LittleEndian.Uint32(detail[12:16])
	dRecSize := binary.LittleEndian.Uint32(detail[20:24])
	dDataSize := binary.LittleEndian.Uint32(detail[24:28])
	fmt.Printf("  stocks=%d recSize=%d dataSize=%d\n", dStockCount, dRecSize, dDataSize)

	// Scan for non-zero regions in DETAIL
	fmt.Println("  DETAIL 非零区域:")
	detailCount := 0
	for offset := uint32(0x20C); offset < uint32(len(detail))-256; offset += 0x100 {
		nz := 0
		for j := uint32(0); j < 256; j++ {
			if detail[offset+j] != 0 {
				nz++
			}
		}
		if nz > 200 { // mostly non-zero page
			if detailCount < 10 {
				fmt.Printf("    @%06x: %d/256 non-zero\n", offset, nz)
			}
			detailCount++
		}
	}
	fmt.Printf("  共 %d 个密集数据页 (200+/256 non-zero)\n", detailCount)
}
