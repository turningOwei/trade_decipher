package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
)

func main() {
	// MIN.DY2 header in memory is at VA 0x04f3e8a0
	// The memory region at 0x04f08000 covers up to 0x04f5f000
	// So MIN.DY2 header is at offset 0x04f3e8a0 - 0x04f08000 = 0x368a0
	const memBase = uint32(0x04f08000)
	const minHeaderVA = uint32(0x04f3e8a0)

	mem, err := os.ReadFile("f:/code/trade_decipher/data/mem_0x04f08000.bin")
	if err != nil {
		fmt.Println("Cannot read memory dump:", err)
		return
	}
	fmt.Printf("Memory dump: %d bytes (VA 0x%08X - 0x%08X)\n\n",
		len(mem), memBase, memBase+uint32(len(mem)))

	// Find MIN.DY2 header in memory
	headerOff := minHeaderVA - memBase
	if int(headerOff)+32 > len(mem) {
		fmt.Println("Header offset out of range!")
		return
	}

	header := mem[headerOff : headerOff+32]
	magic := binary.LittleEndian.Uint32(header[0:4])
	_ = string(header[4:8])
	stockCount := binary.LittleEndian.Uint32(header[12:16])
	recSize := binary.LittleEndian.Uint32(header[20:24])
	dataSize := binary.LittleEndian.Uint32(header[24:28])
	dataType := binary.LittleEndian.Uint32(header[28:32])

	fmt.Printf("=== MIN.DY2 Header (from memory at VA 0x%08X) ===\n", minHeaderVA)
	fmt.Printf("  Magic: %d\n", magic)
	fmt.Printf("  Stocks: %d\n", stockCount)
	fmt.Printf("  RecSize: %d\n", recSize)
	fmt.Printf("  DataSize: %d bytes\n", dataSize)
	fmt.Printf("  DataType: %d\n\n", dataType)

	// Stock index: 41 entries * 12 bytes each, starting at headerOff+0x20
	fmt.Println("=== 股票索引 (41条目, 每12字节) ===")
	type StockInfo struct {
		Index    int
		Offset   uint32
		RecCount uint32
		Name     string
		Field3   uint32
	}
	var stocks []StockInfo
	for i := 0; i < int(stockCount); i++ {
		off := headerOff + 0x20 + uint32(i)*12
		if int(off)+12 > len(mem) {
			break
		}
		recCount := binary.LittleEndian.Uint32(mem[off : off+4])
		nameBytes := mem[off+4 : off+8]
		field3 := binary.LittleEndian.Uint32(mem[off+8 : off+12])

		name := gbkDecode(nameBytes)
		// Check if it looks like a valid stock name
		isValid := false
		for _, b := range nameBytes {
			if b >= 0x80 || (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) {
				isValid = true
			}
		}

		if isValid && name != "" {
			s := StockInfo{Index: len(stocks), Offset: off, RecCount: recCount, Name: name, Field3: field3}
			stocks = append(stocks, s)
			fmt.Printf("  [%2d] @mem+0x%05X: recCount=%-8d name=%-12s field3=%d\n",
				i, off-memBase, recCount, name, field3)
		}
	}
	fmt.Printf("  有效品种: %d / %d\n\n", len(stocks), stockCount)

	// Now: where is the actual data for each stock?
	// The data pointers are stored in the file handle management structure
	// at VA 0x04f4xxxx region (mem_0x04f60000.bin)

	// But based on the code analysis, the data is read from:
	// - The file handle structure contains a pointer to the data
	// - The data is organized as: for each stock, an array of 16-byte records

	// Let's look at the 0x04f60000 memory region for file handle info
	fmt.Println("=== 文件句柄管理区 (VA 0x04f60000) ===")
	handleMem, err := os.ReadFile("f:/code/trade_decipher/data/mem_0x04f60000.bin")
	if err != nil {
		fmt.Println("Cannot read handle memory:", err)
		return
	}

	// Search for MIN.DY2 references or stock codes
	fmt.Printf("  Handle dump size: %d bytes\n\n", len(handleMem))

	// Dump first 256 bytes
	fmt.Println("  前256字节:")
	for offset := uint32(0); offset < 256; offset += 16 {
		fmt.Printf("    @0x%06X:", offset)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", handleMem[offset+j])
		}
		fmt.Print("  ")
		for j := uint32(0); j < 16; j++ {
			b := handleMem[offset+j]
			if b >= 0x20 && b < 0x7F {
				fmt.Printf("%c", b)
			} else {
				fmt.Printf(".")
			}
		}
		fmt.Println()
	}

	// Search for recognizable patterns: stock codes, file paths, etc.
	fmt.Println("\n=== 搜索可识别模式 ===")

	// Look for "MIN" string
	for i := 0; i+3 < len(handleMem); i++ {
		if handleMem[i] == 'M' && handleMem[i+1] == 'I' && handleMem[i+2] == 'N' {
			fmt.Printf("  Found 'MIN' at offset 0x%06X\n", i)
		}
	}

	// Look for data pointers (addresses in 0x04f3xxxx range)
	for i := 0; i+4 < len(handleMem); i += 4 {
		addr := binary.LittleEndian.Uint32(handleMem[i : i+4])
		if addr >= 0x04F30000 && addr <= 0x04F50000 {
			fmt.Printf("  Pointer 0x%08X at offset 0x%06X", addr, i)
			// Show context
			if i >= 16 {
				fmt.Print("  context: ")
				for j := i - 16; j < i+4; j++ {
					fmt.Printf("%02x ", handleMem[j])
				}
			}
			fmt.Println()
		}
	}

	// Now let's also check: where does each stock's data actually live?
	// Based on the code analysis at VA 0x004FD128:
	// The data is stored in a structure pointed to by [0x04F48F0F]
	// Each stock entry has: [dataPtr:4][recCount:4][recSize:4][???:4]

	// Check 0x04f00000 region for this structure
	fmt.Println("\n=== 检查 0x04f00000 区域 ===")
	mem0, err := os.ReadFile("f:/code/trade_decipher/data/mem_0x04f00000.bin")
	if err != nil {
		fmt.Println("Cannot read:", err)
		return
	}
	fmt.Printf("  Size: %d bytes\n", len(mem0))

	// 0x04F48F0F - 0x04f00000 = 0x48F0F
	off48f0f := uint32(0x48F0F)
	if int(off48f0f)+4 <= len(mem0) {
		val := binary.LittleEndian.Uint32(mem0[off48f0f : off48f0f+4])
		fmt.Printf("  [0x04F48F0F] = 0x%08X\n", val)
		// Dump surrounding area
		fmt.Printf("  Context:\n")
		for offset := off48f0f - 32; offset < off48f0f+64; offset += 16 {
			if int(offset) < 0 || int(offset)+16 > len(mem0) {
				continue
			}
			fmt.Printf("    @0x%06X:", offset)
			for j := uint32(0); j < 16; j++ {
				fmt.Printf(" %02x", mem0[offset+j])
			}
			fmt.Print("  ")
			for j := uint32(0); j < 16; j++ {
				b := mem0[offset+j]
				if b >= 0x20 && b < 0x7F {
					fmt.Printf("%c", b)
				} else {
					fmt.Printf(".")
				}
			}
			fmt.Println()
		}
	}

	// Let's also try to find the actual data records by searching for
	// MMDD patterns in the memory regions where data should be stored
	fmt.Println("\n=== 在内存中搜索 MMDD 时间数据 ===")

	// The data for each stock should be in the memory region pointed to
	// by the file handle structure. Let's search in the 0x04f60000 region.

	for offset := uint32(0); offset+4 < uint32(len(handleMem)); offset += 2 {
		val := binary.LittleEndian.Uint16(handleMem[offset : offset+2])
		mm := int(val) / 100
		dd := int(val) % 100
		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && val > 0x0100 {
			// Check if next 2 bytes look like HHMM
			nextVal := binary.LittleEndian.Uint16(handleMem[offset+2 : offset+4])
			hh := int(nextVal) / 100
			mi := int(nextVal) % 100
			if hh <= 23 && mi <= 59 && nextVal > 0 {
				// This could be a time record!
				// Check surrounding bytes for price data
				fmt.Printf("  @0x%06X: MMDD=%04d (%02d月%02d日) HHMM=%04d (%02d:%02d) | ",
					offset, val, mm, dd, nextVal, hh, mi)
				for j := uint32(0); j < 12; j++ {
					fmt.Printf("%02x ", handleMem[offset+j])
				}
				fmt.Println()
			}
		}
	}

	// Let's also look at the disk file more carefully - maybe the field index
	// uses a different stride
	fmt.Println("\n=== 重新分析磁盘文件字段索引 ===")
	disk, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println(err)
		return
	}

	// Try 8-byte stride: [recCount:4][name:4]
	fmt.Println("\n8字节步长:")
	for i := 0; i < 50; i++ {
		off := uint32(0x20 + i*8)
		if int(off)+8 > len(disk) {
			break
		}
		recCount := binary.LittleEndian.Uint32(disk[off : off+4])
		nameBytes := disk[off+4 : off+8]

		// Check if it looks like GBK Chinese
		isGBK := false
		if len(nameBytes) >= 2 && nameBytes[0] >= 0x80 && nameBytes[1] >= 0x40 {
			isGBK = true
		}
		if isGBK {
			name := gbkDecode(nameBytes)
			fmt.Printf("  [%2d] @0x%03X: recCount=%-10d name=%s\n", i, off, recCount, name)
		}
	}

	// Try 12-byte stride: [recCount:4][name:4][field3:4]
	fmt.Println("\n12字节步长:")
	for i := 0; i < 50; i++ {
		off := uint32(0x20 + i*12)
		if int(off)+12 > len(disk) {
			break
		}
		recCount := binary.LittleEndian.Uint32(disk[off : off+4])
		nameBytes := disk[off+4 : off+8]
		field3 := binary.LittleEndian.Uint32(disk[off+8 : off+12])

		isGBK := false
		if len(nameBytes) >= 2 && nameBytes[0] >= 0x80 && nameBytes[1] >= 0x40 {
			isGBK = true
		}
		if isGBK {
			name := gbkDecode(nameBytes)
			fmt.Printf("  [%2d] @0x%03X: recCount=%-10d name=%-12s field3=%d\n", i, off, recCount, name, field3)
		}
	}

	// Try 4-byte stride: just [name:4] (recCount is separate)
	fmt.Println("\n4字节步长:")
	for i := 0; i < 80; i++ {
		off := uint32(0x20 + i*4)
		if int(off)+4 > len(disk) {
			break
		}
		nameBytes := disk[off : off+4]
		isGBK := false
		if len(nameBytes) >= 2 && nameBytes[0] >= 0x80 && nameBytes[1] >= 0x40 {
			isGBK = true
		}
		if isGBK {
			name := gbkDecode(nameBytes)
			// Show prev 4 bytes (could be recCount)
			prevOff := off - 4
			var prev uint32
			if int(prevOff) >= 0x20 {
				prev = binary.LittleEndian.Uint32(disk[prevOff : prevOff+4])
			}
			fmt.Printf("  [%2d] @0x%03X: prev=%-10d name=%s\n", i, off, prev, name)
		}
	}

	// Now let's try to find the actual data for the first stock
	// The stock index says recCount=X for each stock
	// If recCount is the number of records, then data starts somewhere
	// and each record is 16 bytes

	// Let's look at what's at offset 0x560200 in the disk file
	fmt.Println("\n=== 磁盘文件偏移 0x560200 ===")
	off560200 := uint32(0x560200)
	if int(off560200)+64 <= len(disk) {
		fmt.Printf("  Hex: ")
		for j := uint32(0); j < 64; j++ {
			fmt.Printf("%02x ", disk[off560200+j])
		}
		fmt.Println()

		// Interpret as records
		fmt.Println("  作为16字节记录:")
		for rec := 0; rec < 4; rec++ {
			o := off560200 + uint32(rec)*16
			fmt.Printf("    记录%d: ", rec)
			for j := uint32(0); j < 16; j++ {
				fmt.Printf("%02x ", disk[o+j])
			}

			// Try float32 for bytes 4-7, 8-11, 12-15
			f1 := math.Float32frombits(binary.LittleEndian.Uint32(disk[o+4 : o+8]))
			f2 := math.Float32frombits(binary.LittleEndian.Uint32(disk[o+8 : o+12]))
			f3 := math.Float32frombits(binary.LittleEndian.Uint32(disk[o+12 : o+16]))
			fmt.Printf(" | float: %.4f %.4f %.4f", f1, f2, f3)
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
