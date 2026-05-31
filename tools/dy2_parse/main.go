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

	fmt.Println("=== MIN.DY2 Header (first 256 bytes, detailed) ===\n")

	// Print raw hex with better formatting
	for i := 0; i < 256; i += 16 {
		chunk := data[i : i+16]
		hexStr := ""
		asciiStr := ""
		for j, b := range chunk {
			hexStr += fmt.Sprintf("%02x", b)
			if j%2 == 1 {
				hexStr += " "
			}
			if b >= 0x20 && b < 0x7F {
				asciiStr += string(rune(b))
			} else {
				asciiStr += "."
			}
		}
		// Also show as uint32 values
		v0 := binary.LittleEndian.Uint32(chunk[0:4])
		v1 := binary.LittleEndian.Uint32(chunk[4:8])
		v2 := binary.LittleEndian.Uint32(chunk[8:12])
		v3 := binary.LittleEndian.Uint32(chunk[12:16])

		fmt.Printf("  0x%04x: %s  %s   d[%d]=%10d  d[%d]=%10d  d[%d]=%10d  d[%d]=%10d\n",
			i, hexStr, asciiStr, i, v0, i+4, v1, i+8, v2, i+12, v3)
	}

	// Parse known header
	fmt.Printf("\n=== Known Header Fields ===\n")
	fmt.Printf("  [0x00] Version/Type:    %d\n", binary.LittleEndian.Uint32(data[0:4]))
	fmt.Printf("  [0x04] Separator:       %q\n", string(data[4:8]))
	fmt.Printf("  [0x0C] Stock count:     %d\n", binary.LittleEndian.Uint32(data[12:16]))
	fmt.Printf("  [0x14] Record size:     %d bytes\n", binary.LittleEndian.Uint32(data[20:24]))
	fmt.Printf("  [0x18] File size:       %d bytes\n", binary.LittleEndian.Uint32(data[24:28]))
	fmt.Printf("  [0x1C] Data type:       %d (1=DAY, 2=MIN, 5=5MIN, 8=DETAIL, 9=ORDER, 16=TRANSACTION?)\n",
		binary.LittleEndian.Uint32(data[28:32]))

	// The entries appear to start at 0x20
	// Each entry is 12 bytes: [count:4][name:4][?:4]
	// But there are also zero entries interspersed

	fmt.Printf("\n=== Non-zero entries (12-byte records from 0x20) ===\n")
	entryNum := 0
	for offset := 0x20; offset < 0x200; offset += 12 {
		count := binary.LittleEndian.Uint32(data[offset : offset+4])
		name := data[offset+4 : offset+8]
		field3 := binary.LittleEndian.Uint32(data[offset+8 : offset+12])

		if count > 0 || name[0] != 0 {
			nameStr := decodeName(name)
			fmt.Printf("  [%2d] @0x%04x: count=%5d  name_bytes=%s  name=%s  field3=0x%08x(%d)\n",
				entryNum, offset, count, name, nameStr, field3, field3)
		}
		entryNum++
	}

	// Now look at the data area
	// The file is 8806400 bytes, header says data starts at some offset
	// Let's find where actual data records are
	fmt.Printf("\n=== Data area scan ===\n")
	fmt.Printf("  File size: %d bytes\n", len(data))
	fmt.Printf("  Expected data size from header: %d bytes\n", binary.LittleEndian.Uint32(data[24:28]))

	// The 16-byte records should contain OHLCV data
	// Let's find a non-zero region that looks like it has 16-byte records
	for offset := 0x200; offset < len(data)-16; offset += 0x100 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		if val > 0 && val < 0x30000000 {
			// Print first few records in this region
			fmt.Printf("\n  Non-zero region at 0x%06x:\n", offset)
			for j := 0; j < 8 && offset+j*16+16 <= len(data); j++ {
				rec := data[offset+j*16 : offset+j*16+16]
				fmt.Printf("    @0x%06x: %s\n", offset+j*16, hexDump(rec))
			}
			// Skip ahead
			offset += 0x1000
		}
	}
}

func decodeName(bytes []byte) string {
	// Try to decode GBK name
	// Common stock market names in GBK
	result := ""
	i := 0
	for i < len(bytes) {
		if bytes[i] == 0 {
			break
		}
		if bytes[i] >= 0x81 && bytes[i] <= 0xFE && i+1 < len(bytes) && bytes[i+1] >= 0x40 {
			result += fmt.Sprintf("\\x%02x%02x", bytes[i], bytes[i+1])
			i += 2
		} else if bytes[i] >= 0x20 && bytes[i] < 0x7F {
			result += string(rune(bytes[i]))
			i++
		} else {
			result += fmt.Sprintf("\\x%02x", bytes[i])
			i++
		}
	}
	return result
}

func hexDump(bytes []byte) string {
	result := ""
	for _, b := range bytes {
		result += fmt.Sprintf("%02x ", b)
	}
	return result
}
