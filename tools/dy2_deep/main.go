package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	analyzeMIN()
}

func analyzeMIN() {
	data, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println("=== MIN.DY2 Deep Structure Analysis ===\n")

	// Header
	magic := binary.LittleEndian.Uint32(data[0:4])
	sep := string(data[4:8])
	field08 := binary.LittleEndian.Uint32(data[8:12])
	count := binary.LittleEndian.Uint32(data[12:16])  // 41
	field10 := binary.LittleEndian.Uint32(data[16:20]) // 1024
	field14 := binary.LittleEndian.Uint32(data[20:24]) // 16
	field18 := binary.LittleEndian.Uint32(data[24:28]) // 5636608
	numRecords := binary.LittleEndian.Uint32(data[28:32]) // 2 (record types?)

	_ = field08
	_ = field10
	fmt.Printf("Header: magic=%d sep=%q stockCount=%d recSize=%d recCount=%d fileSize=%d\n\n",
		magic, sep, count, field14, numRecords, field18)

	// The records from 0x1C are metadata for each stock
	// Format: 12 bytes per stock entry
	// [0:4] = number of data records for this stock
	// [4:8] = stock code/name in GBK
	// [8:12] = ???

	fmt.Printf("=== Stock Index (12-byte entries from 0x1C) ===\n\n")

	// Actually let's look at the structure differently
	// The header says count=41 stocks, recSize=16 bytes per data record
	// Let's look at the region around 0x20 more carefully

	// First, let's identify the stock index entries
	// They appear to be variable-length entries

	// Let's scan for patterns: each entry has a 4-byte count + 4-byte GBK name
	offset := 0x20
	idx := 0
	for offset+8 < 0x200 && idx < 50 {
		recCount := binary.LittleEndian.Uint32(data[offset : offset+4])
		nameBytes := data[offset+4 : offset+8]
		nextField := binary.LittleEndian.Uint32(data[offset+8 : offset+12])

		// Check if nameBytes look like GBK (high bytes)
		if nameBytes[0] >= 0x80 || recCount > 100000 {
			// This might not be the right pattern, skip
			offset += 4
			continue
		}

		nameStr := gbkToString(nameBytes)
		fmt.Printf("  [%2d] @0x%04x: recCount=%5d  name=%s  field3=%d\n",
			idx, offset, recCount, nameStr, nextField)

		offset += 12
		idx++
	}

	// Now let's look at the actual data region
	// The data should start at some offset where we find time-series records
	fmt.Printf("\n=== Scanning for data region ===\n")

	// Look for non-zero regions after the index
	for offset = 0x200; offset < len(data)-16; offset += 4 {
		// Check if this is a non-zero block
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		if val > 0 && val < 0x10000000 {
			// Print context
			fmt.Printf("  @0x%06x: %08x %08x %08x %08x\n",
				offset,
				binary.LittleEndian.Uint32(data[offset:offset+4]),
				binary.LittleEndian.Uint32(data[offset+4:offset+8]),
				binary.LittleEndian.Uint32(data[offset+8:offset+12]),
				binary.LittleEndian.Uint32(data[offset+12:offset+16]))
			offset += 12
			if offset > 0x1000 {
				break
			}
		}
	}

	// Let's also try to decode the GBK names
	fmt.Printf("\n=== GBK Stock Names ===\n")
	offset = 0x28 // First GBK name
	for idx = 0; idx < int(count) && offset+4 <= len(data); idx++ {
		nameBytes := data[offset : offset+4]
		recCount := binary.LittleEndian.Uint32(data[offset-4 : offset])
		nextField := binary.LittleEndian.Uint32(data[offset+4 : offset+8])

		if recCount == 0 && nameBytes[0] == 0 {
			// End of entries
			break
		}

		nameStr := gbkToString(nameBytes)
		fmt.Printf("  [%2d] @0x%04x: \"%s\" (%s) recCount=%d nextField=%d\n",
			idx, offset, nameStr, nameBytes, recCount, nextField)

		// Find next entry - skip past this one
		// Each entry: 4-byte count + 4-byte name + 4-byte nextField = 12 bytes
		offset += 12
	}
}

func gbkToString(bytes []byte) string {
	// Simple GBK-like decoding for display
	// In real GBK, we'd use a proper decoder, but for now just show hex
	result := ""
	i := 0
	for i < len(bytes) {
		if bytes[i] >= 0x81 && bytes[i] <= 0xFE && i+1 < len(bytes) && bytes[i+1] >= 0x40 && bytes[i+1] <= 0xFE {
			// GBK character - show as unicode placeholder
			result += fmt.Sprintf("[GBK:%02x%02x]", bytes[i], bytes[i+1])
			i += 2
		} else if bytes[i] >= 0x20 && bytes[i] < 0x7F {
			result += string(rune(bytes[i]))
			i++
		} else {
			result += "."
			i++
		}
	}
	return result
}
