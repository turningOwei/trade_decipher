package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

func main() {
	fmt.Println("=== .DY2 File Format Analysis ===\n")

	files := []string{
		"E:/trade/DATA/DriverRTA/MIN.DY2",
		"E:/trade/DATA/DriverRTA/DETAIL.DY2",
		"E:/trade/DATA/DriverRTA/DAY.DY2",
		"E:/trade/DATA/DriverRTA/5MIN.DY2",
		"E:/trade/DATA/DriverRTA/ORDER.DY2",
		"E:/trade/DATA/DriverRTA/TRANSACTION.DY2",
	}

	for _, f := range files {
		analyzeFile(f)
		fmt.Println()
	}
}

func analyzeFile(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("Failed to read %s: %v\n", path)
		return
	}

	fmt.Printf("=== %s ===\n", path)
	fmt.Printf("File size: %d bytes (%.2f MB)\n\n", len(data), float64(len(data))/1024/1024)

	// Header analysis
	fmt.Printf("Header (first 64 bytes):\n")
	for i := 0; i < 64 && i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]
		hexStr := ""
		asciiStr := ""
		for _, b := range chunk {
			hexStr += fmt.Sprintf("%02x ", b)
			if b >= 0x20 && b < 0x7F {
				asciiStr += string(rune(b))
			} else {
				asciiStr += "."
			}
		}
		fmt.Printf("  %08x:  %-48s %s\n", i, hexStr, asciiStr)
	}

	// Parse header fields
	fmt.Printf("\nHeader fields:\n")
	if len(data) >= 32 {
		magic := binary.LittleEndian.Uint32(data[0:4])
		sep := string(data[4:8])
		field8 := binary.LittleEndian.Uint32(data[8:12])
		fieldC := binary.LittleEndian.Uint32(data[12:16])
		field10 := binary.LittleEndian.Uint32(data[16:20])
		field14 := binary.LittleEndian.Uint32(data[20:24])
		field18 := binary.LittleEndian.Uint32(data[24:28])
		field1B := binary.LittleEndian.Uint32(data[28:32])

		fmt.Printf("  [0x00] Magic:          0x%08x (%d)\n", magic, magic)
		fmt.Printf("  [0x04] Separator:       %q (%s)\n", sep, sep)
		fmt.Printf("  [0x08] Field 8:         0x%08x (%d)\n", field8, field8)
		fmt.Printf("  [0x0C] Field C (count?):0x%08x (%d)\n", fieldC, fieldC)
		fmt.Printf("  [0x10] Field 0x10:      0x%08x (%d)\n", field10, field10)
		fmt.Printf("  [0x14] Field 0x14:      0x%08x (%d)\n", field14, field14)
		fmt.Printf("  [0x18] Field 0x18:      0x%08x (%d)\n", field18, field18)
		fmt.Printf("  [0x1C] Field 0x1C:      0x%08x (%d)\n", field1B, field1B)
	}

	// Record analysis - starting from offset 0x20 or 0x1C
	fmt.Printf("\nRecord entries:\n")
	recordStart := 0x1C
	if fieldC := binary.LittleEndian.Uint32(data[12:16]); fieldC > 0 {
		fmt.Printf("  Possible record count from [0x0C]: %d\n", fieldC)
	}

	// Try different record sizes
	for _, recSize := range []int{12, 16, 20, 24, 32} {
		// Check if records look consistent
		numRecords := 0
		validRecords := 0
		for offset := recordStart; offset+recSize <= len(data) && offset < recordStart+recSize*200; offset += recSize {
			rec := data[offset : offset+recSize]
			recLen := binary.LittleEndian.Uint32(rec[0:4])
			// Check if length field is reasonable
			if recLen > 0 && recLen < 0x100000 {
				// Check if the rest is mostly zero (typical for sparse records)
				zeroCount := 0
				for _, b := range rec[4:] {
					if b == 0 {
						zeroCount++
					}
				}
				if zeroCount >= len(rec[4:])/2 {
					validRecords++
				}
			}
			numRecords++
			if numRecords > 50 {
				break
			}
		}
		if validRecords > 0 {
			fmt.Printf("  Record size %d: %d/%d entries look valid\n", recSize, validRecords, numRecords)
		}
	}

	// Print first 20 records at size 12 (most likely for MIN data)
	fmt.Printf("\nFirst 20 records (assuming 12-byte records from 0x1C):\n")
	for offset := recordStart; offset+12 <= len(data) && (offset-recordStart)/12 < 20; offset += 12 {
		rec := data[offset : offset+12]
		val1 := binary.LittleEndian.Uint32(rec[0:4])
		val2 := binary.LittleEndian.Uint32(rec[4:8])
		val3 := binary.LittleEndian.Uint32(rec[8:12])

		// Try to interpret val2, val3 as potential timestamps or GBK text
		idx := (offset - recordStart) / 12
		fmt.Printf("  [%3d] @0x%06x: len=%6d (0x%06x)  field2=0x%08x  field3=0x%08x\n",
			idx, offset, val1, val1, val2, val3)

		// Check if field2/field3 could be GBK encoded
		checkGBK(rec[4:8], "  field2")
		checkGBK(rec[8:12], "  field3")
	}

	// Check if file is encrypted - entropy analysis
	fmt.Printf("\nEntropy check (first 1024 bytes):\n")
	entropy := shannonEntropy(data[:min(1024, len(data))])
	fmt.Printf("  Entropy: %.2f bits/byte\n", entropy)
	if entropy > 7.5 {
		fmt.Printf("  HIGH entropy - likely encrypted or compressed\n")
	} else if entropy > 5.0 {
		fmt.Printf("  MEDIUM entropy - structured data\n")
	} else {
		fmt.Printf("  LOW entropy - sparse/zero-filled data\n")
	}

	// Check for repeating patterns
	fmt.Printf("\nPattern analysis:\n")
	nonZeroCount := 0
	for _, b := range data {
		if b != 0 {
			nonZeroCount++
		}
	}
	pct := float64(nonZeroCount) / float64(len(data)) * 100
	fmt.Printf("  Non-zero bytes: %d / %d (%.1f%%)\n", nonZeroCount, len(data), pct)

	// Check last 64 bytes
	fmt.Printf("\nLast 64 bytes:\n")
	start := len(data) - 64
	if start < 0 {
		start = 0
	}
	for i := start; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]
		hexStr := ""
		asciiStr := ""
		for _, b := range chunk {
			hexStr += fmt.Sprintf("%02x ", b)
			if b >= 0x20 && b < 0x7F {
				asciiStr += string(rune(b))
			} else {
				asciiStr += "."
			}
		}
		fmt.Printf("  %08x:  %-48s %s\n", i, hexStr, asciiStr)
	}
}

func checkGBK(data []byte, label string) {
	if len(data) < 2 {
		return
	}
	// Check if it could be GBK text
	for i := 0; i < len(data); {
		if data[i] < 0x80 {
			return // ASCII, not GBK
		}
		if data[i] >= 0x81 && data[i] <= 0xFE && i+1 < len(data) && data[i+1] >= 0x40 && data[i+1] <= 0xFE {
			// Potential GBK character
			str := ""
			for j := i; j < len(data) && j < i+10; {
				if data[j] >= 0x81 && data[j] <= 0xFE && j+1 < len(data) && data[j+1] >= 0x40 && data[j+1] <= 0xFE {
					str += fmt.Sprintf("%02x%02x ", data[j], data[j+1])
					j += 2
				} else {
					break
				}
			}
			if strings.TrimSpace(str) != "" {
				fmt.Printf("%s: potential GBK: %s\n", label, str)
			}
			return
		}
		break
	}
}

func shannonEntropy(data []byte) float64 {
	freq := make(map[byte]int)
	for _, b := range data {
		freq[b]++
	}
	var ent float64
	n := float64(len(data))
	for _, count := range freq {
		p := float64(count) / n
		if p > 0 {
			ent -= p * log2(p)
		}
	}
	return ent
}

func log2(x float64) float64 {
	// Use math approximation
	if x <= 0 {
		return 0
	}
	result := 0.0
	// Simple log2 via natural log
	// log2(x) = ln(x) / ln(2)
	ln2 := 0.6931471805599453
	// Taylor series for ln
	lnx := ln(x)
	result = lnx / ln2
	return result
}

func ln(x float64) float64 {
	// Use the identity: ln(x) = 2 * atanh((x-1)/(x+1))
	// For better convergence, reduce x first
	if x <= 0 {
		return 0
	}
	// Reduce: x = m * 2^e where 0.5 <= m < 1
	e := 0
	for x >= 2.0 {
		x /= 2.0
		e++
	}
	for x < 0.5 {
		x *= 2.0
		e--
	}
	// Now ln(x) = ln(m) + e*ln(2)
	// Use atanh series: atanh(y) = y + y^3/3 + y^5/5 + ...
	y := (x - 1.0) / (x + 1.0)
	y2 := y * y
	sum := y
	term := y
	for i := 1; i < 100; i++ {
		term *= y2
		contrib := term / float64(2*i+1)
		sum += contrib
		if contrib < 1e-15 && contrib > -1e-15 {
			break
		}
	}
	return 2.0*sum + float64(e)*0.6931471805599453
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
