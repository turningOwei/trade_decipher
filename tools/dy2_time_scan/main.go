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
		fmt.Println(err)
		return
	}
	fmt.Printf("File: %d bytes\n\n", len(data))

	// Key discovery from previous probe:
	// Fields at 0x20, 24-byte stride, 10 valid fields:
	// [0] 时间 (8 bytes)  [1] 开盘 (4)  [2] 最高 (4)  [3] 最低 (4)
	// [4] 收盘 (4)  [5] 总量 (4)  [6] 总额 (4)  [7] 持仓 (4)
	// [8] 买盘 (4)  [9] 标志 (1)
	//
	// Field index ends at 0x110. Data area starts at 0x110.
	// recSize=16, dataSize=5636608
	// Total records: 352,288 / 41 stocks = 8,592 per stock

	// ========== STRATEGY: Find ALL valid MMDD patterns ==========
	// Then check if records at consistent stride have sensible price data

	fmt.Println("=== 全局搜索有效时间戳 (MMDD HHMM as uint16 LE) ===")

	type TimeHit struct {
		Offset uint32
		MMDD   uint16
		HHMM   uint16
	}
	var hits []TimeHit

	// Search entire file for MMDD patterns
	for off := uint32(0x200); off+16 <= uint32(len(data)); off++ {
		mmdd := binary.LittleEndian.Uint16(data[off : off+2])
		hhmm := binary.LittleEndian.Uint16(data[off+2 : off+4])

		mm := int(mmdd) / 100
		dd := int(mmdd) % 100
		hh := int(hhmm) / 100
		mi := int(hhmm) % 100

		// Valid time range: trading hours 09:00-15:15 or 21:00-02:30 (night session)
		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && mmdd > 100 {
			if (hh >= 0 && hh <= 23) && (mi >= 0 && mi <= 59) {
				// Further filter: likely trading time
				isTrading := false
				if hh >= 9 && hh <= 15 {
					isTrading = true
				}
				if hh >= 21 || hh <= 2 {
					isTrading = true
				}
				if isTrading {
					hits = append(hits, TimeHit{off, mmdd, hhmm})
				}
			}
		}
		if len(hits) > 500 {
			break
		}
	}

	fmt.Printf("Found %d time candidates (trading hours only)\n\n", len(hits))

	// Analyze strides between consecutive hits
	if len(hits) > 1 {
		fmt.Println("=== 时间戳间距分析 ===")
		strideCount := make(map[int]int)
		for i := 1; i < len(hits) && i < 100; i++ {
			stride := int(hits[i].Offset - hits[i-1].Offset)
			strideCount[stride]++
		}

		fmt.Println("  Top strides:")
		type strideEntry struct {
			stride int
			count  int
		}
		var entries []strideEntry
		for s, c := range strideCount {
			entries = append(entries, strideEntry{s, c})
		}
		// Sort by count (simple bubble sort for top 10)
		for i := 0; i < len(entries) && i < 10; i++ {
			for j := i + 1; j < len(entries); j++ {
				if entries[j].count > entries[i].count {
					entries[i], entries[j] = entries[j], entries[i]
				}
			}
		}
		for i := 0; i < 10 && i < len(entries); i++ {
			fmt.Printf("    stride=%d bytes: %d occurrences\n", entries[i].stride, entries[i].count)
		}

		// Show first 20 hits with stride
		fmt.Println("\n  前20个时间戳:")
		for i := 0; i < 20 && i < len(hits); i++ {
			h := &hits[i]
			mm := int(h.MMDD) / 100
			dd := int(h.MMDD) % 100
			hh := int(h.HHMM) / 100
			mi := int(h.HHMM) % 100
			stride := 0
			if i > 0 {
				stride = int(h.Offset - hits[i-1].Offset)
			}
			fmt.Printf("    #%d @0x%06X: %02d/%02d %02d:%02d  stride=%d\n",
				i, h.Offset, mm, dd, hh, mi, stride)
		}
	}

	// ========== STRATEGY: Try column-oriented at specific offsets ==========
	// If each field has N * fieldSize bytes, and N = 352288 / 41 = 8592
	// Field 0 (时间, 8 bytes): starts at 0x110, size = 8592 * 8 = 68736 = 0x10C80
	// Field 1 (开盘, 4 bytes): starts at 0x110 + 0x10C80 = 0x10D90

	N := uint32(8592)
	fieldSizes := []uint32{8, 4, 4, 4, 4, 4, 4, 4, 4, 1}
	fieldNames := []string{"时间", "开盘", "最高", "最低", "收盘", "总量", "总额", "持仓", "买盘", "标志"}

	fmt.Println("\n=== 列式存储测试 (N=8592) ===")
	colOffset := uint32(0x110)
	for fi, fs := range fieldSizes {
		fmt.Printf("  Field %d (%s): starts @0x%06X, size=%d bytes\n", fi, fieldNames[fi], colOffset, N*fs)
		colOffset += N * fs
	}

	// Try reading first 20 time values from column 0
	fmt.Println("\n  时间字段前20条:")
	timeStart := uint32(0x110)
	for i := 0; i < 20; i++ {
		off := timeStart + uint32(i)*8
		if off+8 > uint32(len(data)) {
			break
		}
		v0 := binary.LittleEndian.Uint32(data[off : off+4])
		v1 := binary.LittleEndian.Uint32(data[off+4 : off+8])

		// Try as BCD: MMDDHHMM
		mmddBCD := v0 & 0x0000FFFF
		hhmmBCD := v1 & 0x0000FFFF
		mm := int(mmddBCD) / 256
		dd := int(mmddBCD) % 256
		hh := int(hhmmBCD) / 256
		mi := int(hhmmBCD) % 256

		timeOK := mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59

		// Also try as decimal
		mm2 := int(mmddBCD) / 100
		dd2 := int(mmddBCD) % 100
		hh2 := int(hhmmBCD) / 100
		mi2 := int(hhmmBCD) % 100
		timeOK2 := mm2 >= 1 && mm2 <= 12 && dd2 >= 1 && dd2 <= 31 && hh2 <= 23 && mi2 <= 59

		fmt.Printf("    [%d] @0x%06X: %08x %08x", i, off, v0, v1)
		if timeOK {
			fmt.Printf("  BCD: %02d/%02d %02d:%02d", mm, dd, hh, mi)
		}
		if timeOK2 {
			fmt.Printf("  DEC: %02d/%02d %02d:%02d", mm2, dd2, hh2, mi2)
		}
		fmt.Printf("  float: %.2f %.2f", math.Float32frombits(v0), math.Float32frombits(v1))
		fmt.Println()
	}

	// Try opening price column (field 1, 4 bytes each)
	fmt.Println("\n  开盘字段前20条:")
	openStart := timeStart + N*8
	for i := 0; i < 20; i++ {
		off := openStart + uint32(i)*4
		if off+4 > uint32(len(data)) {
			break
		}
		v := binary.LittleEndian.Uint32(data[off : off+4])
		fmt.Printf("    [%d] @0x%06X: %08x | float: %.4f | int32: %d\n",
			i, off, v, math.Float32frombits(v), int32(v))
	}

	// ========== STRATEGY: Try row-oriented from 0x110 ==========
	// 16-byte records, 8592 per stock
	fmt.Println("\n=== 行式存储测试 (16字节/记录, 从 0x110) ===")
	rowStart := uint32(0x110)
	for recIdx := 0; recIdx < 20; recIdx++ {
		off := rowStart + uint32(recIdx)*16
		if off+16 > uint32(len(data)) {
			break
		}
		fmt.Printf("  [%d] @0x%06X:", recIdx, off)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", data[off+j])
		}

		// Try MMDD/HHMM in first 4 bytes
		mmdd := binary.LittleEndian.Uint16(data[off : off+2])
		hhmm := binary.LittleEndian.Uint16(data[off+2 : off+4])
		f1 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		f2 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+8 : off+12]))
		f3 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+12 : off+16]))

		mm := int(mmdd) / 100
		dd := int(mmdd) % 100
		hh := int(hhmm) / 100
		mi := int(hhmm) % 100

		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && hh <= 23 && mi <= 59 && mmdd > 100 {
			fmt.Printf("  [%02d/%02d %02d:%02d]", mm, dd, hh, mi)
		}
		fmt.Printf("  float: %.2f %.2f %.2f", f1, f2, f3)
		fmt.Println()
	}
}
