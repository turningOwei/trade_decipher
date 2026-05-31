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

	// Data is at 0x565400 onwards, organized as ~4KB blocks
	// Float scan found OHLCV-like values: 1622, 1624, 1618, 1620, etc.
	// Pattern repeats every 96 bytes suggesting column-oriented or interleaved layout

	fmt.Println("=== 数据区域详细分析 (从 0x565400) ===")

	// Dump first 512 bytes
	fmt.Println("\n  前512字节:")
	for offset := uint32(0x565400); offset < 0x565400+512; offset += 16 {
		fmt.Printf("    @0x%06X:", offset)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", data[offset+j])
		}
		fmt.Print("  |")
		for j := uint32(0); j < 16; j++ {
			f := math.Float32frombits(binary.LittleEndian.Uint32(data[offset+j : offset+j+4]))
			if f > 0.001 && f < 99999999 {
				fmt.Printf(" %.1f", f)
			} else {
				fmt.Printf(" .")
			}
		}
		fmt.Println(" |")
	}

	// Try different record strides and look for OHLC pattern (high >= low, open ~= close)
	fmt.Println("\n=== 测试不同记录步长 ===")
	for stride := 12; stride <= 64; stride += 4 {
		fmt.Printf("\n  Stride=%d bytes:\n", stride)
		// Read first 10 records starting at 0x565400
		for rec := 0; rec < 10; rec++ {
			off := 0x565400 + uint32(rec)*uint32(stride)
			if off+16 > uint32(len(data)) {
				break
			}
			f0 := math.Float32frombits(binary.LittleEndian.Uint32(data[off : off+4]))
			f1 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+4 : off+8]))
			f2 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+8 : off+12]))
			f3 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+12 : off+16]))

			// Check if these look like OHLC: high >= low, all positive and in range
			isOHLC := f0 > 100 && f0 < 100000 && f1 > 100 && f1 < 100000 &&
				f2 > 100 && f2 < 100000 && f3 > 100 && f3 < 100000 &&
				f1 >= f2 // high >= low

			marker := ""
			if isOHLC {
				marker = " <-- 可能OHLC"
			}
			fmt.Printf("    [%d] @0x%06X: %.2f %.2f %.2f %.2f%s\n",
				rec, off, f0, f1, f2, f3, marker)
		}
	}

	// Try different starting offsets with stride=12
	fmt.Println("\n=== 不同起始偏移, stride=12 ===")
	for startOff := 0x565400; startOff < 0x565400+96; startOff += 4 {
		fmt.Printf("\n  Start=0x%06X:\n", startOff)
		for rec := 0; rec < 5; rec++ {
			off := uint32(startOff) + uint32(rec)*12
			if off+12 > uint32(len(data)) {
				break
			}
			f0 := math.Float32frombits(binary.LittleEndian.Uint32(data[off : off+4]))
			f1 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+4 : off+8]))
			f2 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+8 : off+12]))

			fmt.Printf("    [%d] @0x%06X: %.2f %.2f %.2f\n", rec, off, f0, f1, f2)
		}
	}

	// Find the actual record stride by looking at how prices change
	// If OHLC data, consecutive records should have DIFFERENT prices
	// Look for the stride where values change most
	fmt.Println("\n=== 自动检测记录步长 ===")
	baseOff := uint32(0x565400)
	bestStride := 0
	bestVariation := float64(0)

	for stride := 8; stride <= 128; stride++ {
		// Sum of absolute differences between consecutive records at f0
		totalVar := 0.0
		count := 0
		for rec := 0; rec < 100; rec++ {
			off1 := baseOff + uint32(rec)*uint32(stride)
			off2 := baseOff + uint32(rec+1)*uint32(stride)
			if off2+4 > uint32(len(data)) {
				break
			}
			v1 := math.Float32frombits(binary.LittleEndian.Uint32(data[off1 : off1+4]))
			v2 := math.Float32frombits(binary.LittleEndian.Uint32(data[off2 : off2+4]))
			diff := v2 - v1
			if diff < 0 {
				diff = -diff
			}
			totalVar += float64(diff)
			count++
		}
		if count > 0 {
			avgVar := totalVar / float64(count)
			if avgVar > bestVariation && avgVar > 0.1 {
				bestVariation = avgVar
				bestStride = stride
			}
		}
	}
	fmt.Printf("  Best stride: %d bytes (avg variation: %.2f)\n", bestStride, bestVariation)

	// Now use the best stride to parse
	if bestStride > 0 {
		fmt.Printf("\n=== 使用 stride=%d 解析 ===\n", bestStride)
		recCount := 0
		for rec := 0; rec < 5000; rec++ {
			off := baseOff + uint32(rec)*uint32(bestStride)
			if off+16 > uint32(len(data)) {
				break
			}
			// Check if this record has valid data (non-zero floats in price range)
			f0 := math.Float32frombits(binary.LittleEndian.Uint32(data[off : off+4]))
			f1 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+4 : off+8]))
			f2 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+8 : off+12]))
			f3 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+12 : off+16]))

			if f0 > 10 && f0 < 1000000 {
				if recCount < 20 {
					fmt.Printf("  [%d] @0x%06X: %.2f %.2f %.2f %.2f\n",
						rec, off, f0, f1, f2, f3)
				}
				recCount++
			}
		}
		fmt.Printf("  Total records with valid f0: %d\n", recCount)
	}

	// Also try looking at the raw data more carefully with int32 interpretation
	fmt.Println("\n=== int32 解读 (stride=12) ===")
	for rec := 0; rec < 10; rec++ {
		off := 0x565400 + uint32(rec)*12
		if off+12 > uint32(len(data)) {
			break
		}
		v0 := int32(binary.LittleEndian.Uint32(data[off : off+4]))
		v1 := int32(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		v2 := int32(binary.LittleEndian.Uint32(data[off+8 : off+12]))
		fmt.Printf("  [%d] @0x%06X: %d %d %d\n", rec, off, v0, v1, v2)
	}

	// Try 64-bit interpretation for time
	fmt.Println("\n=== uint64 时间解读 (从 0x565400) ===")
	for rec := 0; rec < 10; rec++ {
		off := 0x565400 + uint32(rec)*16
		if off+16 > uint32(len(data)) {
			break
		}
		t := binary.LittleEndian.Uint64(data[off : off+8])
		v2 := binary.LittleEndian.Uint32(data[off+8 : off+12])
		v3 := binary.LittleEndian.Uint32(data[off+12 : off+16])
		fmt.Printf("  [%d] @0x%06X: time=%016x (%d) v2=%d v3=%d\n",
			rec, off, t, t, v2, v3)
	}
}
