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

	// ========== Find all significant non-zero blocks ==========
	fmt.Println("=== 非零数据块扫描 (1KB窗口) ===")

	type Block struct {
		Start    uint32
		End      uint32
		NonZero  int
		Density  float64
	}
	var blocks []Block

	inBlock := false
	blockStart := uint32(0)
	blockNonZero := 0

	for offset := uint32(0); offset < uint32(len(data)); offset++ {
		if offset%0x1000 == 0 && offset > 0 {
			if inBlock {
				blocks = append(blocks, Block{blockStart, offset, blockNonZero,
					float64(blockNonZero) / float64(offset-blockStart) * 100})
				inBlock = false
				blockNonZero = 0
			}
			continue
		}
		if data[offset] != 0 {
			if !inBlock {
				blockStart = offset
				inBlock = true
				blockNonZero = 0
			}
			blockNonZero++
		} else {
			if inBlock {
				// Check if next 256 bytes are all zero (end of block)
				end := offset
				allZero := true
				for j := end; j < end+256 && int(j) < len(data); j++ {
					if data[j] != 0 {
						allZero = false
						break
					}
				}
				if allZero {
					blocks = append(blocks, Block{blockStart, end, blockNonZero,
						float64(blockNonZero) / float64(end-blockStart) * 100})
					inBlock = false
					blockNonZero = 0
				}
			}
		}
	}
	if inBlock {
		blocks = append(blocks, Block{blockStart, uint32(len(data)), blockNonZero,
			float64(blockNonZero) / float64(uint32(len(data))-blockStart) * 100})
	}

	// Show blocks with significant data
	fmt.Printf("共 %d 个非零块\n", len(blocks))
	totalNonZero := 0
	for _, b := range blocks {
		size := b.End - b.Start
		totalNonZero += int(size)
		if b.Density > 5 { // At least 5% non-zero
			fmt.Printf("  @0x%06X-0x%06X (%6d bytes, %.1f%% non-zero, %d nz)\n",
				b.Start, b.End, size, b.Density, b.NonZero)
		}
	}
	fmt.Printf("总非零区域大小: %d bytes (%.2f%% of file)\n",
		totalNonZero, float64(totalNonZero)/float64(len(data))*100)

	// ========== Focus on the largest block ==========
	var largest Block
	for _, b := range blocks {
		if b.End-b.Start > largest.End-largest.Start {
			largest = b
		}
	}
	fmt.Printf("\n最大块: @0x%06X-0x%06X (%d bytes)\n",
		largest.Start, largest.End, largest.End-largest.Start)

	// Scan for MMDD HHMM patterns in the largest block
	fmt.Println("\n=== 最大块内搜索时间模式 ===")
	for off := largest.Start; off+4 < largest.End; off++ {
		mmdd := binary.LittleEndian.Uint16(data[off : off+2])
		hhmm := binary.LittleEndian.Uint16(data[off+2 : off+4])

		mm := int(mmdd) / 100
		dd := int(mmdd) % 100
		hh := int(hhmm) / 100
		mi := int(hhmm) % 100

		// Trading hours filter
		if mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && mmdd > 100 {
			if (hh >= 9 && hh <= 15) || (hh >= 21 || hh <= 2) {
				if mi <= 59 {
					// Found a potential time record!
					// Check if next 12 bytes have float-like values
					if off+16 <= uint32(len(data)) {
						f1 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+4 : off+8]))
						f2 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+8 : off+12]))
						f3 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+12 : off+16]))

						// Check if floats are in reasonable price ranges
						isValid := false
						if f1 > 0 && f1 < 1000000 {
							isValid = true
						}
						if f2 > 0 && f2 < 1000000 {
							isValid = true
						}

						fmt.Printf("  @0x%06X: %02d/%02d %02d:%02d | %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x | float: %.2f %.2f %.2f",
							off, mm, dd, hh, mi,
							data[off], data[off+1], data[off+2], data[off+3],
							data[off+4], data[off+5], data[off+6], data[off+7],
							data[off+8], data[off+9], data[off+10], data[off+11],
							f1, f2, f3)
						if isValid {
							fmt.Printf(" [可能]")
						}
						fmt.Println()
					}
				}
			}
		}
	}

	// Also dump the entire largest block in hex (first 256 bytes)
	fmt.Println("\n=== 最大块起始256字节 ===")
	dumpEnd := largest.Start + 256
	if dumpEnd > largest.End {
		dumpEnd = largest.End
	}
	for offset := largest.Start; offset < dumpEnd; offset += 16 {
		fmt.Printf("  @0x%06X:", offset)
		for j := offset; j < offset+16 && j < uint32(len(data)); j++ {
			fmt.Printf(" %02x", data[j])
		}
		fmt.Println()
	}

	// ========== Alternative: search for float patterns across entire file ==========
	fmt.Println("\n=== 搜索合理价格浮点数 (全文件) ===")
	priceCount := 0
	for off := uint32(0); off+16 <= uint32(len(data)); off += 4 {
		// Check 4 consecutive floats
		v0 := math.Float32frombits(binary.LittleEndian.Uint32(data[off : off+4]))
		v1 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		v2 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+8 : off+12]))
		v3 := math.Float32frombits(binary.LittleEndian.Uint32(data[off+12 : off+16]))

		// Count how many are in price range
		inRange := 0
		for _, v := range []float32{v0, v1, v2, v3} {
			if v > 0.01 && v < 999999 {
				inRange++
			}
		}
		if inRange >= 3 {
			if priceCount < 30 {
				fmt.Printf("  @0x%06X: %.2f %.2f %.2f %.2f (%d in range)\n",
					off, v0, v1, v2, v3, inRange)
			}
			priceCount++
		}
	}
	fmt.Printf("共找到 %d 个合理价格区域\n", priceCount)
}
