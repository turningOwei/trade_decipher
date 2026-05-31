package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	exe, err := os.ReadFile("E:/trade/isky.exe")
	if err != nil {
		fmt.Println("Cannot read isky.exe:", err)
		return
	}
	fmt.Printf("isky.exe size: %d bytes\n", len(exe))

	// Search for known strings
	fmt.Println("\n=== 搜索字符串 ===")
	strings := []string{"MIN.DY2", "DETAIL.DY2", "5MIN.DY2", "DAY.DY2",
		"DriverRTA", "CreateFileA", "ReadFile", "SetFilePointer",
		".DY2", "订单", "分钟", "日线"}
	for _, s := range strings {
		idx := bytes.Index(exe, []byte(s))
		if idx >= 0 {
			fmt.Printf("  Found \"%s\" at offset 0x%06X (%d)\n", s, idx, idx)
			// Show context
			start := idx - 16
			if start < 0 {
				start = 0
			}
			end := idx + len(s) + 32
			if end > len(exe) {
				end = len(exe)
			}
			fmt.Printf("    Context: ")
			for i := start; i < end; i++ {
				if exe[i] >= 0x20 && exe[i] < 0x7F {
					fmt.Printf("%c", exe[i])
				} else {
					fmt.Printf(".")
				}
			}
			fmt.Println()
		}
	}

	// Search for the known data structure address 0x04f3xxxx pattern
	// In the code, references to this address would be PUSH 0x04f3xxxx or MOV ..., 0x04f3xxxx
	fmt.Println("\n=== 搜索内存地址引用 0x04f3xxxx ===")
	pattern := []byte{0x04, 0xf3} // Little-endian partial match for 0x04f3xxxx
	idx := 0
	count := 0
	for {
		pos := bytes.Index(exe[idx:], pattern)
		if pos < 0 {
			break
		}
		absPos := idx + pos
		// Check if followed by plausible address
		if absPos+4 <= len(exe) {
			addr := binary.LittleEndian.Uint32(exe[absPos : absPos+4])
			if addr >= 0x04f30000 && addr <= 0x04f50000 {
				fmt.Printf("  Found 0x%08X at offset 0x%06X\n", addr, absPos)
				count++
				if count > 20 {
					fmt.Println("  ... (truncated)")
					break
				}
			}
		}
		idx = absPos + 1
	}
	fmt.Printf("  Total: %d references to 0x04f3xxxx region\n", count)

	// Find E:\trade string
	fmt.Println("\n=== 搜索 E:\\\\trade 路径 ===")
	idx = 0
	for {
		pos := bytes.Index(exe[idx:], []byte("E:\\trade"))
		if pos < 0 {
			break
		}
		absPos := idx + pos
		// Extract the full string
		strEnd := absPos
		for strEnd < len(exe) && exe[strEnd] != 0 {
			strEnd++
		}
		fmt.Printf("  Found: %s at 0x%06X\n", string(exe[absPos:strEnd]), absPos)
		idx = absPos + 1
	}

	// Now let's also search for the file parsing pattern
	// Look for the sequence that reads the DY2 header (magic=2, separator="____")
	fmt.Println("\n=== 搜索 DY2 头部特征 ===")
	// Magic value 2 followed by "____"
	magicPattern := []byte{0x02, 0x00, 0x00, 0x00, 0x5f, 0x5f, 0x5f, 0x5f}
	idx = 0
	for {
		pos := bytes.Index(exe[idx:], magicPattern)
		if pos < 0 {
			break
		}
		fmt.Printf("  Found DY2 header pattern at offset 0x%06X\n", idx+pos)
		idx = idx + pos + 8
	}

	// Search for the comparison code: CMP EAX, 2 (checking data type)
	// or code that handles "MIN", "DAY" strings
	fmt.Println("\n=== 搜索数据类型判断代码 ===")
	// Pattern: 83 F8 02 = CMP EAX, 2 (checking if type == 2 for MIN)
	cmpPattern := []byte{0x83, 0xF8, 0x02}
	idx = 0
	for {
		pos := bytes.Index(exe[idx:], cmpPattern)
		if pos < 0 {
			break
		}
		fmt.Printf("  Found 'CMP EAX, 2' at offset 0x%06X\n", idx+pos)
		// Show surrounding code
		start := idx + pos - 20
		if start < 0 {
			start = 0
		}
		end := idx + pos + 30
		if end > len(exe) {
			end = len(exe)
		}
		fmt.Printf("    Code: ")
		for i := start; i < end; i++ {
			fmt.Printf("%02x ", exe[i])
		}
		fmt.Println()
		idx = idx + pos + 3
	}

	// Search for code that multiplies by 16 (record size)
	fmt.Println("\n=== 搜索 *16 操作 (记录大小) ===")
	// IMUL EAX, EAX, 10h or SHL EAX, 4
	mul16 := []byte{0x6B, 0xC0, 0x10} // IMUL EAX, EAX, 0x10
	idx = 0
	for {
		pos := bytes.Index(exe[idx:], mul16)
		if pos < 0 {
			break
		}
		fmt.Printf("  Found 'IMUL EAX,EAX,16' at offset 0x%06X\n", idx+pos)
		idx = idx + pos + 3
	}

	shl4 := []byte{0xC1, 0xE0, 0x04} // SHL EAX, 4
	idx = 0
	for {
		pos := bytes.Index(exe[idx:], shl4)
		if pos < 0 {
			break
		}
		fmt.Printf("  Found 'SHL EAX,4' at offset 0x%06X\n", idx+pos)
		idx = idx + pos + 3
	}
}
