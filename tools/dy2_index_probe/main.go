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

	// Dump raw bytes at index area
	fmt.Println("=== MIN.DY2 索引区原始字节 (0x20 - 0x220) ===")
	for offset := uint32(0x20); offset < 0x220; offset += 16 {
		fmt.Printf("  @0x%03X:", offset)
		for j := uint32(0); j < 16; j++ {
			fmt.Printf(" %02x", data[offset+j])
		}
		fmt.Print("  |")
		for j := uint32(0); j < 16; j++ {
			b := data[offset+j]
			if b >= 0x20 && b < 0x7F {
				fmt.Printf("%c", b)
			} else {
				fmt.Printf(".")
			}
		}
		fmt.Println("|")
	}

	// Try 8-byte stride: [recCount:4][name:4]
	fmt.Println("\n=== 8字节步长解析 ===")
	for i := 0; i < 60; i++ {
		off := uint32(0x20 + i*8)
		if off+8 > uint32(len(data)) {
			break
		}
		val := binary.LittleEndian.Uint32(data[off : off+4])
		name := gbkDecode(data[off+4 : off+8])
		hasGBK := false
		for _, b := range data[off+4 : off+8] {
			if b >= 0x80 {
				hasGBK = true
			}
		}
		if hasGBK {
			fmt.Printf("  [%2d] @0x%03X: val=%-10d name=%q\n", i, off, val, name)
		}
	}

	// Now try a completely different approach:
	// The index might not start at 0x20. Let's search for the known field names
	// "时间" = 0xCA 0xB1 0xBC 0xE4 in GBK
	fmt.Println("\n=== 搜索已知字段名 ===")
	targets := []string{"时间", "开盘", "最高", "最低", "收盘", "总量", "总额", "持仓"}
	for _, t := range targets {
		// GBK encode
		gbk := gbkEncode(t)
		idx := 0
		for {
			pos := findBytes(data[idx:], gbk)
			if pos < 0 {
				break
			}
			absPos := idx + pos
			// Show context
			fmt.Printf("  Found %q at 0x%06X: ", t, absPos)
			start := int(absPos) - 4
			if start < 0 {
				start = 0
			}
			end := int(absPos) + 8
			if end > len(data) {
				end = len(data)
			}
			for j := start; j < end; j++ {
				fmt.Printf("%02x ", data[j])
			}
			fmt.Println()
			idx = absPos + 1
			if idx > 0x1000 {
				break
			}
		}
	}

	// The key question: how does isky.exe read the index?
	// From the disassembly, the code at various VAs accesses 0x04f3xxxx
	// Let's look at the actual memory dump where the header was loaded

	fmt.Println("\n=== 内存中的 MIN.DY2 头部 ===")
	// The previous dy2_min_dumper found the header at VA 0x04f3e8a0
	// in mem_0x04f08000.bin
	mem, err := os.ReadFile("f:/code/trade_decipher/data/mem_0x04f08000.bin")
	if err != nil {
		fmt.Println("Cannot read mem:", err)
		return
	}
	memBase := uint32(0x04f08000)
	minVA := uint32(0x04f3e8a0)
	off := minVA - memBase
	fmt.Printf("  Header at mem offset 0x%06X (VA 0x%08X)\n", off, minVA)

	if int(off)+32 <= len(mem) {
		fmt.Printf("  Raw bytes:")
		for j := uint32(0); j < 32; j++ {
			fmt.Printf(" %02x", mem[off+j])
		}
		fmt.Println()

		magic := binary.LittleEndian.Uint32(mem[off : off+4])
		stocks := binary.LittleEndian.Uint32(mem[off+12 : off+16])
		recSize := binary.LittleEndian.Uint32(mem[off+20 : off+24])
		dataSize := binary.LittleEndian.Uint32(mem[off+24 : off+28])
		dataType := binary.LittleEndian.Uint32(mem[off+28 : off+32])

		fmt.Printf("  Magic=%d Stocks=%d RecSize=%d DataSize=%d Type=%d\n",
			magic, stocks, recSize, dataSize, dataType)
	} else {
		fmt.Printf("  Out of range! mem size=%d, need %d\n", len(mem), off+32)
	}

	// Dump index from memory
	fmt.Println("\n=== 内存中的索引区 ===")
	idxStart := off + 0x20
	for i := 0; i < 50; i++ {
		off := idxStart + uint32(i)*12
		if off+12 > uint32(len(mem)) {
			break
		}
		rc := binary.LittleEndian.Uint32(mem[off : off+4])
		name := gbkDecode(mem[off+4 : off+8])
		f3 := binary.LittleEndian.Uint32(mem[off+8 : off+12])

		hasGBK := false
		for _, b := range mem[off+4 : off+8] {
			if b >= 0x80 {
				hasGBK = true
			}
		}
		if hasGBK {
			fmt.Printf("  [%2d] @mem+0x%06X: recCount=%-10d name=%-12s field3=%d\n",
				i, off, rc, name, f3)
		}
	}

	// Also dump from the DETAIL.DY2 memory region
	fmt.Println("\n=== 内存中 DETAIL.DY2 头部 ===")
	// DETAIL.DY2 might be at a different VA. Let's search for magic=2
	fmt.Println("  搜索 magic=2 + ____ 模式:")
	for i := uint32(0); i+32 < uint32(len(mem)); i += 4 {
		magic := binary.LittleEndian.Uint32(mem[i : i+4])
		if magic == 2 {
			sep := string(mem[i+4 : i+8])
			if sep == "____" {
				stocks := binary.LittleEndian.Uint32(mem[i+12 : i+16])
				recSize := binary.LittleEndian.Uint32(mem[i+20 : i+24])
				dataSize := binary.LittleEndian.Uint32(mem[i+24 : i+28])
				dataType := binary.LittleEndian.Uint32(mem[i+28 : i+32])
				fmt.Printf("    Found at mem+0x%06X (VA 0x%08X): magic=2 stocks=%d recSize=%d dataSize=%d type=%d\n",
					i, memBase+i, stocks, recSize, dataSize, dataType)
			}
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

func gbkEncode(s string) []byte {
	// Simplified - only handles known characters
	// 时间 = CA B1 BC E4
	// 开盘 = BF AA C5 CC
	// etc.
	result := []byte{}
	for _, r := range s {
		switch r {
		case '时':
			result = append(result, 0xCA, 0xB1)
		case '间':
			result = append(result, 0xBC, 0xE4)
		case '开':
			result = append(result, 0xBF, 0xAA)
		case '盘':
			result = append(result, 0xC5, 0xCC)
		case '最':
			result = append(result, 0xD7, 0xEE)
		case '高':
			result = append(result, 0xB8, 0xDF)
		case '低':
			result = append(result, 0xB5, 0xCD)
		case '收':
			result = append(result, 0xCA, 0xD5)
		case '总':
			result = append(result, 0xD7, 0xDC)
		case '量':
			result = append(result, 0xC1, 0xBF)
		case '额':
			result = append(result, 0xB6, 0xEE)
		case '持':
			result = append(result, 0xB3, 0xD6)
		case '仓':
			result = append(result, 0xB2, 0xD6)
		case '标':
			result = append(result, 0xB1, 0xEA)
		case '志':
			result = append(result, 0xD6, 0xBE)
		case '买':
			result = append(result, 0xC2, 0xF2)
		case '卖':
			result = append(result, 0xC2, 0xF4)
		default:
			result = append(result, '?', '?')
		}
	}
	return result
}

func findBytes(haystack []byte, needle []byte) int {
	if len(needle) == 0 {
		return 0
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		found := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				found = false
				break
			}
		}
		if found {
			return i
		}
	}
	return -1
}
