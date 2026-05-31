package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	image, err := os.ReadFile("f:/code/trade_decipher/data/isky_unpacked.exe")
	if err != nil {
		fmt.Println("Cannot read unpacked image:", err)
		return
	}
	fmt.Printf("isky_unpacked.exe: %d bytes (0x%X)\n\n", len(image), len(image))

	// Parse PE header to find sections
	dosHeader := image
	peOffset := binary.LittleEndian.Uint32(dosHeader[0x3C:0x40])
	coffBase := peOffset + 4
	numSections := binary.LittleEndian.Uint16(dosHeader[coffBase+2 : coffBase+4])
	optionalHeaderSize := binary.LittleEndian.Uint16(dosHeader[coffBase+16 : coffBase+18])
	optBase := peOffset + 24
	sectionTableOffset := optBase + uint32(optionalHeaderSize)

	fmt.Println("=== PE 节区 ===")
	type Section struct {
		Name    string
		VAddr   uint32
		VSize   uint32
		RawOff  uint32
		RawSize uint32
		Chars   uint32
	}
	var sections []Section
	for i := uint16(0); i < numSections; i++ {
		off := sectionTableOffset + uint32(i)*40
		if int(off)+40 > len(dosHeader) {
			break
		}
		nameBytes := dosHeader[off : off+8]
		name := ""
		for _, b := range nameBytes {
			if b == 0 {
				break
			}
			name += string(rune(b))
		}
		vSize := binary.LittleEndian.Uint32(dosHeader[off+8 : off+12])
		vAddr := binary.LittleEndian.Uint32(dosHeader[off+12 : off+16])
		rawSize := binary.LittleEndian.Uint32(dosHeader[off+16 : off+20])
		rawOffset := binary.LittleEndian.Uint32(dosHeader[off+20 : off+24])
		chars := binary.LittleEndian.Uint32(dosHeader[off+36 : off+40])

		s := Section{Name: name, VAddr: vAddr, VSize: vSize, RawOff: rawOffset, RawSize: rawSize, Chars: chars}
		sections = append(sections, s)
		fmt.Printf("  [%2d] %-8s VA:0x%08X VSize:0x%06X Raw:0x%06X Chars:0x%08X\n",
			i, name, vAddr, vSize, rawOffset, chars)
	}

	// Find the code section (usually .MPRESS1 or .text)
	fmt.Println("\n=== 代码段分析 ===")
	var codeSection *Section
	for i := range sections {
		if sections[i].Name == ".MPRESS1" || sections[i].Name == ".text" {
			codeSection = &sections[i]
			break
		}
	}
	if codeSection == nil {
		fmt.Println("未找到代码段!")
		return
	}
	fmt.Printf("  代码段: %s, VA:0x%08X, Size:0x%06X\n", codeSection.Name, codeSection.VAddr, codeSection.VSize)

	// The unpacked exe is saved as a raw memory dump starting from 0x00400000
	// So to access data at VA X, use image[X - 0x00400000]
	// The code section VA is 0x00001000 (relative to image base 0x00400000)
	// So code starts at image[0x1000]
	codeStart := codeSection.VAddr // since image is already offset from 0x00400000
	if int(codeStart)+int(codeSection.VSize) > len(image) {
		fmt.Printf("  代码段超出镜像范围!\n")
		return
	}
	code := image[codeStart : codeStart+codeSection.VSize]
	fmt.Printf("  代码在 image 中偏移: 0x%06X - 0x%06X (len=%d)\n",
		codeStart, codeStart+codeSection.VSize, len(code))

	// Search 1: String references
	fmt.Println("\n=== 1. 文件名字符串 ===")
	fileNames := []string{"MIN.DY2", "DETAIL.DY2", "5MIN.DY2", "DAY.DY2",
		"ORDER.DY2", "TRANSACTION.DY2", "DriverRTA"}
	for _, s := range fileNames {
		idx := bytes.Index(code, []byte(s))
		if idx >= 0 {
			va := codeSection.VAddr + uint32(idx)
			fmt.Printf("  \"%s\" at code+offset 0x%06X (VA 0x%08X)\n", s, idx, va)
		}
	}

	// Search 2: 0x04f3xxxx references in code
	fmt.Println("\n=== 2. 0x04f3xxxx 内存引用 ===")
	count := 0
	for i := 0; i+4 <= len(code); i++ {
		addr := binary.LittleEndian.Uint32(code[i : i+4])
		if addr >= 0x04F30000 && addr <= 0x04F70000 {
			va := codeSection.VAddr + uint32(i)
			fmt.Printf("  0x%08X at VA 0x%08X (offset 0x%06X)\n", addr, va, i)
			count++
			if count >= 15 {
				break
			}
		}
	}
	fmt.Printf("  (显示前15个, 共可能更多)\n")

	// Search 3: CMP EAX, datatype
	fmt.Println("\n=== 3. 数据类型判断 (CMP EAX, N) ===")
	for i := 0; i+3 <= len(code); i++ {
		if code[i] == 0x83 && code[i+1] == 0xF8 {
			val := int8(code[i+2])
			va := codeSection.VAddr + uint32(i)
			if val >= 1 && val <= 20 {
				fmt.Printf("  CMP EAX, %d at VA 0x%08X (offset 0x%06X)\n", val, va, i)
				// Show context
				showCtx(code, i, codeSection.VAddr)
			}
		}
	}

	// Search 4: Known function VA 0x004fd128
	fmt.Println("\n=== 4. 已知函数 VA 0x004fd128 ===")
	rva := uint32(0x004fd128)
	if int(rva)+500 <= len(image) {
		fmt.Printf("  直接读取 offset 0x%06X:\n", rva)
		disasmBlock(image[rva:rva+500], rva, "VA 0x004fd128")
	} else {
		fmt.Printf("  RVA 0x%08X 超出范围\n", rva)
	}

	// Search 5: Known SSE function VA 0x005e7620
	fmt.Println("\n=== 5. SSE 函数 VA 0x005e7620 ===")
	rva = uint32(0x005e7620)
	if int(rva)+300 <= len(image) {
		fmt.Printf("  直接读取 offset 0x%06X:\n", rva)
		disasmBlock(image[rva:rva+300], rva, "VA 0x005e7620")
	} else {
		fmt.Printf("  RVA 0x%08X 超出范围\n", rva)
	}

	// Search 6: Look for time/date parsing patterns
	fmt.Println("\n=== 6. 时间/日期解析相关模式 ===")
	// Search for BCD conversion or MMDD patterns
	// Common: AND with 0x0F to extract BCD nibble
	bcdPatterns := []struct {
		pattern []byte
		desc    string
	}{
		{[]byte{0x83, 0xE0, 0x0F}, "AND EAX, 0x0F (BCD nibble extract)"},
		{[]byte{0xC1, 0xE8, 0x04}, "SHR EAX, 4 (BCD shift)"},
		{[]byte{0x83, 0xE1, 0x0F}, "AND ECX, 0x0F"},
		{[]byte{0x80, 0xE1, 0x0F}, "AND CL, 0x0F"},
		{[]byte{0xC0, 0xE8, 0x04}, "SHR AL, 4"},
	}
	for _, p := range bcdPatterns {
		idx := 0
		for {
			pos := bytes.Index(code[idx:], p.pattern)
			if pos < 0 {
				break
			}
			absPos := idx + pos
			va := codeSection.VAddr + uint32(absPos)
			fmt.Printf("  %s at VA 0x%08X (offset 0x%06X)\n", p.desc, va, absPos)
			showCtx(code, absPos, codeSection.VAddr)
			idx = absPos + 1
		}
	}

	// Search 7: Look for multiplication by record size patterns
	fmt.Println("\n=== 7. 记录大小计算 ===")
	mulPatterns := []struct {
		pattern []byte
		desc    string
	}{
		{[]byte{0x6B, 0xC0, 0x10}, "IMUL EAX, EAX, 16"},
		{[]byte{0xC1, 0xE0, 0x04}, "SHL EAX, 4 (=*16)"},
		{[]byte{0x6B, 0xC0, 0x04}, "IMUL EAX, EAX, 4"},
		{[]byte{0xC1, 0xE0, 0x02}, "SHL EAX, 2 (=*4)"},
		{[]byte{0x6B, 0xC0, 0x08}, "IMUL EAX, EAX, 8"},
		{[]byte{0xC1, 0xE0, 0x03}, "SHL EAX, 3 (=*8)"},
		{[]byte{0x6B, 0xC0, 0x0C}, "IMUL EAX, EAX, 12"},
	}
	for _, p := range mulPatterns {
		idx := bytes.Index(code, p.pattern)
		if idx >= 0 {
			va := codeSection.VAddr + uint32(idx)
			fmt.Printf("  %s at VA 0x%08X (offset 0x%06X)\n", p.desc, va, idx)
			showCtx(code, idx, codeSection.VAddr)
		}
	}
}

func showCtx(code []byte, pos int, baseVA uint32) {
	start := pos - 20
	if start < 0 {
		start = 0
	}
	end := pos + 30
	if end > len(code) {
		end = len(code)
	}
	fmt.Print("    代码: ")
	for i := start; i < end; i++ {
		if i == pos {
			fmt.Print(">> ")
		}
		fmt.Printf("%02x ", code[i])
	}
	fmt.Println()
}

func disasmBlock(code []byte, baseOffset uint32, label string) {
	fmt.Printf("  %s (offset 0x%06X):\n", label, baseOffset)
	for i := 0; i < len(code) && i < 500; {
		b := code[i]
		op, skip := disasmSimple(code, i)
		fmt.Printf("    +%04X: %s\n", i, op)
		i += skip
		if b == 0xC3 && i > 30 {
			fmt.Printf("    === RET at +%04X ===\n", i)
			break
		}
	}
}

func disasmSimple(code []byte, pos int) (string, int) {
	if pos >= len(code) {
		return "???", 1
	}
	b := code[pos]

	// Two-byte: 0F xx
	if b == 0x0F && pos+1 < len(code) {
		b2 := code[pos+1]
		if b2 >= 0x80 && b2 <= 0x8F && pos+5 <= len(code) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+2 : pos+6]))
			return fmt.Sprintf("Jcc +0x%06X", int32(pos)+6+rel), 6
		}
		return fmt.Sprintf("0F %02X ...", b2), 3
	}

	// SSE prefixes
	if b == 0xF2 || b == 0xF3 || b == 0x66 {
		if pos+3 < len(code) && code[pos+1] == 0x0F {
			return fmt.Sprintf("%02X 0F %02X (SSE)", b, code[pos+2]), 5
		}
	}

	switch b {
	case 0x55:
		return "PUSH EBP", 1
	case 0x8B:
		if pos+5 < len(code) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV EAX, [0x%08X]", addr), 6
		}
		return "MOV ..., ...", 2
	case 0x89:
		if pos+5 < len(code) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV [0x%08X], EAX", addr), 6
		}
		return "MOV [...], ...", 2
	case 0xC7:
		if pos+1 < len(code) && code[pos+1] == 0x05 && pos+6 < len(code) {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			val := binary.LittleEndian.Uint32(code[pos+6 : pos+10])
			return fmt.Sprintf("MOV dword [0x%08X], 0x%08X", addr, val), 10
		}
		return "MOV dword ptr, imm32", 6
	case 0x68:
		if pos+5 <= len(code) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("PUSH 0x%08X", val), 5
		}
		return "PUSH imm32", 5
	case 0xE8:
		if pos+5 <= len(code) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+1 : pos+5]))
			target := int32(pos) + 5 + rel
			return fmt.Sprintf("CALL offset+0x%06X (rel %+d)", target, rel), 5
		}
		return "CALL", 5
	case 0xE9:
		if pos+5 <= len(code) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+1 : pos+5]))
			target := int32(pos) + 5 + rel
			return fmt.Sprintf("JMP offset+0x%06X", target), 5
		}
		return "JMP", 5
	case 0x6A:
		if pos+2 <= len(code) {
			return fmt.Sprintf("PUSH 0x%02X", code[pos+1]), 2
		}
		return "PUSH imm8", 2
	case 0xC3:
		return "RET", 1
	case 0xC2:
		if pos+3 <= len(code) {
			n := binary.LittleEndian.Uint16(code[pos+1 : pos+3])
			return fmt.Sprintf("RET %d", n), 3
		}
		return "RET n", 3
	case 0x5D:
		return "POP EBP", 1
	case 0x33:
		if pos+2 <= len(code) && code[pos+1] == 0xC0 {
			return "XOR EAX, EAX", 2
		}
		return "XOR", 2
	case 0x3B:
		return "CMP", 2
	case 0x81:
		if pos+6 <= len(code) {
			sub := code[pos+1]
			val := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			if sub == 0xF8 {
				return fmt.Sprintf("CMP EAX, 0x%08X (%d)", val, int32(val)), 6
			}
			if sub == 0xC0 {
				return fmt.Sprintf("XOR EAX, 0x%08X", val), 6
			}
			return fmt.Sprintf("??? 0x%08X", val), 6
		}
		return "CMP/XOR imm32", 6
	case 0x83:
		if pos+3 <= len(code) {
			sub := code[pos+1]
			val := int8(code[pos+2])
			if sub == 0xF8 {
				return fmt.Sprintf("CMP EAX, %d", val), 3
			}
			if sub == 0xC0 {
				return fmt.Sprintf("AND EAX, %d", val), 3
			}
			if sub == 0xE0 {
				return fmt.Sprintf("AND EAX, 0x%02X", uint8(val)), 3
			}
			if sub == 0xE8 {
				return fmt.Sprintf("AND EAX, 0x%02X", uint8(val)), 3
			}
			return fmt.Sprintf("CMP/ADD/SUB ..., %d", val), 3
		}
		return "op imm8", 3
	case 0x74:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JE %+d", int8(code[pos+1])), 2
		}
		return "JE", 2
	case 0x75:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JNE %+d", int8(code[pos+1])), 2
		}
		return "JNE", 2
	case 0x85:
		if pos+2 <= len(code) && code[pos+1] == 0xC0 {
			return "TEST EAX, EAX", 2
		}
		return "TEST", 2
	case 0x50:
		return "PUSH EAX", 1
	case 0x51:
		return "PUSH ECX", 1
	case 0x52:
		return "PUSH EDX", 1
	case 0x53:
		return "PUSH EBX", 1
	case 0x56:
		return "PUSH ESI", 1
	case 0x57:
		return "PUSH EDI", 1
	case 0x58:
		return "POP EAX", 1
	case 0x59:
		return "POP ECX", 1
	case 0x5A:
		return "POP EDX", 1
	case 0x5B:
		return "POP EBX", 1
	case 0x5E:
		return "POP ESI", 1
	case 0x5F:
		return "POP EDI", 1
	case 0x03:
		return "ADD", 2
	case 0x2B:
		return "SUB", 2
	case 0x8D:
		return "LEA", 2
	case 0xFF:
		return "CALL/JMP [?]", 2
	case 0x6B:
		if pos+3 <= len(code) {
			return fmt.Sprintf("IMUL ..., ..., 0x%02X", code[pos+2]), 3
		}
		return "IMUL", 3
	case 0xC1:
		if pos+3 <= len(code) {
			sub := code[pos+1]
			n := code[pos+2]
			opName := "SHL/SHR"
			switch sub {
			case 0xE0:
				opName = "SHL"
			case 0xE8:
				opName = "SHR"
			case 0xF8:
				opName = "SAR"
			}
			return fmt.Sprintf("%s EAX, %d", opName, n), 3
		}
		return "SHL/SHR", 3
	case 0x90:
		return "NOP", 1
	case 0xCC:
		return "INT3", 1
	case 0xA1:
		if pos+5 <= len(code) {
			addr := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EAX, [0x%08X]", addr), 5
		}
		return "MOV EAX, [imm32]", 5
	case 0xA3:
		if pos+5 <= len(code) {
			addr := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV [0x%08X], EAX", addr), 5
		}
		return "MOV [imm32], EAX", 5
	case 0x7C:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JL %+d", int8(code[pos+1])), 2
		}
		return "JL", 2
	case 0x7D:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JGE %+d", int8(code[pos+1])), 2
		}
		return "JGE", 2
	case 0x7E:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JLE %+d", int8(code[pos+1])), 2
		}
		return "JLE", 2
	case 0x7F:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JG %+d", int8(code[pos+1])), 2
		}
		return "JG", 2
	case 0x88:
		return "MOV byte", 2
	case 0x8A:
		return "MOV from byte", 2
	case 0x64:
		return "FS:", 1
	case 0x67:
		return "addr16", 1
	case 0x80:
		if pos+3 <= len(code) {
			return fmt.Sprintf("CMP/ADD byte, 0x%02X", code[pos+2]), 3
		}
		return "CMP/ADD byte", 3
	case 0x84:
		return "TEST byte", 2
	case 0x72:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JB %+d", int8(code[pos+1])), 2
		}
		return "JB", 2
	case 0x73:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JAE %+d", int8(code[pos+1])), 2
		}
		return "JAE", 2
	case 0x0F:
		return "0F ??", 1
	default:
		return fmt.Sprintf("0x%02X ??", b), 1
	}
}
