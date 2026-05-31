package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

func main() {
	exe, err := os.ReadFile("E:/trade/isky.exe")
	if err != nil {
		fmt.Println("Cannot read isky.exe:", err)
		return
	}

	fmt.Println("=== isky.exe 解析逻辑查找 ===\n")

	// isky.exe is a PE32 executable
	// We need to find the code that reads/parses .DY2 files

	// Known code locations from previous analysis:
	// VA 0x004fd128 (RVA 0xfd128) - file loading function
	// VA 0x005e7620 (RVA 0x1e7620) - SSE data processing

	// Also search for:
	// 1. References to file paths "MIN.DY2", "DETAIL.DY2", etc.
	// 2. File I/O API calls: CreateFileA, ReadFile, SetFilePointer
	// 3. The known data structures

	// First, find the PE image base and section layout
	// PE header starts at offset specified by MZ header
	peOffset := binary.LittleEndian.Uint32(exe[0x3C:0x40])
	fmt.Printf("PE header at offset: 0x%X\n", peOffset)

	// COFF header
	coffBase := peOffset
	machine := binary.LittleEndian.Uint16(exe[coffBase : coffBase+2])
	numSections := binary.LittleEndian.Uint16(exe[coffBase+2 : coffBase+4])
	optionalHeaderSize := binary.LittleEndian.Uint16(exe[coffBase+16 : coffBase+18])
	fmt.Printf("Machine: 0x%X (%s), Sections: %d\n",
		machine, func() string {
			if machine == 0x014C {
				return "i386"
			}
			return "unknown"
		}(), numSections)

	// Optional header
	optBase := coffBase + 20
	magic := binary.LittleEndian.Uint16(exe[optBase : optBase+2])
	imageBase := binary.LittleEndian.Uint32(exe[optBase+28 : optBase+32])
	fmt.Printf("Magic: 0x%X (%s), ImageBase: 0x%08X\n",
		magic, func() string {
			if magic == 0x10B {
				return "PE32"
			}
			return "unknown"
		}(), imageBase)

	// Section headers
	sectionTableOffset := optBase + uint32(optionalHeaderSize)
	fmt.Println("\n=== 节区表 ===")
	type Section struct {
		Name          string
		VirtualAddress uint32
		VirtualSize    uint32
		RawOffset      uint32
		RawSize        uint32
		Characteristics uint32
	}
	var sections []Section

	for i := uint16(0); i < numSections; i++ {
		off := sectionTableOffset + uint32(i)*40
		nameBytes := exe[off : off+8]
		name := strings.TrimRight(string(nameBytes), "\x00")
		vSize := binary.LittleEndian.Uint32(exe[off+8 : off+12])
		vAddr := binary.LittleEndian.Uint32(exe[off+12 : off+16])
		rawSize := binary.LittleEndian.Uint32(exe[off+16 : off+20])
		rawOffset := binary.LittleEndian.Uint32(exe[off+20 : off+24])
		chars := binary.LittleEndian.Uint32(exe[off+36 : off+40])

		s := Section{Name: name, VirtualSize: vSize, VirtualAddress: vAddr,
			RawOffset: rawOffset, RawSize: rawSize, Characteristics: chars}
		sections = append(sections, s)
		fmt.Printf("  %-8s VA:0x%08X Size:0x%06X Raw:0x%06X-0x%06X Chars:0x%08X\n",
			s.Name, s.VirtualAddress, s.VirtualSize, s.RawOffset, s.RawOffset+s.RawSize, s.Characteristics)
	}

	// Helper: RVA to file offset
	rvaToFile := func(rva uint32) (uint32, bool) {
		for _, s := range sections {
			if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
				return rva - s.VirtualAddress + s.RawOffset, true
			}
		}
		return 0, false
	}

	// Search for .DY2 string references
	fmt.Println("\n=== 搜索 .DY2 字符串引用 ===")
	dy2Strings := []string{"MIN.DY2", "DETAIL.DY2", "5MIN.DY2", "DAY.DY2", "ORDER.DY2", "TRANSACTION.DY2", "DriverRTA"}
	for _, str := range dy2Strings {
		idx := 0
		for {
			pos := strings.Index(string(exe[idx:]), str)
			if pos < 0 {
				break
			}
			absPos := idx + pos
			fmt.Printf("  Found \"%s\" at file offset 0x%06X\n", str, absPos)
			// Check if this is in IMAGE or .data section
			for _, s := range sections {
				if uint32(absPos) >= s.RawOffset && uint32(absPos) < s.RawOffset+s.RawSize {
					fmt.Printf("    -> Section: %s, RVA: 0x%08X\n", s.Name, s.VirtualAddress+uint32(absPos)-s.RawOffset)
					break
				}
			}
			idx = absPos + 1
		}
	}

	// Search for file API names (imports)
	fmt.Println("\n=== 搜索文件API导入名称 ===")
	fileAPIs := []string{"CreateFile", "ReadFile", "SetFilePointer", "CloseHandle", "MapViewOfFile", "CreateFileMapping"}
	for _, api := range fileAPIs {
		if strings.Contains(string(exe), api) {
			fmt.Printf("  Found import: %s\n", api)
		}
	}

	// Disassemble the known code area at RVA 0xfd128
	fmt.Println("\n=== 反汇编: 文件加载函数 (RVA 0xfd128) ===")
	if fo, ok := rvaToFile(0xfd128); ok {
		disasm := exe[fo : fo+200]
		fmt.Printf("  File offset: 0x%06X\n", fo)
		for i := 0; i < len(disasm) && i < 200; i += 1 {
			b := disasm[i]
			op := disasmOp(b)
			fmt.Printf("  +0x%03X: %02X  %s\n", i, b, op)
			if b == 0xC3 { // RET
				fmt.Printf("  === RET at +0x%03X ===\n", i)
				break
			}
		}
	}

	// Disassemble the SSE processing code at RVA 0x1e7620
	fmt.Println("\n=== 反汇编: SSE数据处理 (RVA 0x1e7620) ===")
	if fo, ok := rvaToFile(0x1e7620); ok {
		disasm := exe[fo : fo+300]
		fmt.Printf("  File offset: 0x%06X\n", fo)
		for i := 0; i < len(disasm) && i < 300; i++ {
			b := disasm[i]
			op, skip := disasmOpFull(b, disasm, i)
			fmt.Printf("  +0x%03X: %s\n", i, op)
			i += skip - 1
			if b == 0xC3 { // RET
				fmt.Printf("  === RET at +0x%03X ===\n", i)
				break
			}
		}
	}

	// Search for the data parsing code
	// Look for common patterns: MOV EAX, [xxx], CMP, etc. near the file loading code
	fmt.Println("\n=== 搜索数据处理相关代码模式 ===")
	// Search for PUSH instructions followed by calls (typical function call pattern)
	// around the file loading area
}

func disasmOp(b byte) string {
	switch b {
	case 0x55:
		return "PUSH EBP"
	case 0x8B:
		return "MOV E?, ..."
	case 0x89:
		return "MOV [?], E?"
	case 0x81:
		return "CMP/ADD/SUB ..., ..."
	case 0x83:
		return "CMP/ADD/SUB ..., imm"
	case 0x68:
		return "PUSH imm32"
	case 0xE8:
		return "CALL rel32"
	case 0xE9:
		return "JMP rel32"
	case 0x74:
		return "JE +?"
	case 0x75:
		return "JNE +?"
	case 0x7E:
		return "JLE +?"
	case 0x7F:
			return "JG +?"
	case 0x0F, 0x84:
		return "JZ rel32"
	case 0xC3:
		return "RET"
	case 0x5D:
		return "POP EBP"
	case 0xC2:
		return "RET imm16"
	case 0x6A:
		return "PUSH imm8"
	case 0x6B:
		return "IMUL E?, E?, imm8"
	case 0x33:
		return "XOR E?, E?"
	case 0x3B:
		return "CMP E?, E?"
	case 0x85:
		return "TEST E?, E?"
	case 0x7C:
		return "JL +?"
	case 0x7D:
		return "JGE +?"
	case 0x72:
		return "JB +?"
	case 0x73:
		return "JAE +?"
	case 0x40:
		return "INC EAX"
	case 0x48:
		return "DEC EAX"
	case 0x50:
		return "PUSH EAX"
	case 0x51:
		return "PUSH ECX"
	case 0x58:
		return "POP EAX"
	case 0x59:
		return "POP ECX"
	case 0x03:
		return "ADD E?, ..."
	case 0x2B:
		return "SUB E?, ..."
	case 0x29:
		return "SUB [?], E?"
	case 0x8D:
		return "LEA E?, ..."
	case 0xFF:
		return "INC/DEC/CALL/JMP [?]"
	case 0x66:
		return "data16"
	case 0xF3:
		return "REP"
	case 0x64:
		return "FS:"
	case 0xA1:
		return "MOV EAX, [imm32]"
	case 0xA3:
		return "MOV [imm32], EAX"
	case 0x52:
		return "PUSH EDX"
	case 0x5A:
		return "POP EDX"
	case 0x53:
		return "PUSH EBX"
	case 0x5B:
		return "POP EBX"
	case 0x56:
		return "PUSH ESI"
	case 0x57:
		return "PUSH EDI"
	case 0x5E:
		return "POP ESI"
	case 0x5F:
		return "POP EDI"
	case 0x90:
		return "NOP"
	case 0xCC:
		return "INT3"
	default:
		return fmt.Sprintf("0x%02X ?", b)
	}
}

func disasmOpFull(b byte, code []byte, pos int) (string, int) {
	if pos+4 <= len(code) {
		dword := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
		if b == 0xE8 { // CALL
			return fmt.Sprintf("CALL 0x%08X", dword), 5
		}
		if b == 0xE9 { // JMP
			return fmt.Sprintf("JMP 0x%08X", dword), 5
		}
		if b == 0x68 { // PUSH imm32
			return fmt.Sprintf("PUSH 0x%08X", dword), 5
		}
		if b == 0xA1 { // MOV EAX, [imm32]
			return fmt.Sprintf("MOV EAX, [0x%08X]", dword), 5
		}
		if b == 0xA3 { // MOV [imm32], EAX
			return fmt.Sprintf("MOV [0x%08X], EAX", dword), 5
		}
	}
	if pos+1 <= len(code) {
		byte1 := code[pos+1]
		if b == 0x6A { // PUSH imm8
			return fmt.Sprintf("PUSH 0x%02X", byte1), 2
		}
		if b == 0x6B { // IMUL E?, E?, imm8
			return fmt.Sprintf("IMUL ..., ..., 0x%02X", byte1), 3
		}
		if b == 0x74 || b == 0x75 || b == 0x7E || b == 0x7F || b == 0x7C || b == 0x7D || b == 0x72 || b == 0x73 {
			return fmt.Sprintf("%s %+d", disasmOp(b), int8(byte1)), 2
		}
	}
	return disasmOp(b), 1
}
