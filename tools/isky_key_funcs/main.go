package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	image, err := os.ReadFile("f:/code/trade_decipher/data/isky_unpacked.exe")
	if err != nil {
		fmt.Println(err)
		return
	}

	// Key function at VA 0x004015E8 (offset 0x15E8) - the data type dispatcher
	// This is where CMP EAX, 16 / CMP EAX, 8 / CMP EAX, 2 happens
	fmt.Println("=== 数据类型分发函数 (VA 0x004015E8) ===")
	disasmBlock(image, 0x15E8, 300)

	// The function at VA 0x00401975 - handles type=1 (DAY)
	fmt.Println("\n=== 类型1(DAY)处理函数 (VA 0x00401975) ===")
	disasmBlock(image, 0x1975, 200)

	// The function at VA 0x0040150A - handles type=1
	fmt.Println("\n=== 类型处理函数 (VA 0x0040150A) ===")
	disasmBlock(image, 0x150A, 200)

	// The function at VA 0x00403F70 - handles type=2 (MIN)
	fmt.Println("\n=== 类型2(MIN)处理函数 (VA 0x00403F70) ===")
	disasmBlock(image, 0x3F70, 300)

	// The function at VA 0x004082BF - handles types 2 and 3
	fmt.Println("\n=== MIN/5MIN处理 (VA 0x004082BF) ===")
	disasmBlock(image, 0x82BF, 300)

	// The SSE function at VA 0x005E7620
	fmt.Println("\n=== SSE 数据处理 (VA 0x005E7620) ===")
	disasmBlock(image, 0x5E7620, 300)

	// The file loading function at VA 0x004FD128
	fmt.Println("\n=== 文件加载函数 (VA 0x004FD128) ===")
	disasmBlock(image, 0xFD128, 300)

	// Key: find the function that reads data from 0x04f3xxxx
	// 0x04F58F0F is referenced at VA 0x004462B6
	fmt.Println("\n=== 数据引用函数 (VA 0x004462B6, ref 0x04F58F0F) ===")
	disasmBlock(image, 0x462B6, 200)

	// The function at VA 0x004FD128 references 0x04F48F0F
	fmt.Println("\n=== 数据管理函数 (VA 0x004FD128, ref 0x04F48F0F) ===")
	// Already shown above

	// Look for BCD time conversion - the function with lots of AND 0x0F and SHR 4
	// Found at VA 0x0056C53F
	fmt.Println("\n=== BCD 转换函数 (VA 0x0056C53F) ===")
	disasmBlock(image, 0x16C53F, 200)

	// Look for the function that reads MIN.DY2 data
	// At VA 0x0040A30E there's CMP EAX, 1/2/3/4 dispatch
	fmt.Println("\n=== 数据读取分发 (VA 0x0040A30E) ===")
	disasmBlock(image, 0xA30E, 300)

	// The function at 0x0040A650 handles type=4
	fmt.Println("\n=== 类型4处理 (VA 0x0040A650) ===")
	disasmBlock(image, 0xA650, 150)

	// Memory access function at VA 0x00410F06 with SSE
	fmt.Println("\n=== SSE 数据读取 (VA 0x00410F06) ===")
	disasmBlock(image, 0x10F06, 200)

	// Function at VA 0x004081E2 - color/parsing function
	fmt.Println("\n=== 数据解析函数 (VA 0x004081E2) ===")
	disasmBlock(image, 0x81E2, 200)

	// The function that handles all the field names
	// Search for references to 0x04f3c5e8 (found at VA 0x0002AE66)
	fmt.Println("\n=== 字段数据访问 (VA 0x0002AE66, ref 0x04F3C5E8) ===")
	disasmBlock(image, 0x2AE66, 200)
}

func disasmBlock(image []byte, offset uint32, maxBytes int) {
	if int(offset)+maxBytes > len(image) {
		fmt.Printf("  Offset 0x%06X out of range\n", offset)
		return
	}
	code := image[offset:]
	fmt.Printf("  VA 0x%08X (offset 0x%06X):\n", 0x00400000+offset, offset)
	retCount := 0
	for i := 0; i < maxBytes; {
		b := code[i]
		op, skip := disasmSimple(code, i)
		fmt.Printf("    +%04X: %s\n", i, op)
		i += skip
		if b == 0xC3 {
			retCount++
			if retCount >= 2 || i > 50 {
				fmt.Printf("    === RET at +%04X ===\n", i)
				break
			}
		}
		if b == 0xC2 {
			fmt.Printf("    === RET n at +%04X ===\n", i)
			break
		}
	}
}

func disasmSimple(code []byte, pos int) (string, int) {
	if pos >= len(code) {
		return "???", 1
	}
	b := code[pos]

	// Two-byte opcodes
	if b == 0x0F && pos+1 < len(code) {
		b2 := code[pos+1]
		if b2 >= 0x80 && b2 <= 0x8F && pos+6 <= len(code) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+2 : pos+6]))
			return fmt.Sprintf("Jcc +%04X", int32(pos)+6+rel), 6
		}
		if b2 == 0x10 {
			return "MOVSS/MOVSD XMM?, [?]", 7 // MODRM + SIB + disp32
		}
		if b2 == 0x11 {
			return "MOVSS/MOVSD [?], XMM?", 7
		}
		if b2 == 0x57 {
			return "XORPS XMM?, XMM?", 3
		}
		return fmt.Sprintf("0F %02X ...", b2), 3
	}

	// SSE prefixes
	if b == 0xF2 && pos+3 < len(code) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		switch b3 {
		case 0x10:
			return "MOVSD XMM?, [?]", 7
		case 0x11:
			return "MOVSD [?], XMM?", 7
		case 0x5E:
			return "DIVSD XMM?, XMM?", 5
		case 0x59:
			return "MULSD XMM?, XMM?", 5
		case 0x58:
			return "ADDSD XMM?, XMM?", 5
		case 0x5C:
			return "SUBSD XMM?, XMM?", 5
		}
		return fmt.Sprintf("F2 0F %02X ...", b3), 5
	}
	if b == 0xF3 && pos+3 < len(code) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		switch b3 {
		case 0x10:
			return "MOVSS XMM?, [?]", 7
		case 0x11:
			return "MOVSS [?], XMM?", 7
		case 0x2A:
			return "CVTSI2SS XMM?, E?", 5
		case 0x2D:
			return "CVTSS2SI E?, XMM?", 5
		}
		return fmt.Sprintf("F3 0F %02X ...", b3), 5
	}
	if b == 0x66 && pos+3 < len(code) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		switch b3 {
		case 0x6F:
			return "MOVDQA XMM?, [?]", 7
		case 0x7F:
			return "MOVDQA [?], XMM?", 7
		case 0x7E:
			return "MOVD XMM?, E?", 5
		case 0xD7:
			return "PMOVMSKB E?, XMM?", 5
		case 0x74:
			return "PCMPEQB XMM?, XMM?", 5
		case 0x6E:
			return "MOVD XMM?, E?", 5
		}
		return fmt.Sprintf("66 0F %02X ...", b3), 5
	}

	switch b {
	case 0x55:
		return "PUSH EBP", 1
	case 0x8B:
		if pos+6 <= len(code) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV EAX, [0x%08X]", addr), 6
		}
		if pos+2 <= len(code) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			rm := modrm & 7
			if mod == 0 && rm == 5 && pos+6 <= len(code) {
				disp := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
				return fmt.Sprintf("MOV E%s, [0x%08X]", regName(int(reg)), disp), 6
			}
			if mod == 3 {
				return fmt.Sprintf("MOV E%s, E%s", regName(int(reg)), regName(int(rm))), 2
			}
			if mod == 1 && pos+3 <= len(code) {
				return fmt.Sprintf("MOV E%s, [E%s+%d]", regName(int(reg)), regName(int(rm)), int8(code[pos+2])), 3
			}
		}
		return "MOV ..., ...", 2
	case 0x89:
		if pos+6 <= len(code) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV [0x%08X], EAX", addr), 6
		}
		return "MOV [...], ...", 2
	case 0xC7:
		if pos+10 <= len(code) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			val := binary.LittleEndian.Uint32(code[pos+6 : pos+10])
			return fmt.Sprintf("MOV dword [0x%08X], 0x%08X", addr, val), 10
		}
		if pos+6 <= len(code) && code[pos+1] == 0xC0 {
			val := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV EAX, 0x%08X", val), 6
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
			return fmt.Sprintf("CALL +%04X (rel %+d)", target, rel), 5
		}
		return "CALL", 5
	case 0xE9:
		if pos+5 <= len(code) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+1 : pos+5]))
			target := int32(pos) + 5 + rel
			return fmt.Sprintf("JMP +%04X", target), 5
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
	case 0x81:
		if pos+6 <= len(code) {
			sub := code[pos+1]
			val := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			if sub == 0xF8 {
				return fmt.Sprintf("CMP EAX, 0x%08X", val), 6
			}
			if sub == 0xC0 {
				return fmt.Sprintf("XOR EAX, 0x%08X", val), 6
			}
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
				return fmt.Sprintf("SHR EAX, %d", uint8(val)), 3
			}
			return fmt.Sprintf("CMP/ADD ..., %d", val), 3
		}
		return "op imm8", 3
	case 0x74:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JE +%02X", int8(code[pos+1])), 2
		}
		return "JE", 2
	case 0x75:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JNE +%02X", int8(code[pos+1])), 2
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
		if pos+2 <= len(code) {
			modrm := code[pos+1]
			reg := (modrm >> 3) & 7
			if reg == 2 {
				return "CALL [?]", 2
			}
			if reg == 4 {
				return "JMP [?]", 2
			}
		}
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
			switch sub {
			case 0xE0:
				return fmt.Sprintf("SHL EAX, %d", n), 3
			case 0xE8:
				return fmt.Sprintf("SHR EAX, %d", n), 3
			case 0xF8:
				return fmt.Sprintf("SAR EAX, %d", n), 3
			case 0xF9:
				return fmt.Sprintf("SAR ECX, %d", n), 3
			default:
				return fmt.Sprintf("SHx EAX, %d", n), 3
			}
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
			return fmt.Sprintf("JL +%02X", int8(code[pos+1])), 2
		}
		return "JL", 2
	case 0x7D:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JGE +%02X", int8(code[pos+1])), 2
		}
		return "JGE", 2
	case 0x7E:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JLE +%02X", int8(code[pos+1])), 2
		}
		return "JLE", 2
	case 0x7F:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JG +%02X", int8(code[pos+1])), 2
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
			return fmt.Sprintf("JB +%02X", int8(code[pos+1])), 2
		}
		return "JB", 2
	case 0x73:
		if pos+2 <= len(code) {
			return fmt.Sprintf("JAE +%02X", int8(code[pos+1])), 2
		}
		return "JAE", 2
	case 0x40:
		return "INC EAX", 1
	case 0x48:
		return "DEC EAX", 1
	case 0x49:
		return "DEC ECX", 1
	case 0x4A:
		return "DEC EDX", 1
	case 0x41:
		return "INC ECX", 1
	case 0x42:
		return "INC EDX", 1
	case 0x24:
		if pos+2 <= len(code) {
			return fmt.Sprintf("AND AL, 0x%02X", code[pos+1]), 2
		}
		return "AND AL, imm8", 2
	case 0x3C:
		if pos+2 <= len(code) {
			return fmt.Sprintf("CMP AL, 0x%02X", code[pos+1]), 2
		}
		return "CMP AL, imm8", 2
	case 0xB0:
		if pos+2 <= len(code) {
			return fmt.Sprintf("MOV AL, 0x%02X", code[pos+1]), 2
		}
		return "MOV AL, imm8", 2
	case 0xB8:
		if pos+5 <= len(code) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EAX, 0x%08X", val), 5
		}
		return "MOV EAX, imm32", 5
	case 0xB9:
		if pos+5 <= len(code) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV ECX, 0x%08X", val), 5
		}
		return "MOV ECX, imm32", 5
	case 0xBA:
		if pos+5 <= len(code) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EDX, 0x%08X", val), 5
		}
		return "MOV EDX, imm32", 5
	case 0x0F:
		return "0F ??", 1
	default:
		return fmt.Sprintf("0x%02X ??", b), 1
	}
}

func regName(r int) string {
	names := []string{"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"}
	if r < 8 {
		return names[r]
	}
	return "?"
}
