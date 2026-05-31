package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

func main() {
	image, err := os.ReadFile("f:/code/trade_decipher/data/isky_unpacked.exe")
	if err != nil {
		fmt.Println(err)
		return
	}

	// Key functions from previous analysis:
	// 1. VA 0x0040A30E - Data read dispatcher (CMP EAX, 1/2/3/4)
	// 2. VA 0x004082BF - MIN/5MIN handler
	// 3. VA 0x004081E2 - Data parsing function with record size calc
	// 4. VA 0x00410F06 - SSE data read
	// 5. VA 0x004FD128 - File loading
	// 6. VA 0x004015E8 - Type dispatcher
	// 7. VA 0x0056C53F - BCD conversion (time decoding)

	// Let's disassemble each with better detail
	fmt.Println("=== 1. 数据读取分发器 VA 0x0040A30E ===")
	disasmFull(image, 0xA30E, 400)

	fmt.Println("\n=== 2. MIN/5MIN 处理函数 VA 0x004082BF ===")
	disasmFull(image, 0x82BF, 500)

	fmt.Println("\n=== 3. 数据解析函数 VA 0x004081E2 ===")
	disasmFull(image, 0x81E2, 400)

	fmt.Println("\n=== 4. SSE 数据读取 VA 0x00410F06 ===")
	disasmFull(image, 0x10F06, 500)

	fmt.Println("\n=== 5. BCD 时间转换 VA 0x0056C53F ===")
	disasmFull(image, 0x16C53F, 300)

	fmt.Println("\n=== 6. 类型分发 VA 0x004015E8 ===")
	disasmFull(image, 0x15E8, 400)

	fmt.Println("\n=== 7. 文件加载 VA 0x004FD128 ===")
	disasmFull(image, 0xFD128, 500)

	// Also find: any function that accesses 0x04F3xxxx data
	// and processes it for display
	fmt.Println("\n=== 8. 搜索引用 0x04F3xxxx 的函数 ===")
	// Search for MOV EAX/ECX/EDX, [0x04F3xxxx] patterns
	count := 0
	for i := 0; i+6 <= len(image); i++ {
		if image[i] == 0x8B && image[i+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(image[i+2 : i+6])
			if addr >= 0x04F30000 && addr <= 0x04F60000 {
				if count < 30 {
					va := 0x00400000 + uint32(i)
					fmt.Printf("  VA 0x%08X: MOV reg, [0x%08X]\n", va, addr)
				}
				count++
			}
		}
	}
	fmt.Printf("  Total: %d references\n", count)

	// Search for direct data access: CMP/MOV involving 0x04F58F0F
	fmt.Println("\n=== 9. 引用 0x04F58F0F 的代码 ===")
	target := uint32(0x04F58F0F)
	for i := 0; i+6 <= len(image); i++ {
		if image[i+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(image[i+2 : i+6])
			if addr == target || addr == 0x04F48F0F || addr == 0x04F3C5E8 {
				if image[i] == 0x8B || image[i] == 0x89 || image[i] == 0xA1 || image[i] == 0xA3 || image[i] == 0x81 || image[i] == 0x83 {
					va := 0x00400000 + uint32(i)
					fmt.Printf("  VA 0x%08X: opcode %02x 05 [%08X]\n", va, image[i], addr)
					// Show 50 bytes before
					start := i - 50
					if start < 0 {
						start = 0
					}
					disasmFull(image, uint32(start), uint32(i-start)+100)
					fmt.Println("  ---")
				}
			}
		}
	}
}

func disasmFull(code []byte, offset uint32, maxBytes uint32) {
	if int(offset)+int(maxBytes) > len(code) {
		fmt.Printf("  VA 0x%08X (offset 0x%06X) - out of range or short\n", 0x00400000+offset, offset)
		return
	}

	vaBase := 0x00400000 + offset
	for i := uint32(0); i < maxBytes; {
		pos := offset + i
		va := vaBase + i
		op, skip := disasmX86(code, pos)
		fmt.Printf("    VA 0x%08X: %s\n", va, op)
		i += skip
		// Stop at RET with enough context
		if code[pos] == 0xC3 && i > 50 {
			fmt.Printf("    VA 0x%08X: === RET ===\n", va)
			break
		}
		if code[pos] == 0xC2 && i > 50 {
			n := binary.LittleEndian.Uint16(code[pos+1 : pos+3])
			fmt.Printf("    VA 0x%08X: === RET %d ===\n", va, n)
			break
		}
	}
}

func disasmX86(code []byte, pos uint32) (string, uint32) {
	if int(pos) >= len(code) {
		return "???", 1
	}
	b := code[pos]

	// SSE prefixes
	if b == 0xF2 && pos+3 < uint32(len(code)) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		switch b3 {
		case 0x10:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("MOVSD XMM?, [%s]", modrm), skip + 3
		case 0x11:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("MOVSD [%s], XMM?", modrm), skip + 3
		case 0x5E:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("DIVSD XMM?, [%s]", modrm), skip + 3
		case 0x59:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("MULSD XMM?, [%s]", modrm), skip + 3
		case 0x58:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("ADDSD XMM?, [%s]", modrm), skip + 3
		case 0x5C:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("SUBSD XMM?, [%s]", modrm), skip + 3
		}
		return fmt.Sprintf("F2 0F %02X ...", b3), 5
	}
	if b == 0xF3 && pos+3 < uint32(len(code)) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		switch b3 {
		case 0x10:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("MOVSS XMM?, [%s]", modrm), skip + 3
		case 0x11:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("MOVSS [%s], XMM?", modrm), skip + 3
		case 0x2A:
			return "CVTSI2SS XMM?, E?", 5
		case 0x2D:
			return "CVTSS2SI E?, XMM?", 5
		}
		return fmt.Sprintf("F3 0F %02X ...", b3), 5
	}
	if b == 0x66 && pos+3 < uint32(len(code)) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		switch b3 {
		case 0x6F:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("MOVDQA XMM?, [%s]", modrm), skip + 3
		case 0x7F:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("MOVDQA [%s], XMM?", modrm), skip + 3
		case 0x7E:
			return "MOVD XMM?, E?", 5
		case 0xD7:
			return "PMOVMSKB E?, XMM?", 5
		case 0x74:
			modrm, skip := decodeModRM(code, pos+3)
			return fmt.Sprintf("PCMPEQB XMM?, [%s]", modrm), skip + 3
		case 0x6E:
			return "MOVD XMM?, E?", 5
		case 0x57:
			return "XORPD XMM?, XMM?", 5
		}
		return fmt.Sprintf("66 0F %02X ...", b3), 5
	}

	// Two-byte opcodes
	if b == 0x0F && pos+1 < uint32(len(code)) {
		b2 := code[pos+1]
		if b2 >= 0x80 && b2 <= 0x8F && pos+6 <= uint32(len(code)) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+2 : pos+6]))
			names := map[byte]string{
				0x80: "JO", 0x81: "JNO", 0x82: "JB", 0x83: "JAE",
				0x84: "JE", 0x85: "JNE", 0x86: "JBE", 0x87: "JA",
				0x88: "JS", 0x89: "JNS", 0x8A: "JP", 0x8B: "JNP",
				0x8C: "JL", 0x8D: "JGE", 0x8E: "JLE", 0x8F: "JG",
			}
			name := names[b2]
			target := int32(pos) + 6 + rel
			return fmt.Sprintf("%s 0x%08X (rel %+d)", name, target, rel), 6
		}
		if b2 == 0x10 {
			modrm, skip := decodeModRM(code, pos+2)
			return fmt.Sprintf("MOVSS/MOVSD XMM?, [%s]", modrm), skip + 2
		}
		if b2 == 0x11 {
			modrm, skip := decodeModRM(code, pos+2)
			return fmt.Sprintf("MOVSS/MOVSD [%s], XMM?", modrm), skip + 2
		}
		return fmt.Sprintf("0F %02X ...", b2), 3
	}

	switch b {
	case 0x55:
		return "PUSH EBP", 1
	case 0x8B:
		if pos+6 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV EAX, [0x%08X]", addr), 6
		}
		if pos+2 <= uint32(len(code)) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			rm := modrm & 7
			if mod == 0 && rm == 5 && pos+6 <= uint32(len(code)) {
				disp := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
				return fmt.Sprintf("MOV %s, [0x%08X]", reg32(int(reg)), disp), 6
			}
			if mod == 3 {
				return fmt.Sprintf("MOV %s, %s", reg32(int(reg)), reg32(int(rm))), 2
			}
			if mod == 1 && pos+3 <= uint32(len(code)) {
				return fmt.Sprintf("MOV %s, [%s+%d]", reg32(int(reg)), reg32(int(rm)), int8(code[pos+2])), 3
			}
			if mod == 0 {
				if rm == 4 && pos+3 <= uint32(len(code)) {
					sib := code[pos+2]
					base := sib & 7
					return fmt.Sprintf("MOV %s, [%s]", reg32(int(reg)), reg32(int(base))), 3
				}
			}
		}
		return "MOV ...", 2
	case 0x89:
		if pos+6 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV [0x%08X], EAX", addr), 6
		}
		if pos+2 <= uint32(len(code)) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			rm := modrm & 7
			if mod == 0 && rm == 5 && pos+6 <= uint32(len(code)) {
				disp := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
				return fmt.Sprintf("MOV [0x%08X], %s", disp, reg32(int(reg))), 6
			}
			if mod == 3 {
				return fmt.Sprintf("MOV %s, %s", reg32(int(rm)), reg32(int(reg))), 2
			}
		}
		return "MOV [...]", 2
	case 0xC7:
		if pos+10 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			val := binary.LittleEndian.Uint32(code[pos+6 : pos+10])
			return fmt.Sprintf("MOV dword [0x%08X], 0x%08X", addr, val), 10
		}
		if pos+6 <= uint32(len(code)) && code[pos+1] == 0xC0 {
			val := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV EAX, 0x%08X", val), 6
		}
		return "MOV dword ptr, imm32", 6
	case 0x68:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("PUSH 0x%08X", val), 5
		}
		return "PUSH imm32", 5
	case 0xE8:
		if pos+5 <= uint32(len(code)) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+1 : pos+5]))
			target := int32(pos) + 5 + rel
			return fmt.Sprintf("CALL 0x%08X (rel %+d)", target, rel), 5
		}
		return "CALL", 5
	case 0xE9:
		if pos+5 <= uint32(len(code)) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+1 : pos+5]))
			target := int32(pos) + 5 + rel
			return fmt.Sprintf("JMP 0x%08X", target), 5
		}
		return "JMP", 5
	case 0x6A:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("PUSH %d", int8(code[pos+1])), 2
		}
		return "PUSH imm8", 2
	case 0xC3:
		return "RET", 1
	case 0xC2:
		if pos+3 <= uint32(len(code)) {
			n := binary.LittleEndian.Uint16(code[pos+1 : pos+3])
			return fmt.Sprintf("RET %d", n), 3
		}
		return "RET n", 3
	case 0x5D:
		return "POP EBP", 1
	case 0x33:
		if pos+2 <= uint32(len(code)) && code[pos+1] == 0xC0 {
			return "XOR EAX, EAX", 2
		}
		return "XOR", 2
	case 0x81:
		if pos+6 <= uint32(len(code)) {
			sub := code[pos+1]
			val := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			switch sub {
			case 0xF8:
				return fmt.Sprintf("CMP EAX, 0x%08X (%d)", val, int32(val)), 6
			case 0xC0:
				return fmt.Sprintf("XOR EAX, 0x%08X", val), 6
			case 0xE8:
				return fmt.Sprintf("SUB EAX, 0x%08X", val), 6
			case 0xC8:
				return fmt.Sprintf("AND EAX, 0x%08X", val), 6
			case 0xC1:
				return fmt.Sprintf("ADD EAX, 0x%08X", val), 6
			case 0xF9:
				return fmt.Sprintf("CMP ECX, 0x%08X", val), 6
			}
			return fmt.Sprintf("??? 0x%08X", val), 6
		}
		return "op imm32", 6
	case 0x83:
		if pos+3 <= uint32(len(code)) {
			sub := code[pos+1]
			val := int8(code[pos+2])
			switch sub {
			case 0xF8:
				return fmt.Sprintf("CMP EAX, %d", val), 3
			case 0xC0:
				return fmt.Sprintf("AND EAX, %d", val), 3
			case 0xE0:
				return fmt.Sprintf("AND EAX, 0x%02X", uint8(val)), 3
			case 0xE8:
				return fmt.Sprintf("SHR EAX, %d", uint8(val)), 3
			case 0xC1:
				return fmt.Sprintf("ADC EAX, %d", val), 3
			case 0xE9:
				return fmt.Sprintf("SUB ECX, %d", val), 3
			case 0xC8:
				return fmt.Sprintf("OR EAX, %d", val), 3
			}
			return fmt.Sprintf("op EAX, %d", val), 3
		}
		return "op imm8", 3
	case 0x74:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JE 0x%08X (rel %+d)", 0x00400000+pos+2+uint32(int8(code[pos+1])), int8(code[pos+1])), 2
		}
		return "JE", 2
	case 0x75:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JNE 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
		}
		return "JNE", 2
	case 0x85:
		if pos+2 <= uint32(len(code)) && code[pos+1] == 0xC0 {
			return "TEST EAX, EAX", 2
		}
		return "TEST", 2
	case 0x3B:
		if pos+6 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("CMP EAX, [0x%08X]", addr), 6
		}
		if pos+2 <= uint32(len(code)) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			rm := modrm & 7
			if mod == 3 {
				return fmt.Sprintf("CMP %s, %s", reg32(int(reg)), reg32(int(rm))), 2
			}
			if mod == 1 && pos+3 <= uint32(len(code)) {
				return fmt.Sprintf("CMP %s, [%s+%d]", reg32(int(reg)), reg32(int(rm)), int8(code[pos+2])), 3
			}
		}
		return "CMP", 2
	case 0x39:
		return "CMP", 2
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
		if pos+2 <= uint32(len(code)) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			rm := modrm & 7
			if mod == 3 {
				return fmt.Sprintf("ADD %s, %s", reg32(int(reg)), reg32(int(rm))), 2
			}
		}
		return "ADD", 2
	case 0x2B:
		if pos+2 <= uint32(len(code)) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			rm := modrm & 7
			if mod == 3 {
				return fmt.Sprintf("SUB %s, %s", reg32(int(reg)), reg32(int(rm))), 2
			}
		}
		return "SUB", 2
	case 0x8D:
		if pos+2 <= uint32(len(code)) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			if mod == 0 {
				rm := modrm & 7
				if rm == 5 && pos+6 <= uint32(len(code)) {
					disp := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
					return fmt.Sprintf("LEA %s, [0x%08X]", reg32(int(reg)), disp), 6
				}
			}
			if mod == 1 && pos+3 <= uint32(len(code)) {
				rm := modrm & 7
				return fmt.Sprintf("LEA %s, [%s+%d]", reg32(int(reg)), reg32(int(rm)), int8(code[pos+2])), 3
			}
		}
		return "LEA", 2
	case 0xFF:
		if pos+2 <= uint32(len(code)) {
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
		if pos+3 <= uint32(len(code)) {
			modrm := code[pos+1]
			reg := (modrm >> 3) & 7
			return fmt.Sprintf("IMUL %s, %s, 0x%02X", reg32(int(reg)), reg32(int(reg)), code[pos+2]), 3
		}
		return "IMUL", 3
	case 0xC1:
		if pos+3 <= uint32(len(code)) {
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
			case 0xE9:
				return fmt.Sprintf("SHR ECX, %d", n), 3
			case 0xC0:
				return fmt.Sprintf("ROL EAX, %d", n), 3
			}
			return fmt.Sprintf("SHx, %d", n), 3
		}
		return "SHL/SHR", 3
	case 0x90:
		return "NOP", 1
	case 0xCC:
		return "INT3", 1
	case 0xA1:
		if pos+5 <= uint32(len(code)) {
			addr := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EAX, [0x%08X]", addr), 5
		}
		return "MOV EAX, [imm32]", 5
	case 0xA3:
		if pos+5 <= uint32(len(code)) {
			addr := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV [0x%08X], EAX", addr), 5
		}
		return "MOV [imm32], EAX", 5
	case 0x7C:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JL 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
		}
		return "JL", 2
	case 0x7D:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JGE 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
		}
		return "JGE", 2
	case 0x7E:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JLE 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
		}
		return "JLE", 2
	case 0x7F:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JG 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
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
		if pos+3 <= uint32(len(code)) {
			return fmt.Sprintf("CMP/ADD byte, 0x%02X", code[pos+2]), 3
		}
		return "CMP/ADD byte", 3
	case 0x84:
		return "TEST byte", 2
	case 0x72:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JB 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
		}
		return "JB", 2
	case 0x73:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JAE 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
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
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("AND AL, 0x%02X", code[pos+1]), 2
		}
		return "AND AL, imm8", 2
	case 0x3C:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("CMP AL, 0x%02X", code[pos+1]), 2
		}
		return "CMP AL, imm8", 2
	case 0xB0:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("MOV AL, 0x%02X", code[pos+1]), 2
		}
		return "MOV AL, imm8", 2
	case 0xB8:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EAX, 0x%08X", val), 5
		}
		return "MOV EAX, imm32", 5
	case 0xB9:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV ECX, 0x%08X", val), 5
		}
		return "MOV ECX, imm32", 5
	case 0xBA:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EDX, 0x%08X", val), 5
		}
		return "MOV EDX, imm32", 5
	case 0xBB:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EBX, 0x%08X", val), 5
		}
		return "MOV EBX, imm32", 5
	case 0xBE:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV ESI, 0x%08X", val), 5
		}
		return "MOV ESI, imm32", 5
	case 0xBF:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EDI, 0x%08X", val), 5
		}
		return "MOV EDI, imm32", 5
	case 0x8C:
		return "MOV from seg", 2
	case 0x9C:
		return "PUSHFD", 1
	case 0x9D:
		return "POPFD", 1
	case 0x9E:
		return "SAHF", 1
	case 0x0F:
		return "0F ??", 1
	case 0x00:
		return "ADD byte", 2
	case 0x01:
		return "ADD", 2
	case 0x29:
		return "SUB", 2
	case 0x31:
		if pos+2 <= uint32(len(code)) && code[pos+1] == 0xC0 {
			return "XOR EAX, EAX", 2
		}
		return "XOR", 2
	case 0xDB:
		if pos+2 <= uint32(len(code)) && code[pos+1] == 0xE3 {
			return "FINIT", 2
		}
		if pos+2 <= uint32(len(code)) && code[pos+1] == 0xE0 {
			return "FNSTSW AX", 2
		}
		return "FPU op", 2
	case 0xD9:
		if pos+2 <= uint32(len(code)) && code[pos+1] == 0xE8 {
			return "FLD1", 2
		}
		return "FPU op", 2
	case 0xDD:
		return "FPU op", 2
	case 0xD8:
		return "FPU op", 2
	case 0xDE:
		return "FPU op", 2
	case 0xC8:
		if pos+4 <= uint32(len(code)) {
			n := binary.LittleEndian.Uint16(code[pos+1 : pos+3])
			m := code[pos+3]
			return fmt.Sprintf("ENTER 0x%04X, 0x%02X", n, m), 4
		}
		return "ENTER", 4
	default:
		return fmt.Sprintf("0x%02X ??", b), 1
	}
}

func decodeModRM(code []byte, pos uint32) (string, uint32) {
	if pos >= uint32(len(code)) {
		return "?", 1
	}
	modrm := code[pos]
	mod := (modrm >> 6) & 3
	rm := modrm & 7

	if mod == 0 && rm == 5 {
		// [disp32]
		if pos+4 <= uint32(len(code)) {
			disp := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("0x%08X", disp), 5
		}
		return "disp32", 5
	}
	if mod == 1 {
		// [reg + disp8]
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("%s+%d", reg32(int(rm)), int8(code[pos+1])), 2
		}
		return "reg+disp8", 2
	}
	if mod == 2 {
		// [reg + disp32]
		if pos+5 <= uint32(len(code)) {
			disp := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("%s+0x%08X", reg32(int(rm)), disp), 5
		}
		return "reg+disp32", 5
	}
	if mod == 0 {
		// [reg]
		if rm == 4 {
			// SIB
			if pos+1 <= uint32(len(code)) {
				sib := code[pos+1]
				base := sib & 7
				return reg32(int(base)), 2
			}
			return "sib", 2
		}
		return reg32(int(rm)), 1
	}
	return reg32(int(rm)), 1
}

var regNames = []string{"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"}

func reg32(r int) string {
	if r < 8 {
		return regNames[r]
	}
	return "?"
}

// Find all strings that look like function boundaries
func findFuncBoundaries(code []byte) {
	// Look for pattern: PUSH EBP; MOV EBP, ESP
	// This marks function entry points
	for i := 0; i+3 <= len(code); i++ {
		if code[i] == 0x55 && code[i+1] == 0x8B && code[i+2] == 0xEC {
			// Check if there's a RET nearby (within reasonable function size)
			found := false
			for j := i + 3; j < i+500 && j+1 <= len(code); j++ {
				if code[j] == 0xC3 || code[j] == 0xC2 {
					found = true
					break
				}
			}
			if found {
				_ = 0x00400000 + uint32(i)
				// Too many results, skip
			}
		}
	}
}

// Simple string search in image
func findString(image []byte, s string) []uint32 {
	var results []uint32
	pattern := []byte(s)
	for i := 0; i+len(pattern) <= len(image); i++ {
		if strings.EqualFold(string(image[i:i+len(pattern)]), s) {
			results = append(results, 0x00400000+uint32(i))
		}
	}
	return results
}
