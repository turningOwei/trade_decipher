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

	// Strategy: Find ALL direct memory references to 0x04F3xxxx-0x04F6xxxx
	// These are where the program reads/writes the .DY2 data structures
	// Then trace the code around each reference to understand the data flow

	fmt.Println("=== 所有 0x04Fxxxxx 直接引用 ===")
	count := 0
	for i := 0; i+6 <= len(image); i++ {
		// Pattern: 8B 05 [addr32] = MOV reg, [addr]
		// or: 89 05 [addr32] = MOV [addr], reg
		// or: A1 [addr32] = MOV EAX, [addr]
		// or: A3 [addr32] = MOV [addr], EAX
		// or: C7 05 [addr32] [val32] = MOV [addr], imm32
		if (image[i] == 0x8B || image[i] == 0x89 || image[i] == 0xA1 || image[i] == 0xA3) &&
			i+6 <= len(image) && image[i+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(image[i+2 : i+6])
			if addr >= 0x04F30000 && addr <= 0x04F60000 {
				if count < 50 {
					va := 0x00400000 + uint32(i)
					opName := map[byte]string{0x8B: "MOV reg,[addr]", 0x89: "MOV [addr],reg",
						0xA1: "MOV EAX,[addr]", 0xA3: "MOV [addr],EAX"}[image[i]]
					fmt.Printf("  VA 0x%08X: %s -> [0x%08X]\n", va, opName, addr)
				}
				count++
			}
		}
		// C7 05 [addr32] [val32]
		if image[i] == 0xC7 && i+10 <= len(image) && image[i+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(image[i+2 : i+6])
			if addr >= 0x04F30000 && addr <= 0x04F60000 {
				if count < 50 {
					va := 0x00400000 + uint32(i)
					val := binary.LittleEndian.Uint32(image[i+6 : i+10])
					fmt.Printf("  VA 0x%08X: MOV [0x%08X], 0x%08X\n", va, addr, val)
				}
				count++
			}
		}
		// SSE: F2 0F 11 [modrm+sib+disp32] = MOVSD [addr], XMMx
		// These are harder to detect, skip for now
	}
	fmt.Printf("  Total: %d direct references\n", count)

	// Now let's focus on the specific addresses that look like DATA pointers
	// 0x04F58F0F was referenced at VA 0x004462B6
	// 0x04F48F0F was referenced by file loading function
	// 0x04F3C5E8 was referenced for field data

	fmt.Println("\n=== 关键地址上下文 ===")

	// Address 0x04F58F0F
	findAndShowContext(image, 0x04F58F0F, "0x04F58F0F")
	// Address 0x04F48F0F
	findAndShowContext(image, 0x04F48F0F, "0x04F48F0F")
	// Address 0x04F3C5E8
	findAndShowContext(image, 0x04F3C5E8, "0x04F3C5E8")

	// Also: search for references to 0x00C9xxxx which are likely global variables
	// that hold pointers to the actual data buffers
	fmt.Println("\n=== 引用 0x00C9xxxx (全局数据变量) ===")
	c9Count := 0
	for i := 0; i+6 <= len(image); i++ {
		if (image[i] == 0x8B || image[i] == 0x89 || image[i] == 0xA1 || image[i] == 0xA3) &&
			i+6 <= len(image) && image[i+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(image[i+2 : i+6])
			if addr >= 0x00C90000 && addr <= 0x00CB0000 {
				if c9Count < 30 {
					va := 0x00400000 + uint32(i)
					fmt.Printf("  VA 0x%08X: -> [0x%08X]\n", va, addr)
				}
				c9Count++
			}
		}
	}
	fmt.Printf("  Total: %d references\n", c9Count)
}

func findAndShowContext(image []byte, target uint32, label string) {
	for i := 0; i+6 <= len(image); i++ {
		if i+1 < len(image) && image[i+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(image[i+2 : i+6])
			if addr == target {
				va := 0x00400000 + uint32(i)
				fmt.Printf("\n  Found %s at VA 0x%08X (offset 0x%06X), opcode=0x%02X\n",
					label, va, i, image[i])

				// Show 80 bytes before
				start := i - 80
				if start < 0 {
					start = 0
				}
				// Simple disasm
				for j := start; j < i+20 && j < len(image); {
					op, skip := quickDisasm(image, uint32(j))
					marker := ""
					if uint32(j) == uint32(i) {
						marker = " <<< HERE"
					}
					fmt.Printf("    VA 0x%08X: %s%s\n", 0x00400000+uint32(j), op, marker)
					j += skip
				}
				// Only show first match
				return
			}
		}
	}
	fmt.Printf("  %s: NOT FOUND\n", label)
}

func quickDisasm(code []byte, pos uint32) (string, uint32) {
	if pos >= uint32(len(code)) {
		return "???", 1
	}
	b := code[pos]

	// SSE
	if b == 0xF2 && pos+3 < uint32(len(code)) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		modrm, skip := quickModRM(code, pos+3)
		switch b3 {
		case 0x10:
			return fmt.Sprintf("MOVSD XMM?, [%s]", modrm), skip + 3
		case 0x11:
			return fmt.Sprintf("MOVSD [%s], XMM?", modrm), skip + 3
		case 0x5E:
			return fmt.Sprintf("DIVSD XMM?, [%s]", modrm), skip + 3
		case 0x59:
			return fmt.Sprintf("MULSD XMM?, [%s]", modrm), skip + 3
		}
	}
	if b == 0xF3 && pos+3 < uint32(len(code)) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		modrm, skip := quickModRM(code, pos+3)
		switch b3 {
		case 0x10:
			return fmt.Sprintf("MOVSS XMM?, [%s]", modrm), skip + 3
		case 0x11:
			return fmt.Sprintf("MOVSS [%s], XMM?", modrm), skip + 3
		}
	}
	if b == 0x66 && pos+3 < uint32(len(code)) && code[pos+1] == 0x0F {
		b3 := code[pos+2]
		modrm, skip := quickModRM(code, pos+3)
		switch b3 {
		case 0x6F:
			return fmt.Sprintf("MOVDQA XMM?, [%s]", modrm), skip + 3
		case 0x7F:
			return fmt.Sprintf("MOVDQA [%s], XMM?", modrm), skip + 3
		case 0xD7:
			return "PMOVMSKB E?, XMM?", 5
		}
	}

	// 0F xx
	if b == 0x0F && pos+1 < uint32(len(code)) {
		b2 := code[pos+1]
		if b2 >= 0x80 && b2 <= 0x8F && pos+6 <= uint32(len(code)) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+2 : pos+6]))
			target := int32(pos) + 6 + rel
			names := []string{"JO", "JNO", "JB", "JAE", "JE", "JNE", "JBE", "JA",
				"JS", "JNS", "JP", "JNP", "JL", "JGE", "JLE", "JG"}
			return fmt.Sprintf("%s 0x%08X", names[b2-0x80], 0x00400000+uint32(target)), 6
		}
	}

	switch b {
	case 0x55:
		return "PUSH EBP", 1
	case 0x8B:
		if pos+6 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV reg, [0x%08X]", addr), 6
		}
		if pos+2 <= uint32(len(code)) {
			modrm := code[pos+1]
			mod := (modrm >> 6) & 3
			reg := (modrm >> 3) & 7
			rm := modrm & 7
			if mod == 0 && rm == 5 && pos+6 <= uint32(len(code)) {
				disp := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
				return fmt.Sprintf("MOV %s, [0x%08X]", r32(reg), disp), 6
			}
			if mod == 3 {
				return fmt.Sprintf("MOV %s, %s", r32(reg), r32(rm)), 2
			}
			if mod == 1 && pos+3 <= uint32(len(code)) {
				return fmt.Sprintf("MOV %s, [%s+%d]", r32(reg), r32(rm), int8(code[pos+2])), 3
			}
		}
		return "MOV", 2
	case 0x89:
		if pos+6 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("MOV [0x%08X], reg", addr), 6
		}
		return "MOV", 2
	case 0xC7:
		if pos+10 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			val := binary.LittleEndian.Uint32(code[pos+6 : pos+10])
			return fmt.Sprintf("MOV [0x%08X], 0x%08X", addr, val), 10
		}
		return "MOV", 6
	case 0xA1:
		if pos+5 <= uint32(len(code)) {
			addr := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EAX, [0x%08X]", addr), 5
		}
		return "MOV EAX", 5
	case 0xA3:
		if pos+5 <= uint32(len(code)) {
			addr := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV [0x%08X], EAX", addr), 5
		}
		return "MOV", 5
	case 0xE8:
		if pos+5 <= uint32(len(code)) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+1 : pos+5]))
			target := int32(pos) + 5 + rel
			return fmt.Sprintf("CALL 0x%08X", 0x00400000+uint32(target)), 5
		}
		return "CALL", 5
	case 0xE9:
		if pos+5 <= uint32(len(code)) {
			rel := int32(binary.LittleEndian.Uint32(code[pos+1 : pos+5]))
			target := int32(pos) + 5 + rel
			return fmt.Sprintf("JMP 0x%08X", 0x00400000+uint32(target)), 5
		}
		return "JMP", 5
	case 0x6A:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("PUSH %d", int8(code[pos+1])), 2
		}
		return "PUSH", 2
	case 0x68:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("PUSH 0x%08X", val), 5
		}
		return "PUSH", 5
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
			if sub == 0xF8 {
				return fmt.Sprintf("CMP EAX, 0x%08X (%d)", val, int32(val)), 6
			}
			if sub == 0xC0 {
				return fmt.Sprintf("XOR EAX, 0x%08X", val), 6
			}
		}
		return "op imm32", 6
	case 0x83:
		if pos+3 <= uint32(len(code)) {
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
			if sub == 0xE9 {
				return fmt.Sprintf("SUB ECX, %d", val), 3
			}
		}
		return "op imm8", 3
	case 0x74:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("JE 0x%08X", 0x00400000+pos+2+uint32(int8(code[pos+1]))), 2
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
			rm := modrm & 7
			if (modrm>>6)&3 == 3 {
				return fmt.Sprintf("ADD reg, %s", r32(rm)), 2
			}
		}
		return "ADD", 2
	case 0x2B:
		return "SUB", 2
	case 0x8D:
		if pos+6 <= uint32(len(code)) && code[pos+1] == 0x05 {
			addr := binary.LittleEndian.Uint32(code[pos+2 : pos+6])
			return fmt.Sprintf("LEA reg, [0x%08X]", addr), 6
		}
		return "LEA", 2
	case 0xFF:
		if pos+2 <= uint32(len(code)) {
			reg := (code[pos+1] >> 3) & 7
			if reg == 2 {
				return "CALL [?]", 2
			}
			if reg == 4 {
				return "JMP [?]", 2
			}
		}
		return "CALL/JMP", 2
	case 0x6B:
		if pos+3 <= uint32(len(code)) {
			return fmt.Sprintf("IMUL reg, reg, 0x%02X", code[pos+2]), 3
		}
		return "IMUL", 3
	case 0xC1:
		if pos+3 <= uint32(len(code)) {
			sub := code[pos+1]
			n := code[pos+2]
			if sub == 0xE0 {
				return fmt.Sprintf("SHL EAX, %d", n), 3
			}
			if sub == 0xE8 {
				return fmt.Sprintf("SHR EAX, %d", n), 3
			}
			if sub == 0xE9 {
				return fmt.Sprintf("SHR ECX, %d", n), 3
			}
			if sub == 0xF8 {
				return fmt.Sprintf("SAR EAX, %d", n), 3
			}
		}
		return "SHx", 3
	case 0x90:
		return "NOP", 1
	case 0xCC:
		return "INT3", 1
	case 0xB8:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EAX, 0x%08X", val), 5
		}
		return "MOV EAX", 5
	case 0xB9:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV ECX, 0x%08X", val), 5
		}
		return "MOV ECX", 5
	case 0xBA:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EDX, 0x%08X", val), 5
		}
		return "MOV EDX", 5
	case 0xBE:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV ESI, 0x%08X", val), 5
		}
		return "MOV ESI", 5
	case 0xBF:
		if pos+5 <= uint32(len(code)) {
			val := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("MOV EDI, 0x%08X", val), 5
		}
		return "MOV EDI", 5
	case 0x88:
		return "MOV byte", 2
	case 0x84:
		return "TEST byte", 2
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
	case 0x24:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("AND AL, 0x%02X", code[pos+1]), 2
		}
		return "AND AL", 2
	case 0x3C:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("CMP AL, 0x%02X", code[pos+1]), 2
		}
		return "CMP AL", 2
	case 0xB0:
		if pos+2 <= uint32(len(code)) {
			return fmt.Sprintf("MOV AL, 0x%02X", code[pos+1]), 2
		}
		return "MOV AL", 2
	case 0x40:
		return "INC EAX", 1
	case 0x48:
		return "DEC EAX", 1
	case 0x49:
		return "DEC ECX", 1
	case 0x41:
		return "INC ECX", 1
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
	case 0x9C:
		return "PUSHFD", 1
	case 0x9D:
		return "POPFD", 1
	case 0xDB:
		return "FPU op", 2
	case 0xD9:
		return "FPU op", 2
	case 0xDD:
		return "FPU op", 2
	case 0xC8:
		if pos+4 <= uint32(len(code)) {
			n := binary.LittleEndian.Uint16(code[pos+1 : pos+3])
			return fmt.Sprintf("ENTER %d, %d", n, code[pos+3]), 4
		}
		return "ENTER", 4
	default:
		return fmt.Sprintf("0x%02X", b), 1
	}
}

func quickModRM(code []byte, pos uint32) (string, uint32) {
	if pos >= uint32(len(code)) {
		return "?", 1
	}
	modrm := code[pos]
	mod := (modrm >> 6) & 3
	rm := modrm & 7
	if mod == 0 && rm == 5 {
		if pos+4 <= uint32(len(code)) {
			disp := binary.LittleEndian.Uint32(code[pos+1 : pos+5])
			return fmt.Sprintf("0x%08X", disp), 5
		}
		return "disp32", 5
	}
	if mod == 1 && pos+2 <= uint32(len(code)) {
		return fmt.Sprintf("%s+%d", r32(rm), int8(code[pos+1])), 2
	}
	if mod == 0 {
		if rm == 4 {
			if pos+1 <= uint32(len(code)) {
				sib := code[pos+1]
				return r32(int(sib & 7)), 2
			}
			return "sib", 2
		}
		return r32(rm), 1
	}
	return r32(rm), 1
}

func r32(r int) string {
	names := []string{"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"}
	if r < 8 {
		return names[r]
	}
	return "?"
}
