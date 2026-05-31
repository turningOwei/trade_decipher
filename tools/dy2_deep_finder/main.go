package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	modKernel32     = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess = modKernel32.NewProc("OpenProcess")
	procCloseHandle = modKernel32.NewProc("CloseHandle")
	procReadProcess = modKernel32.NewProc("ReadProcessMemory")
	procVirtualQuery = modKernel32.NewProc("VirtualQueryEx")
)

const (
	PROCESS_ALL_ACCESS = 0x1F0FFF
	MEM_COMMIT         = 0x1000
	MEM_PRIVATE        = 0x20000
	MEM_IMAGE          = 0x1000000
)

type MEMORY_BASIC_INFORMATION struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

func main() {
	pid := uint32(0)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}
	if pid == 0 {
		fmt.Println("Usage: dy2_deep_finder <pid>")
		return
	}

	fmt.Printf("=== Deep .DY2 Loading Analysis ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// 1. Dump the 2 reference locations
	fmt.Println("=== Reference 1: VA 0x004fd128 -> 0x04f48f0f ===")
	dumpAt(handle, 0x004fd100, 128)

	fmt.Println("\n=== Reference 2: VA 0x005e7620 -> 0x04f48e0f ===")
	dumpAt(handle, 0x005e7600, 128)

	// 2. Dump the target addresses (what do they point to?)
	fmt.Println("\n=== Target 0x04f48f0f ===")
	dumpAt(handle, 0x04f48ee0, 128)

	fmt.Println("\n=== Target 0x04f48e0f ===")
	dumpAt(handle, 0x04f48de0, 128)

	// 3. Dump the file path region more thoroughly
	fmt.Println("\n=== Full file path region (0x04f3dc00 - 0x04f40000) ===")
	dumpAt(handle, 0x04f3dc00, 0x2400)

	// 4. Find functions that use the references
	// Look at code that references 0x004fd128 and 0x005e7620
	fmt.Println("\n=== Searching for code refs to 0x004fd128 ===")
	findCodeRefs(handle, 0x004fd128)

	fmt.Println("\n=== Searching for code refs to 0x005e7620 ===")
	findCodeRefs(handle, 0x005e7620)

	// 5. Also look at the PE's .data section for file-related pointers
	fmt.Println("\n=== Scanning isky.exe .data/.rdata for file-related strings ===")
	searchIMAGEForStrings(handle)
}

func dumpAt(handle uintptr, va uint32, size int) {
	buf := make([]byte, size)
	var read uintptr
	ret, _, _ := procReadProcess.Call(
		handle, uintptr(va),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	if ret == 0 || read == 0 {
		fmt.Printf("  Failed to read VA 0x%08x\n", va)
		return
	}

	buf = buf[:read]
	for i := 0; i < len(buf); i += 16 {
		end := i + 16
		if end > len(buf) {
			end = len(buf)
		}
		chunk := buf[i:end]
		hexStr := ""
		asciiStr := ""
		for _, b := range chunk {
			hexStr += fmt.Sprintf("%02x ", b)
			if b >= 0x20 && b < 0x7F {
				asciiStr += string(rune(b))
			} else {
				asciiStr += "."
			}
		}
		fmt.Printf("  0x%08x: %-48s %s\n", va+uint32(i), hexStr, asciiStr)

		// Also show as DWORDs for the first 64 bytes
		if i < 64 && end-i >= 4 {
			for j := 0; j+4 <= end-i; j += 4 {
				dw := binary.LittleEndian.Uint32(chunk[j : j+4])
				fmt.Printf("    [%02x] dword: 0x%08x (%d)\n", i+j, dw, dw)
			}
		}
	}
}

func findCodeRefs(handle uintptr, targetVA uint32) {
	// Search isky.exe IMAGE code for references to this address
	var mbi MEMORY_BASIC_INFORMATION
	addr := uintptr(0x00400000)
	found := 0

	targetBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(targetBytes, targetVA)

	for addr < 0x01000000 && found < 20 {
		ret, _, _ := procVirtualQuery.Call(
			handle, addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.RegionSize == 0 {
			addr += 0x1000
			continue
		}

		if mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE {
			if mbi.Protect&0xE0 != 0 || mbi.Protect == 0x02 || mbi.Protect == 0x04 || mbi.Protect == 0x20 || mbi.Protect == 0x40 {
				size := int(mbi.RegionSize)
				if size > 0x200000 {
					size = 0x200000
				}

				buf := make([]byte, size)
				var read uintptr
				ret2, _, _ := procReadProcess.Call(
					handle, mbi.BaseAddress,
					uintptr(unsafe.Pointer(&buf[0])),
					uintptr(len(buf)),
					uintptr(unsafe.Pointer(&read)),
				)

				if ret2 != 0 && read >= 4 {
					idx := 0
					for {
						pos := indexOf(buf[idx:], targetBytes)
						if pos < 0 {
							break
						}
						absPos := idx + pos
						va := mbi.BaseAddress + uintptr(absPos)

						// Disassemble surrounding bytes
						start := absPos - 10
						if start < 0 {
							start = 0
						}
						end := absPos + 10
						if end > int(read) {
							end = int(read)
						}
						surrounding := buf[start:end]

						// Try to decode x86 instructions
						asm := disasmNear(surrounding, absPos-start)
						fmt.Printf("  Found at VA 0x%08x (rva 0x%06x)\n", va, uint32(va)-0x00400000)
						fmt.Printf("    %s\n", asm)

						found++
						if found >= 20 {
							break
						}
						idx = absPos + 1
						if idx > int(read) {
							break
						}
					}
				}
			}
		}

		nextAddr := mbi.BaseAddress + mbi.RegionSize
		if nextAddr <= addr {
			addr += 0x1000
		} else {
			addr = nextAddr
		}
	}

	if found == 0 {
		fmt.Println("  No code references found")
	}
}

func indexOf(buf, pattern []byte) int {
	for i := 0; i+len(pattern) <= len(buf); i++ {
		if buf[i] == pattern[0] {
			match := true
			for j := 1; j < len(pattern); j++ {
				if buf[i+j] != pattern[j] {
					match = false
					break
				}
			}
			if match {
				return i
			}
		}
	}
	return -1
}

func disasmNear(buf []byte, targetOffset int) string {
	// Simple x86 disassembly for instructions around the target
	result := ""
	// Disassemble from start to target
	i := 0
	for i < len(buf) {
		opcode := buf[i]
		addr := i
		instr := ""

		switch opcode {
		case 0x68: // PUSH imm32
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("PUSH 0x%08x", val)
				i += 5
			}
		case 0x6A: // PUSH imm8
			if i+1 < len(buf) {
				instr = fmt.Sprintf("PUSH 0x%02x", buf[i+1])
				i += 2
			}
		case 0xE8: // CALL rel32
			if i+4 < len(buf) {
				rel := int32(binary.LittleEndian.Uint32(buf[i+1 : i+5]))
				target := 0x00400000 + uint32(addr) + 5 + uint32(rel)
				instr = fmt.Sprintf("CALL 0x%08x", target)
				i += 5
			}
		case 0xE9: // JMP rel32
			if i+4 < len(buf) {
				rel := int32(binary.LittleEndian.Uint32(buf[i+1 : i+5]))
				target := 0x00400000 + uint32(addr) + 5 + uint32(rel)
				instr = fmt.Sprintf("JMP 0x%08x", target)
				i += 5
			}
		case 0x8D: // LEA
			if i+4 < len(buf) && buf[i+1] >= 0x05 && buf[i+1] <= 0x3D {
				// LEA reg, [disp32]
				val := binary.LittleEndian.Uint32(buf[i+2 : i+6])
				reg := regFromModRM(buf[i+1])
				instr = fmt.Sprintf("LEA %s, [0x%08x]", reg, val)
				i += 6
			} else if i+1 < len(buf) {
				instr = fmt.Sprintf("LEA ... (%02x)", buf[i+1])
				i += 2
			}
		case 0x8B: // MOV reg, reg/mem
			if i+1 < len(buf) {
				instr = fmt.Sprintf("MOV ... (%02x %02x)", buf[i], buf[i+1])
				i += 2
			}
		case 0xA1: // MOV EAX, [disp32]
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV EAX, [0x%08x]", val)
				i += 5
			}
		case 0xA3: // MOV [disp32], EAX
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV [0x%08x], EAX", val)
				i += 5
			}
		case 0xB8: // MOV EAX, imm32
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV EAX, 0x%08x", val)
				i += 5
			}
		case 0xB9: // MOV ECX, imm32
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV ECX, 0x%08x", val)
				i += 5
			}
		case 0xBA: // MOV EDX, imm32
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV EDX, 0x%08x", val)
				i += 5
			}
		case 0xBB: // MOV EBX, imm32
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV EBX, 0x%08x", val)
				i += 5
			}
		case 0xBE: // MOV ESI, imm32
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV ESI, 0x%08x", val)
				i += 5
			}
		case 0xBF: // MOV EDI, imm32
			if i+4 < len(buf) {
				val := binary.LittleEndian.Uint32(buf[i+1 : i+5])
				instr = fmt.Sprintf("MOV EDI, 0x%08x", val)
				i += 5
			}
		case 0xC7: // MOV [mem], imm32
			if i+6 < len(buf) && buf[i+1] == 0x05 {
				addr2 := binary.LittleEndian.Uint32(buf[i+2 : i+6])
				val := binary.LittleEndian.Uint32(buf[i+6 : i+10])
				instr = fmt.Sprintf("MOV [0x%08x], 0x%08x", addr2, val)
				i += 10
			} else {
				instr = fmt.Sprintf("MOV ... (%02x %02x)", buf[i], buf[i+1])
				i += 2
			}
		case 0x50: // PUSH EAX
			instr = "PUSH EAX"
			i++
		case 0x51: // PUSH ECX
			instr = "PUSH ECX"
			i++
		case 0x52: // PUSH EDX
			instr = "PUSH EDX"
			i++
		case 0x53: // PUSH EBX
			instr = "PUSH EBX"
			i++
		case 0x55: // PUSH EBP
			instr = "PUSH EBP"
			i++
		case 0x56: // PUSH ESI
			instr = "PUSH ESI"
			i++
		case 0x57: // PUSH EDI
			instr = "PUSH EDI"
			i++
		case 0x58: // POP EAX
			instr = "POP EAX"
			i++
		case 0x59: // POP ECX
			instr = "POP ECX"
			i++
		case 0x5A: // POP EDX
			instr = "POP EDX"
			i++
		case 0x5B: // POP EBX
			instr = "POP EBX"
			i++
		case 0x5D: // POP EBP
			instr = "POP EBP"
			i++
		case 0x5E: // POP ESI
			instr = "POP ESI"
			i++
		case 0x5F: // POP EDI
			instr = "POP EDI"
			i++
		case 0xC3: // RET
			instr = "RET"
			i++
		case 0xC2: // RET imm16
			if i+2 < len(buf) {
				instr = fmt.Sprintf("RET 0x%04x", binary.LittleEndian.Uint16(buf[i+1:i+3]))
				i += 3
			}
		case 0xFF: // CALL/JMP modrm
			if i+1 < len(buf) {
				modrm := buf[i+1]
				if modrm&0x38 == 0x10 {
					instr = fmt.Sprintf("CALL [reg]")
				} else if modrm&0x38 == 0x20 {
					instr = fmt.Sprintf("JMP [reg]")
				} else {
					instr = fmt.Sprintf("FF %02x", modrm)
				}
				i += 2
			}
		default:
			if i+2 < len(buf) {
				instr = fmt.Sprintf("%02x %02x ...", buf[i], buf[i+1])
			} else {
				instr = fmt.Sprintf("%02x", buf[i])
			}
			i++
		}

		mark := ""
		if addr <= targetOffset && addr+4 >= targetOffset {
			mark = " <<<< HERE"
		}
		result += fmt.Sprintf("    0x%02x: %s%s\n", addr, instr, mark)
	}
	return result
}

func regFromModRM(b byte) string {
	reg := (b >> 3) & 0x07
	regs := []string{"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"}
	if int(reg) < len(regs) {
		return regs[reg]
	}
	return "?"
}

func searchIMAGEForStrings(handle uintptr) {
	// Search for common file I/O strings in isky.exe
	strings := []string{
		"CreateFile",
		"ReadFile",
		"SetFilePointer",
		"MapViewOfFile",
		"file",
		"FILE",
		"open",
		"read",
		".dat",
		".dy",
		"DATA",
		"Driver",
	}

	var mbi MEMORY_BASIC_INFORMATION
	addr := uintptr(0x00400000)

	for addr < 0x01000000 {
		ret, _, _ := procVirtualQuery.Call(
			handle, addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.RegionSize == 0 {
			addr += 0x1000
			continue
		}

		if mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE {
			size := int(mbi.RegionSize)
			if size > 0x200000 {
				size = 0x200000
			}

			buf := make([]byte, size)
			var read uintptr
			ret2, _, _ := procReadProcess.Call(
				handle, mbi.BaseAddress,
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(len(buf)),
				uintptr(unsafe.Pointer(&read)),
			)

			if ret2 != 0 && read > 0 {
				buf = buf[:read]
				for _, s := range strings {
					idx := 0
					for {
						pos := indexOf(buf[idx:], []byte(s))
						if pos < 0 {
							break
						}
						absPos := idx + pos
						// Check if it's a string (surrounded by printable chars)
						start := absPos - 5
						if start < 0 {
							start = 0
						}
						end := absPos + len(s) + 10
						if end > len(buf) {
							end = len(buf)
						}

						isString := true
						for j := start; j < end; j++ {
							if buf[j] == 0 {
								continue
							}
							if buf[j] < 0x20 || buf[j] > 0x7E {
								isString = false
								break
							}
						}

						if isString && len(s) >= 4 {
							va := mbi.BaseAddress + uintptr(absPos)
							rva := uint32(va) - 0x00400000
							fmt.Printf("  String %q at VA 0x%08x (RVA 0x%06x)\n", s, va, rva)
						}

						idx = absPos + 1
						if idx > len(buf) {
							break
						}
					}
				}
			}
		}

		nextAddr := mbi.BaseAddress + mbi.RegionSize
		if nextAddr <= addr {
			addr += 0x1000
		} else {
			addr = nextAddr
		}
	}
}
