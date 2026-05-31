package main

import (
	"bytes"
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
		fmt.Println("Usage: dy2_code_finder <pid>")
		return
	}

	fmt.Printf("=== .DY2 Loading Code Finder ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// 1. Find references to the file paths in IMAGE (code) regions
	// These would be string constants or data references
	fmt.Println("Searching for .DY2 path references in IMAGE regions...")
	searchIMAGE(handle, "DriverRTA")

	// 2. Look for xrefs to the file path pointers in PRIVATE region
	// The file paths at 0x04f3e45e etc. might be referenced by code
	fmt.Println("\nSearching for pointers to file path addresses...")
	findPointersTo(handle, 0x04f3e45e, "DETAIL.DY2 path")
	findPointersTo(handle, 0x04f3e79e, "MIN.DY2 path")
	findPointersTo(handle, 0x04f3eade, "5MIN.DY2 path")
	findPointersTo(handle, 0x04f3ee1e, "DAY.DY2 path")

	// 3. Look for functions that reference the 0x04f3xxxx region
	fmt.Println("\nSearching for code referencing the file path region (0x04f3xxxx)...")
	searchRegionRefs(handle, 0x04f30000)
}

func searchIMAGE(handle uintptr, pattern string) {
	var mbi MEMORY_BASIC_INFORMATION
	var addr uintptr
	count := 0

	for addr = 0x1000; addr < 0x80000000; {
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
			if mbi.Protect&0xE0 != 0 || mbi.Protect == 0x02 || mbi.Protect == 0x04 {
				size := int(mbi.RegionSize)
				if size > 0x100000 {
					size = 0x100000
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
					idx := bytes.Index(buf, []byte(pattern))
					if idx >= 0 {
						// Check if this is a string (not just a substring in a DLL name)
						va := mbi.BaseAddress + uintptr(idx)
						// Get context
						ctxStart := idx - 20
						if ctxStart < 0 {
							ctxStart = 0
						}
						ctxEnd := idx + len(pattern) + 30
						if ctxEnd > len(buf) {
							ctxEnd = len(buf)
						}
						ctx := buf[ctxStart:ctxEnd]
						asciiCtx := ""
						for _, b := range ctx {
							if b >= 0x20 && b < 0x7F {
								asciiCtx += string(rune(b))
							} else {
								asciiCtx += "."
							}
						}

						// Check if this is in a DLL (skip system DLLs)
						moduleName := getModuleName(handle, mbi.AllocationBase)
						if !isSystemDLL(moduleName) {
							count++
							fmt.Printf("  Found at VA 0x%08x (module base 0x%08x): %s\n",
								va, mbi.AllocationBase, moduleName)
							fmt.Printf("    Context: %s\n", asciiCtx)

							// Check if near this string there are code references
							// Look for PUSH/LEA/MOV instructions that reference nearby addresses
							if idx > 5 {
								before := buf[idx-5 : idx]
								fmt.Printf("    Bytes before: %s\n", hexBytes(before))
							}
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

	if count == 0 {
		fmt.Println("  No non-system references found")
	}
}

func findPointersTo(handle uintptr, targetVA uint32, label string) {
	// Search IMAGE regions for code that references this address
	// x86 instructions: PUSH addr (68 xx xx xx xx), LEA reg,[addr], MOV reg,addr
	var mbi MEMORY_BASIC_INFORMATION
	var addr uintptr

	for addr = 0x00400000; addr < 0x01000000; {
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
			if mbi.Protect&0xE0 != 0 || mbi.Protect == 0x02 || mbi.Protect == 0x04 {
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
					// Search for the target VA as a 4-byte little-endian value
					targetBytes := make([]byte, 4)
					binary.LittleEndian.PutUint32(targetBytes, targetVA)

					idx := 0
					for {
						pos := bytes.Index(buf[idx:], targetBytes)
						if pos < 0 {
							break
						}
						absPos := idx + pos
						va := mbi.BaseAddress + uintptr(absPos)

						// Check surrounding bytes for x86 instructions
						start := absPos - 5
						if start < 0 {
							start = 0
						}
						end := absPos + 8
						if end > int(read) {
							end = int(read)
						}
						surrounding := buf[start:end]

						// Check for common x86 patterns:
						// 68 xx xx xx xx = PUSH imm32
						// 8D xx xx xx xx xx = LEA
						// C7 05 xx xx xx xx xx xx xx xx = MOV [addr], imm32
						// BF xx xx xx xx = MOV EDI, imm32
						// BE xx xx xx xx = MOV ESI, imm32
						// B9 xx xx xx xx = MOV ECX, imm32
						// BB xx xx xx xx = MOV EBX, imm32

						fmt.Printf("  Found pointer to 0x%08x (%s) at VA 0x%08x\n",
							targetVA, label, va)
						fmt.Printf("    Surrounding: %s\n", hexBytes(surrounding))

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
}

func searchRegionRefs(handle uintptr, regionBase uint32) {
	// Search the isky.exe IMAGE region for references to the PRIVATE region
	// These would be data pointers in the .data or .rdata sections

	var mbi MEMORY_BASIC_INFORMATION
	addr := uintptr(0x00400000)

	found := 0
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
			if mbi.Protect&0xE0 != 0 || mbi.Protect == 0x02 || mbi.Protect == 0x04 || mbi.Protect == 0x040 {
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
					// Scan for 4-byte values in the 0x04f30000-0x04f40000 range
					for i := 0; i+4 <= int(read); i += 4 {
						val := binary.LittleEndian.Uint32(buf[i : i+4])
						if val >= regionBase && val < regionBase+0x20000 {
							// Found a reference!
							va := mbi.BaseAddress + uintptr(i)
							sectionType := guessSection(va, mbi.BaseAddress)

							fmt.Printf("  Ref to 0x%08x at VA 0x%08x (section: %s)\n", val, va, sectionType)
							found++
							if found > 50 {
								fmt.Println("  (limiting to 50 results)")
								return
							}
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
		fmt.Println("  No references found in isky.exe IMAGE")
	}
}

func guessSection(va, base uintptr) string {
	// Rough heuristic based on RVA
	rva := uint32(va - base)
	switch {
	case rva < 0x1000:
		return "MZ/PE header"
	case rva < 0x10000:
		return ".text (code)"
	case rva < 0x50000:
		return ".rdata/.data"
	case rva < 0xA0000:
		return ".data/.rsrc"
	default:
		return "late section"
	}
}

func getModuleName(handle uintptr, base uintptr) string {
	// Try to read PE header to get module name
	buf := make([]byte, 260)
	// Read from the base address - try to get the DOS header
	var read uintptr
	ret, _, _ := procReadProcess.Call(
		handle, base,
		uintptr(unsafe.Pointer(&buf[0])),
		64,
		uintptr(unsafe.Pointer(&read)),
	)
	if ret == 0 {
		return "<unknown>"
	}

	// Check for MZ header
	if buf[0] != 'M' || buf[1] != 'Z' {
		return "<no MZ>"
	}

	// For now, just return the base address
	return fmt.Sprintf("0x%08x", uint32(base))
}

func isSystemDLL(name string) bool {
	// Skip known system DLLs
	systemPrefixes := []string{
		"C:\\Windows",
		"kernel32",
		"ntdll",
		"user32",
		"gdi32",
		"advapi32",
		"msvcrt",
		"ole32",
		"oleaut32",
		"shell32",
		"ws2_32",
		"wsock32",
		"crypt32",
		"shlwapi",
		"comdlg32",
		"rpcrt4",
		"setupapi",
		"winmm",
		"imm32",
		"lpk",
		"usp10",
	}
	nameLower := name
	for _, prefix := range systemPrefixes {
		if bytes.Contains([]byte(nameLower), []byte(prefix)) {
			return true
		}
	}
	return false
}

func hexBytes(b []byte) string {
	s := ""
	for _, v := range b {
		s += fmt.Sprintf("%02x ", v)
	}
	return s
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
