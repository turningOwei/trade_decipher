package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	modKernel32         = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess     = modKernel32.NewProc("OpenProcess")
	procCloseHandle     = modKernel32.NewProc("CloseHandle")
	procVirtualQuery    = modKernel32.NewProc("VirtualQueryEx")
	procReadProcessMemory = modKernel32.NewProc("ReadProcessMemory")
	procDebugActiveProcess = modKernel32.NewProc("DebugActiveProcess")
	procDebugActiveProcessStop = modKernel32.NewProc("DebugActiveProcessStop")
)

const (
	PROCESS_ALL_ACCESS      = 0x1F0FFF
	PROCESS_VM_READ         = 0x0010
	PROCESS_QUERY_INFORMATION = 0x0400
	MEM_COMMIT              = 0x1000
	PAGE_EXECUTE_READ       = 0x20
	PAGE_EXECUTE_READWRITE  = 0x40
	PAGE_READWRITE          = 0x04
	PAGE_READONLY           = 0x02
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
		fmt.Println("Usage: dynamic_tracer <pid>")
		fmt.Println("Dynamically traces encryption functions in a running process.")
		return
	}

	fmt.Printf("=== Dynamic Memory Tracer ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\nRun as Administrator.\n", err)
		return
	}
	defer procCloseHandle.Call(handle)
	fmt.Println("Process opened.")

	// Step 1: Find function name strings in memory to locate decrypted code
	fmt.Println("\n--- Step 1: Locating decrypted code regions ---")
	functionNames := []string{
		"code4setEncryptFileLow",
		"encrypt4encryptFileHook",
		"Authorization",
		"SendPrice",
		"WriteDetailThread",
		"OpenDataFile",
		"InitInstance",
		"DES part of SSLeay",
	}

	funcLocations := make(map[string]uintptr)
	for _, name := range functionNames {
		addr := findStringInProcess(handle, []byte(name))
		if addr != 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", name, addr)
			funcLocations[name] = addr
		} else {
			fmt.Printf("  '%s' NOT FOUND\n", name)
		}
	}

	// Step 2: Analyze memory around found functions
	fmt.Println("\n--- Step 2: Analyzing code near encryption functions ---")

	// Look at the code region near "code4setEncryptFileLow"
	if addr, ok := funcLocations["code4setEncryptFileLow"]; ok {
		fmt.Println("\n=== code4setEncryptFileLow region ===")
		dumpRegion(handle, addr, 4096, "encrypt_func")
	}

	if addr, ok := funcLocations["encrypt4encryptFileHook"]; ok {
		fmt.Println("\n=== encrypt4encryptFileHook region ===")
		dumpRegion(handle, addr, 4096, "encrypt_hook")
	}

	if addr, ok := funcLocations["Authorization"]; ok {
		fmt.Println("\n=== Authorization region ===")
		dumpRegion(handle, addr, 4096, "auth_func")
	}

	// Step 3: Look for DES key material
	fmt.Println("\n--- Step 3: Searching for DES key material ---")
	searchDesKeys(handle)

	// Step 4: Search for TCP-related data
	fmt.Println("\n--- Step 4: Searching for TCP connection data ---")
	searchTCPData(handle)

	// Step 5: Search for credential data
	fmt.Println("\n--- Step 5: Searching for credential data ---")
	searchCredentials(handle)

	// Step 6: Scan all executable memory for interesting patterns
	fmt.Println("\n--- Step 6: Scanning executable memory ---")
	scanExecutableMemory(handle)
}

func findStringInProcess(handle uintptr, target []byte) uintptr {
	var addr uintptr
	for addr = 0x100000; addr < 0x7FFFFFFF; {
		var mbi MEMORY_BASIC_INFORMATION
		ret, _, _ := procVirtualQuery.Call(
			uintptr(handle),
			addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 && mbi.RegionSize < 0x10000000 {
			// Only scan readable regions
			if mbi.Protect&0xE0 != 0 { // Has read permission
				// Read in chunks
				size := int(mbi.RegionSize)
				if size > 0x100000 {
					size = 0x100000
				}
				buf := make([]byte, size)
				if readMemory(handle, mbi.BaseAddress, buf) {
					idx := bytes.Index(buf, target)
					if idx >= 0 {
						return mbi.BaseAddress + uintptr(idx)
					}
				}
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}
	return 0
}

func dumpRegion(handle uintptr, baseAddr uintptr, size int, name string) {
	// Align to page boundary
	pageAddr := baseAddr & ^uintptr(0xFFF)
	buf := make([]byte, size)
	if !readMemory(handle, pageAddr, buf) {
		fmt.Println("  Failed to read memory")
		return
	}

	// Find xrefs to this string (look for references to this address)
	fmt.Printf("  Memory at 0x%x (%d bytes):\n", pageAddr, size)

	// Show disassembly-like view
	showCodeView(buf[:512], pageAddr)

	// Look for nearby strings
	showNearbyStrings(buf[:size], pageAddr)

	// Save to file
	filename := fmt.Sprintf("dump_%s.bin", name)
	os.WriteFile(filename, buf, 0644)
	fmt.Printf("  => Saved to %s\n", filename)
}

func showCodeView(data []byte, baseAddr uintptr) {
	fmt.Println("  --- Code view (first 512 bytes, x86 disassembly-like) ---")
	offset := 0
	for offset < len(data) && offset < 512 {
		// Simple x86 opcode display
		b := data[offset]
		var instr string
		opLen := 1

		switch b {
		case 0x55:
			instr = "push ebp"
		case 0x5D:
			instr = "pop ebp"
		case 0xC3:
			instr = "ret"
		case 0xC2:
			if offset+2 < len(data) {
				n := binary.LittleEndian.Uint16(data[offset+1:])
				instr = fmt.Sprintf("ret 0x%x", n)
				opLen = 3
			}
		case 0xE8:
			if offset+4 < len(data) {
				rel := int32(binary.LittleEndian.Uint32(data[offset+1:]))
				target := baseAddr + uintptr(offset) + 5 + uintptr(rel)
				instr = fmt.Sprintf("call 0x%x", target)
				opLen = 5
			}
		case 0xE9:
			if offset+4 < len(data) {
				rel := int32(binary.LittleEndian.Uint32(data[offset+1:]))
				target := baseAddr + uintptr(offset) + 5 + uintptr(rel)
				instr = fmt.Sprintf("jmp 0x%x", target)
				opLen = 5
			}
		case 0xEB:
			if offset+1 < len(data) {
				rel := int8(data[offset+1])
				target := baseAddr + uintptr(offset) + 2 + uintptr(rel)
				instr = fmt.Sprintf("jmp short 0x%x", target)
				opLen = 2
			}
		case 0x74:
			if offset+1 < len(data) {
				rel := int8(data[offset+1])
				target := baseAddr + uintptr(offset) + 2 + uintptr(rel)
				instr = fmt.Sprintf("je 0x%x", target)
				opLen = 2
			}
		case 0x75:
			if offset+1 < len(data) {
				rel := int8(data[offset+1])
				target := baseAddr + uintptr(offset) + 2 + uintptr(rel)
				instr = fmt.Sprintf("jne 0x%x", target)
				opLen = 2
			}
		case 0x7C:
			if offset+1 < len(data) {
				rel := int8(data[offset+1])
				target := baseAddr + uintptr(offset) + 2 + uintptr(rel)
				instr = fmt.Sprintf("jl 0x%x", target)
				opLen = 2
			}
		case 0x7F:
			if offset+1 < len(data) {
				rel := int8(data[offset+1])
				target := baseAddr + uintptr(offset) + 2 + uintptr(rel)
				instr = fmt.Sprintf("jg 0x%x", target)
				opLen = 2
			}
		case 0x89:
			instr = "mov [reg], reg"
			opLen = 1
		case 0x8B:
			instr = "mov reg, [reg]"
			opLen = 1
		case 0x31:
			instr = "xor reg, reg"
			opLen = 1
		case 0x50:
			instr = "push eax"
		case 0x51:
			instr = "push ecx"
		case 0x52:
			instr = "push edx"
		case 0x53:
			instr = "push ebx"
		case 0x56:
			instr = "push esi"
		case 0x57:
			instr = "push edi"
		case 0x58:
			instr = "pop eax"
		case 0x59:
			instr = "pop ecx"
		case 0x5A:
			instr = "pop edx"
		case 0x5B:
			instr = "pop ebx"
		case 0x5E:
			instr = "pop esi"
		case 0x5F:
			instr = "pop edi"
		case 0x68:
			if offset+4 < len(data) {
				val := binary.LittleEndian.Uint32(data[offset+1:])
				instr = fmt.Sprintf("push 0x%x", val)
				opLen = 5
			}
		case 0x6A:
			if offset+1 < len(data) {
				instr = fmt.Sprintf("push %d", int8(data[offset+1]))
				opLen = 2
			}
		case 0xB8:
			if offset+4 < len(data) {
				val := binary.LittleEndian.Uint32(data[offset+1:])
				instr = fmt.Sprintf("mov eax, 0x%x", val)
				opLen = 5
			}
		case 0xB9:
			if offset+4 < len(data) {
				val := binary.LittleEndian.Uint32(data[offset+1:])
				instr = fmt.Sprintf("mov ecx, 0x%x", val)
				opLen = 5
			}
		case 0xBA:
			if offset+4 < len(data) {
				val := binary.LittleEndian.Uint32(data[offset+1:])
				instr = fmt.Sprintf("mov edx, 0x%x", val)
				opLen = 5
			}
		case 0xFF, 0x85, 0x81, 0x83, 0x8D, 0xA1, 0xA3:
			// Common prefixes - just show hex
			if offset+4 < len(data) {
				instr = hex.EncodeToString(data[offset : offset+4])
				opLen = 4
			}
		default:
			if offset+2 < len(data) {
				instr = hex.EncodeToString(data[offset : offset+2])
				opLen = 2
			}
		}

		if instr != "" {
			fmt.Printf("    0x%08x: %-30s", baseAddr+uintptr(offset), instr)
			// Also show raw bytes
			if opLen <= 5 {
				fmt.Printf(" ; %s", hex.EncodeToString(data[offset:offset+opLen]))
			}
			fmt.Println()
		}
		offset += opLen
	}
}

func showNearbyStrings(data []byte, baseAddr uintptr) {
	fmt.Println("  --- Nearby strings ---")
	current := make([]byte, 0)
	startOff := 0
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c >= 0x20 && c < 0x7F {
			if len(current) == 0 {
				startOff = i
			}
			current = append(current, c)
		} else {
			if len(current) >= 4 {
				fmt.Printf("    0x%08x: %s\n", baseAddr+uintptr(startOff), string(current))
			}
			current = nil
		}
	}
	if len(current) >= 4 {
		fmt.Printf("    0x%08x: %s\n", baseAddr+uintptr(startOff), string(current))
	}
}

func searchDesKeys(handle uintptr) {
	// DES keys are 8 bytes (64 bits, with 8 parity bits)
	// Look for regions with high entropy that could be keys
	// Also search for DES S-box data

	fmt.Println("  Searching for DES S-box in memory...")
	// DES S-box S1 values
	desSBox := []byte{
		0x36, 0x39, 0x35, 0x37, 0x33, 0x38, 0x30, 0x31,
		0x34, 0x32, 0x3a, 0x3b, 0x3d, 0x3c, 0x3e, 0x3f,
	}

	addr := findBytesInProcess(handle, desSBox)
	if addr != 0 {
		fmt.Printf("  DES S-box found at 0x%x\n", addr)
	}

	// Search for "DES" string context
	fmt.Println("  Searching for DES-related strings...")
	desStrings := []string{
		"DES_cbc_encrypt",
		"DES_ecb_encrypt",
		"DES_set_key",
		"DES_key_schedule",
		"des_set_odd_parity",
		"DES_encrypt",
		"DES_decrypt",
		"des_key",
		"DESKEY",
	}

	for _, s := range desStrings {
		addr := findStringInProcess(handle, []byte(s))
		if addr != 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", s, addr)
		}
	}
}

func searchTCPData(handle uintptr) {
	// Search for IP address patterns
	fmt.Println("  Searching for server IP...")
	// The IP is a string, search for it
	addr := findStringInProcess(handle, []byte("101.245.71.27"))
	if addr != 0 {
		fmt.Printf("  Server IP '101.245.71.27' at 0x%x\n", addr)
	}

	// Search for socket handles
	fmt.Println("  Searching for socket-related data...")
	socketStrings := []string{
		"WSAStartup",
		"socket",
		"connect",
		"send",
		"recv",
		"closesocket",
		"WSASocket",
		"htonl",
		"htons",
		"inet_addr",
	}

	for _, s := range socketStrings {
		addr := findStringInProcess(handle, []byte(s))
		if addr != 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", s, addr)
		}
	}
}

func searchCredentials(handle uintptr) {
	fmt.Println("  Searching for credential data...")
	creds := []string{
		"snzp",
		"SAVEKEY",
		"SYSINFONEW2",
		"TEST_USER",
		"TEST_PASSWORD",
		"PASSWORD",
		"USERNAME",
	}

	for _, s := range creds {
		addr := findStringInProcess(handle, []byte(s))
		if addr != 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", s, addr)
			// Dump context
			buf := make([]byte, 256)
			if readMemory(handle, addr-32, buf) {
				start := 32
				end := 32 + len(s) + 40
				if end > len(buf) {
					end = len(buf)
				}
				fmt.Printf("    Context: %q\n", buf[start:end])
			}
		}
	}
}

func scanExecutableMemory(handle uintptr) {
	fmt.Println("  Scanning executable regions for crypto code...")
	// Look for memory regions that are executable (contain code)
	// and search for crypto-related patterns

	cryptoPatterns := []string{
		// Crypto API names
		"CryptAcquireContext",
		"CryptCreateHash",
		"CryptHashData",
		"CryptDeriveKey",
		"CryptEncrypt",
		"CryptDecrypt",
		// OpenSSL names
		"EVP_",
		"DES_",
		"des_",
		// Algorithm names
		"AES",
		"RC4",
		"MD5",
		"SHA1",
	}

	for _, pattern := range cryptoPatterns {
		addr := findStringInProcess(handle, []byte(pattern))
		if addr != 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", pattern, addr)
		}
	}

	// Search for common x86 crypto instruction patterns
	// DES key expansion typically involves byte permutations
	fmt.Println("  Looking for encryption loop patterns...")
	// S-box lookup pattern: movzx eax, byte [table + eax]
	sboxPattern := []byte{0x0F, 0xB6}
	findPatternInProcess(handle, sboxPattern, 10)
}

func findBytesInProcess(handle uintptr, target []byte) uintptr {
	var addr uintptr
	for addr = 0x100000; addr < 0x7FFFFFFF; {
		var mbi MEMORY_BASIC_INFORMATION
		ret, _, _ := procVirtualQuery.Call(
			uintptr(handle),
			addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 && mbi.RegionSize < 0x10000000 {
			if mbi.Protect&0xE0 != 0 {
				size := int(mbi.RegionSize)
				if size > 0x100000 {
					size = 0x100000
				}
				buf := make([]byte, size)
				if readMemory(handle, mbi.BaseAddress, buf) {
					idx := bytes.Index(buf, target)
					if idx >= 0 {
						return mbi.BaseAddress + uintptr(idx)
					}
				}
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}
	return 0
}

func findPatternInProcess(handle uintptr, pattern []byte, maxResults int) {
	count := 0
	var addr uintptr
	for addr = 0x100000; addr < 0x7FFFFFFF && count < maxResults; {
		var mbi MEMORY_BASIC_INFORMATION
		ret, _, _ := procVirtualQuery.Call(
			uintptr(handle),
			addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 && mbi.RegionSize < 0x10000000 {
			if mbi.Protect&0xE0 != 0 {
				size := int(mbi.RegionSize)
				if size > 0x100000 {
					size = 0x100000
				}
				buf := make([]byte, size)
				if readMemory(handle, mbi.BaseAddress, buf) {
					offset := 0
					for {
						idx := bytes.Index(buf[offset:], pattern)
						if idx == -1 {
							break
						}
						actualAddr := mbi.BaseAddress + uintptr(offset+idx)
						fmt.Printf("    Found at 0x%x\n", actualAddr)
						count++
						if count >= maxResults {
							return
						}
						offset += idx + 1
					}
				}
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}
}

func readMemory(handle uintptr, addr uintptr, buf []byte) bool {
	var read uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle,
		addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	return ret != 0 && read > 0
}
