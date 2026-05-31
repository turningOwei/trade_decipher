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
	procReadProcessMemory = modKernel32.NewProc("ReadProcessMemory")
	procVirtualQuery    = modKernel32.NewProc("VirtualQueryEx")
)

const (
	PROCESS_ALL_ACCESS = 0x1F0FFF
	MEM_COMMIT         = 0x1000
	MEM_IMAGE          = 0x1000000
	MEM_PRIVATE        = 0x20000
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
		fmt.Println("Usage: mem_scanner <pid>")
		return
	}

	fmt.Printf("=== isky.exe Memory Scanner ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// Quick test: read the first 4 bytes of isky.exe (should be MZ)
	// First, enumerate modules to find the actual base
	fmt.Println("  [Test] Enumerating modules to find isky.exe base...")

	// Use K32EnumProcessModulesEx
	procEnum := modKernel32.NewProc("K32EnumProcessModulesEx")
	procGetModName := modKernel32.NewProc("K32GetModuleFileNameExW")

	hModules := make([]uintptr, 256)
	var needed uint32
	ret, _, _ := procEnum.Call(
		handle,
		uintptr(unsafe.Pointer(&hModules[0])),
		uintptr(len(hModules)*8),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(0x03),
	)
	if ret != 0 {
		fmt.Printf("  [Test] Found %d modules\n", needed/8)
		// Get the first module (should be isky.exe)
		hMod := hModules[0]
		nameBuf := make([]uint16, 512)
		ret2, _, _ := procGetModName.Call(
			handle, hMod,
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(len(nameBuf)),
		)
		if ret2 != 0 {
			name := syscall.UTF16ToString(nameBuf[:ret2])
			fmt.Printf("  [Test] Module[0]: 0x%08x %s\n", hMod, name)

			// Now try to read from this address
			testData := readMem(handle, hMod, 4)
			if testData != nil {
				fmt.Printf("  [Test] Read from 0x%08x: %s\n", hMod, hex.EncodeToString(testData))
			} else {
				fmt.Printf("  [Test] Still failed to read from 0x%08x\n", hMod)
			}
		}
	} else {
		fmt.Println("  [Test] EnumModules failed")
	}

	// Step 1: Find the image base and read the unpacked code
	fmt.Println("--- Step 1: Scanning isky.exe IMAGE region for crypto code ---")

	// isky.exe base is 0x00400000 (standard PE base for 32-bit)
	iskyBase := uintptr(0x00400000)

	// Read the function prologue at known addresses
	// code4setEncryptFileLow was at RVA 0x69aad0 (file offset)
	// In memory: 0x00400000 + 0x69aad0 = 0x00a9aad0

	funcOffsets := []uint32{
		0x69aad0, // code4setEncryptFileLow
		0x69aa18, // encrypt4encryptFileHook
		0x644858, // Connect
		0x69e6f8, // Socket
		0x610351, // SendPrice
		0x60b9d5, // Authorization
	}

	for _, off := range funcOffsets {
		addr := iskyBase + uintptr(off)
		code := readMem(handle, addr, 64)
		if code != nil {
			fmt.Printf("  [0x%08x] (RVA 0x%x): %s\n", addr, off, hex.EncodeToString(code[:min(32, len(code))]))
		}
	}

	// Step 2: Search for the string "code4setEncryptFileLow" in memory
	fmt.Println("\n--- Step 2: Locating function strings in memory ---")

	iskyStrings := []string{
		"code4setEncryptFileLow",
		"encrypt4encryptFileHook",
		"DES part of SSLeay",
		"SAVEKEY",
		"snzp",
		"GEDEBDDEJDGDCECEAAPL",
		"101.245.71.27",
	}

	for _, s := range iskyStrings {
		addr := findStringInProcess(handle, []byte(s))
		if addr != 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", s, addr)
			// Dump context
			ctx := readMem(handle, addr-32, 128)
			if ctx != nil {
				start := 32
				fmt.Printf("    Context: %q\n", ctx[start:])
			}
		} else {
			fmt.Printf("  NOT FOUND: '%s'\n", s)
		}
	}

	// Step 3: Search for DES key material (8-byte patterns that look like keys)
	fmt.Println("\n--- Step 3: Searching for DES-related data ---")

	// Search for common DES test keys or derived key patterns
	desKeyPatterns := [][]byte{
		[]byte("DES_cbc"),
		[]byte("DES_ecb"),
		[]byte("DES_set_key"),
		[]byte("des_set_key"),
		[]byte("DES_key"),
		[]byte("key_sched"),
	}

	for _, pattern := range desKeyPatterns {
		addr := findBytesInProcess(handle, pattern)
		if addr != 0 {
			fmt.Printf("  Found DES pattern '%s' at 0x%x\n", pattern, addr)
		}
	}

	// Step 4: Search for AES S-box in memory (to identify crypto implementation)
	fmt.Println("\n--- Step 4: AES S-box search ---")
	aesSBox := []byte{0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5}
	addr := findBytesInProcess(handle, aesSBox)
	if addr != 0 {
		fmt.Printf("  AES S-box found at 0x%x\n", addr)
	}

	// Step 5: Scan all PRIVATE memory regions for key-like data
	fmt.Println("\n--- Step 5: Scanning PRIVATE memory for key material ---")

	var mbi MEMORY_BASIC_INFORMATION
	for addr := 0; addr < 0x7FFFFFFF; {
		ret, _, _ := procVirtualQuery.Call(
			uintptr(handle),
			uintptr(addr),
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.RegionSize > 0 {
			// Only scan regions >= 0x10000 (skip small allocations)
			if mbi.RegionSize >= 0x10000 && mbi.RegionSize < 0x1000000 {
				// Check if region is readable
				if mbi.Protect == 0x04 || mbi.Protect == 0x02 { // READWRITE or READONLY
					buf := make([]byte, mbi.RegionSize)
					if mbi.RegionSize > 0x100000 {
						buf = buf[:0x100000]
					}
					var read uintptr
					ret2, _, _ := procReadProcessMemory.Call(
						uintptr(handle),
						mbi.BaseAddress,
						uintptr(unsafe.Pointer(&buf[0])),
						uintptr(len(buf)),
						uintptr(unsafe.Pointer(&read)),
					)
					if ret2 != 0 && read > 0 {
						// Search for high-entropy 8-byte blocks (potential DES keys)
						findKeyCandidates(buf[:read], mbi.BaseAddress)
					}
				}
			}
		}

		addr = int(mbi.BaseAddress + mbi.RegionSize)
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}

	// Step 6: Look for socket handles in the process
	fmt.Println("\n--- Step 6: Searching for socket-related strings ---")

	socketStrings := []string{
		"WSAStartup",
		"closesocket",
		"WSASocket",
		"connect",
		"WSAConnect",
		"inet_addr",
		"htons",
	}

	for _, s := range socketStrings {
		addr := findStringInProcess(handle, []byte(s))
		if addr != 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", s, addr)
		}
	}

	// Step 7: Read the region around "SAVEKEY" string to find key derivation
	fmt.Println("\n--- Step 7: SAVEKEY context dump ---")
	savekeyAddr := findStringInProcess(handle, []byte("SAVEKEY"))
	if savekeyAddr != 0 {
		fmt.Printf("  SAVEKEY at 0x%x\n", savekeyAddr)

		// Read a large region around it
		ctxStart := savekeyAddr - 0x1000
		if ctxStart < 0 {
			ctxStart = 0
		}
		ctx := readMem(handle, ctxStart, 0x4000)
		if ctx != nil {
			// Look for nearby strings
			fmt.Println("  Nearby strings in SAVEKEY region:")
			extractStrings(ctx, ctxStart)

			// Save to file for analysis
			os.WriteFile("f:/code/trade_decipher/data/savekey_region.bin", ctx, 0644)
			fmt.Printf("  => Saved to savekey_region.bin\n")
		}
	}

	// Step 8: Read the region around "code4setEncryptFileLow" for crypto analysis
	fmt.Println("\n--- Step 8: Crypto function code dump ---")
	codeAddr := findStringInProcess(handle, []byte("code4setEncryptFileLow"))
	if codeAddr != 0 {
		fmt.Printf("  code4setEncryptFileLow string at 0x%x\n", codeAddr)

		// Read the executable code region
		codeRegion := readMem(handle, iskyBase+uintptr(0x69aad0), 0x2000)
		if codeRegion != nil {
			// Disassemble-like view
			fmt.Println("  First 256 bytes of code:")
			showCode(codeRegion[:256], iskyBase+uintptr(0x69aad0))

			os.WriteFile("f:/code/trade_decipher/data/crypto_func.bin", codeRegion, 0644)
			fmt.Printf("  => Saved to crypto_func.bin\n")
		}
	}

	fmt.Println("\n=== Done ===")
}

func readMem(handle uintptr, addr uintptr, size int) []byte {
	buf := make([]byte, size)
	var read uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle, addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	if ret != 0 && read > 0 {
		return buf[:read]
	}
	return nil
}

func findStringInProcess(handle uintptr, target []byte) uintptr {
	var addr uintptr
	for addr = 0x100000; addr < 0x7FFFFFFF; {
		var mbi MEMORY_BASIC_INFORMATION
		ret, _, _ := procVirtualQuery.Call(
			uintptr(handle), addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 {
			if mbi.Protect&0xE0 != 0 { // Readable
				size := int(mbi.RegionSize)
				if size > 0x100000 {
					size = 0x100000
				}
				data := readMem(handle, mbi.BaseAddress, size)
				if data != nil {
					if idx := bytes.Index(data, target); idx >= 0 {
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

func findBytesInProcess(handle uintptr, target []byte) uintptr {
	var addr uintptr
	for addr = 0x100000; addr < 0x7FFFFFFF; {
		var mbi MEMORY_BASIC_INFORMATION
		ret, _, _ := procVirtualQuery.Call(
			uintptr(handle), addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 {
			if mbi.Protect&0xE0 != 0 {
				size := int(mbi.RegionSize)
				if size > 0x100000 {
					size = 0x100000
				}
				data := readMem(handle, mbi.BaseAddress, size)
				if data != nil {
					if idx := bytes.Index(data, target); idx >= 0 {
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

func findKeyCandidates(data []byte, base uintptr) {
	// Look for 8-byte blocks with high entropy (potential DES keys)
	// DES keys have odd parity: bit 0 of each byte is parity
	// Valid DES key bytes have an odd number of 1-bits
	for i := 0; i+8 <= len(data); i += 8 {
		block := data[i : i+8]
		if isValidDESKey(block) && !isZero(block) && !isFF(block) {
			// Check if this is near any crypto-related string
			fmt.Printf("  [0x%08x] Potential DES key: %s\n",
				base+uintptr(i), hex.EncodeToString(block))
		}
	}
}

func isValidDESKey(key []byte) bool {
	// DES key has odd parity for each byte
	for _, b := range key {
		ones := 0
		for b > 0 {
			ones += int(b & 1)
			b >>= 1
		}
		if ones%2 != 1 {
			return false
		}
	}
	return true
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func isFF(b []byte) bool {
	for _, c := range b {
		if c != 0xFF {
			return false
		}
	}
	return true
}

func extractStrings(data []byte, base uintptr) {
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
				fmt.Printf("    0x%08x: %s\n", base+uintptr(startOff), string(current))
			}
			current = nil
		}
	}
	if len(current) >= 4 {
		fmt.Printf("    0x%08x: %s\n", base+uintptr(startOff), string(current))
	}
}

func showCode(data []byte, baseAddr uintptr) {
	offset := 0
	for offset < len(data) && offset < 256 {
		b := data[offset]
		var instr string
		opLen := 1

		switch b {
		case 0x55:
			instr = "push ebp"
		case 0x8B, 0xEC:
			if offset+1 < len(data) && data[offset+1] == 0xEC {
				instr = "mov ebp, esp"
				opLen = 2
			} else {
				instr = "mov reg, ..."
			}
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
		default:
			if offset+2 < len(data) {
				instr = hex.EncodeToString(data[offset : offset+2])
				opLen = 2
			}
		}

		if instr != "" {
			fmt.Printf("    0x%08x: %s\n", baseAddr+uintptr(offset), instr)
		}
		offset += opLen
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
