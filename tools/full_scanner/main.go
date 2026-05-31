package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess   = modKernel32.NewProc("OpenProcess")
	procCloseHandle   = modKernel32.NewProc("CloseHandle")
	procReadProcess   = modKernel32.NewProc("ReadProcessMemory")
	procVirtualQuery  = modKernel32.NewProc("VirtualQueryEx")
	procEnumModules   = modKernel32.NewProc("K32EnumProcessModulesEx")
	procGetModuleFile = modKernel32.NewProc("K32GetModuleFileNameExW")
)

const (
	PROCESS_ALL_ACCESS = 0x1F0FFF
	MEM_COMMIT         = 0x1000
	MEM_PRIVATE        = 0x20000
	MEM_IMAGE          = 0x1000000
	MEM_MAPPED         = 0x40000
	PAGE_READONLY      = 0x02
	PAGE_READWRITE     = 0x04
	PAGE_WRITECOPY     = 0x08
	PAGE_EXECUTE_READ        = 0x20
	PAGE_EXECUTE_READWRITE   = 0x40
	PAGE_EXECUTE_WRITECOPY   = 0x80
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

func readMem(handle uintptr, addr uintptr, size int) []byte {
	buf := make([]byte, size)
	var read uintptr
	ret, _, _ := procReadProcess.Call(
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

func isReadable(protect uint32) bool {
	return protect&0xE0 != 0 // PAGE_READABLE mask
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	freq := make(map[byte]int)
	for _, b := range data {
		freq[b]++
	}
	var entropy float64
	for _, count := range freq {
		p := float64(count) / float64(len(data))
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func isValidDESKeyByte(b byte) bool {
	ones := 0
	for b > 0 {
		ones += int(b & 1)
		b >>= 1
	}
	return ones%2 == 1
}

func extractStrings(data []byte, base uintptr, minLen int) []struct {
	offset int
	s      string
} {
	var results []struct {
		offset int
		s      string
	}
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
			if len(current) >= minLen {
				results = append(results, struct {
					offset int
					s      string
				}{startOff, string(current)})
			}
			current = nil
		}
	}
	if len(current) >= minLen {
		results = append(results, struct {
			offset int
			s      string
		}{startOff, string(current)})
	}
	return results
}

func main() {
	pid := uint32(0)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}
	if pid == 0 {
		fmt.Println("Usage: full_scanner <pid>")
		return
	}

	fmt.Printf("=== Full Memory Scanner ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)
	fmt.Println("[+] Process opened.")

	// Step 1: Find isky.exe module base
	fmt.Println("--- Finding isky.exe ---")
	hModules := make([]uintptr, 256)
	var needed uint32
	ret, _, _ := procEnumModules.Call(
		handle,
		uintptr(unsafe.Pointer(&hModules[0])),
		uintptr(len(hModules)*8),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(0x03),
	)
	var iskyBase uintptr
	if ret != 0 {
		for i := uint32(0); i < needed/8; i++ {
			hMod := hModules[i]
			nameBuf := make([]uint16, 512)
			ret2, _, _ := procGetModuleFile.Call(
				handle, hMod,
				uintptr(unsafe.Pointer(&nameBuf[0])),
				uintptr(len(nameBuf)),
			)
			if ret2 != 0 {
				name := syscall.UTF16ToString(nameBuf[:ret2])
				if strings.HasSuffix(strings.ToLower(name), "isky.exe") {
					iskyBase = hMod
					fmt.Printf("  isky.exe base: 0x%08x\n", iskyBase)
				}
			}
		}
	}

	// Step 2: Enumerate ALL memory regions
	fmt.Println("\n--- Scanning all memory regions ---")

	var mbi MEMORY_BASIC_INFORMATION
	type RegionInfo struct {
		Base  uintptr
		Size  uintptr
		Type  uint32
		Prot  uint32
		Data  []byte
		Label string
	}

	var allRegions []RegionInfo
	var privateRegions []RegionInfo
	var imageRegions []RegionInfo

	var addr uintptr
	for addr = 0; addr < 0x7FFFFFFF; {
		ret, _, _ := procVirtualQuery.Call(
			handle, addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 {
			if isReadable(mbi.Protect) {
				size := int(mbi.RegionSize)
				if size > 0x1000000 {
					size = 0x1000000 // Cap at 16MB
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

					regionType := "OTHER"
					if mbi.Type == MEM_PRIVATE {
						regionType = "PRIVATE"
					} else if mbi.Type == MEM_IMAGE {
						regionType = "IMAGE"
					} else if mbi.Type == MEM_MAPPED {
						regionType = "MAPPED"
					}

					info := RegionInfo{
						Base: mbi.BaseAddress,
						Size: mbi.RegionSize,
						Type: mbi.Type,
						Prot: mbi.Protect,
						Data: buf,
						Label: regionType,
					}
					allRegions = append(allRegions, info)

					if mbi.Type == MEM_PRIVATE {
						privateRegions = append(privateRegions, info)
					} else if mbi.Type == MEM_IMAGE {
						imageRegions = append(imageRegions, info)
					}
				}
			}
		}

		nextAddr := mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			nextAddr = addr + 0x1000
		}
		if nextAddr <= addr {
			break
		}
		addr = nextAddr
	}

	fmt.Printf("\nSummary:\n")
	fmt.Printf("  Total regions read: %d\n", len(allRegions))
	fmt.Printf("  PRIVATE regions: %d\n", len(privateRegions))
	fmt.Printf("  IMAGE regions: %d\n", len(imageRegions))

	totalBytes := 0
	for _, r := range allRegions {
		totalBytes += len(r.Data)
	}
	fmt.Printf("  Total data read: %d bytes (%.1f MB)\n", totalBytes, float64(totalBytes)/1024/1024)

	// Step 3: Scan PRIVATE regions for key material
	fmt.Println("\n=== Scanning PRIVATE regions for key material ===")

	targetStrings := []string{
		"SAVEKEY",
		"GEDEBDDEJDGDCECEAAPL",
		"snzp",
		"DES",
		"AES",
		"key",
		"Key",
		"encrypt",
		"decrypt",
		"Crypt",
		"password",
		"Password",
		"101.245.71.27",
		"6666",
	}

	for _, region := range privateRegions {
		// Check for target strings
		for _, target := range targetStrings {
			idx := bytes.Index(region.Data, []byte(target))
			if idx >= 0 {
				foundAddr := region.Base + uintptr(idx)
				fmt.Printf("\n  [PRIVATE] Found '%s' at 0x%08x\n", target, foundAddr)

				// Show context
				ctxStart := idx - 20
				if ctxStart < 0 {
					ctxStart = 0
				}
				ctxEnd := idx + len(target) + 80
				if ctxEnd > len(region.Data) {
					ctxEnd = len(region.Data)
				}
				ctx := region.Data[ctxStart:ctxEnd]
				fmt.Printf("    Context: %q\n", ctx)

				// Show hex dump
				for i := 0; i < len(ctx); i += 16 {
					end := i + 16
					if end > len(ctx) {
						end = len(ctx)
					}
					chunk := ctx[i:end]
					hexStr := hex.EncodeToString(chunk)
					asciiStr := ""
					for _, b := range chunk {
						if b >= 0x20 && b < 0x7F {
							asciiStr += string(rune(b))
						} else {
							asciiStr += "."
						}
					}
					fmt.Printf("    0x%08x: %-48s %s\n",
						foundAddr-uintptr(idx)+uintptr(ctxStart)+uintptr(i),
						hexStr, asciiStr)
				}
			}
		}
	}

	// Step 4: Look for DES key candidates in PRIVATE regions
	fmt.Println("\n=== Searching for DES key candidates in PRIVATE memory ===")

	for _, region := range privateRegions {
		// Calculate entropy
		ent := shannonEntropy(region.Data)
		if ent > 5.0 && len(region.Data) >= 16 {
			// High entropy region - could contain key material
			// Look for 8-byte DES key patterns
			for i := 0; i+8 <= len(region.Data); i++ {
				block := region.Data[i : i+8]
				allValid := true
				allZero := true
				allFF := true
				for _, b := range block {
					if !isValidDESKeyByte(b) {
						allValid = false
					}
					if b != 0 {
						allZero = false
					}
					if b != 0xFF {
						allFF = false
					}
				}
				if allValid && !allZero && !allFF {
					// Potential DES key - check if it's near any crypto-related string
					ctxStart := i - 32
					if ctxStart < 0 {
						ctxStart = 0
					}
					ctxEnd := i + 40
					if ctxEnd > len(region.Data) {
						ctxEnd = len(region.Data)
					}
					ctx := region.Data[ctxStart:ctxEnd]
					hasCrypto := bytes.Contains(ctx, []byte("key")) ||
						bytes.Contains(ctx, []byte("DES")) ||
						bytes.Contains(ctx, []byte("crypt")) ||
						bytes.Contains(ctx, []byte("SAVE"))

					if hasCrypto {
						fmt.Printf("  [0x%08x] Potential DES key: %s (entropy=%.2f)\n",
							region.Base+uintptr(i), hex.EncodeToString(block), ent)
						fmt.Printf("    Context: %q\n", ctx)
					}
				}
			}
		}
	}

	// Step 5: Look for 128-byte DES key schedule blocks
	fmt.Println("\n=== Searching for DES key schedule (128 bytes) ===")

	for _, region := range privateRegions {
		if len(region.Data) >= 128 {
			// Check if the region has high overall entropy
			ent := shannonEntropy(region.Data[:min(1024, len(region.Data))])
			if ent > 5.5 {
				// Look for specific patterns that indicate a DES key schedule
				// The key schedule has 32 32-bit words (128 bytes)
				// Check if any 128-byte block has the right structure
				for i := 0; i+128 <= len(region.Data); i += 16 {
					block := region.Data[i : i+128]
					blockEnt := shannonEntropy(block)
					if blockEnt > 6.0 {
						// High entropy 128-byte block - potential key schedule
						fmt.Printf("  [0x%08x] High-entropy 128-byte block: entropy=%.2f\n",
							region.Base+uintptr(i), blockEnt)
						fmt.Printf("    First 32 bytes: %s\n", hex.EncodeToString(block[:32]))
					}
				}
			}
		}
	}

	// Step 6: Scan ALL readable regions for the SAVEKEY value
	fmt.Println("\n=== Searching all regions for SAVEKEY and GEDEBDDEJDGDCECEAAPL ===")

	for _, region := range allRegions {
		if idx := bytes.Index(region.Data, []byte("GEDEBDDEJDGDCECEAAPL")); idx >= 0 {
			addr := region.Base + uintptr(idx)
			fmt.Printf("  [0x%08x] GEDEBDDEJDGDCECEAAPL found! Type=%s\n", addr, region.Label)
			// Save this region
			outPath := fmt.Sprintf("f:/code/trade_decipher/data/savekey_full_region.bin")
			os.WriteFile(outPath, region.Data, 0644)
			fmt.Printf("    Saved to %s\n", outPath)
		}
	}

	// Step 7: Save all PRIVATE regions for offline analysis
	fmt.Println("\n=== Saving PRIVATE regions ===")
	for i, region := range privateRegions {
		if len(region.Data) >= 64 {
			outPath := fmt.Sprintf("f:/code/trade_decipher/data/private_region_%03d.bin", i)
			os.WriteFile(outPath, region.Data, 0644)
			ent := shannonEntropy(region.Data)
			strings := extractStrings(region.Data, region.Base, 4)

			fmt.Printf("  [%03d] VA:0x%08x size:0x%x type:PRIVATE prot:0x%02x entropy:%.2f strings:%d\n",
				i, region.Base, len(region.Data), region.Prot, ent, len(strings))

			// Show interesting strings
			for _, s := range strings {
				if len(s.s) >= 4 {
					fmt.Printf("         0x%08x: %s\n", region.Base+uintptr(s.offset), s.s)
				}
			}
		}
	}

	fmt.Println("\n=== Done ===")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
