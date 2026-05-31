package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modKernel32         = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess     = modKernel32.NewProc("OpenProcess")
	procCloseHandle     = modKernel32.NewProc("CloseHandle")
	procReadProcessMemory = modKernel32.NewProc("ReadProcessMemory")
	procEnumModules     = modKernel32.NewProc("K32EnumProcessModulesEx")
	procGetModuleFileName = modKernel32.NewProc("K32GetModuleFileNameExW")
	procWriteProcessMemory = modKernel32.NewProc("WriteProcessMemory")
)

const (
	PROCESS_ALL_ACCESS = 0x1F0FFF
)

func main() {
	pid := uint32(0)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}
	if pid == 0 {
		fmt.Println("Usage: inject_hook <pid>")
		return
	}

	fmt.Printf("=== API Hook via DLL Injection ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)
	fmt.Println("[+] Process opened.")

	// Step 1: Enumerate modules
	fmt.Println("\n--- Modules ---")
	hModules := make([]uintptr, 1024)
	var needed uint32
	ret, _, _ := procEnumModules.Call(
		handle,
		uintptr(unsafe.Pointer(&hModules[0])),
		uintptr(len(hModules)*8),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(0x03),
	)
	if ret == 0 {
		fmt.Println("  EnumModules failed!")
		return
	}

	var iskyBase uintptr
	count := 0
	for i := uint32(0); i < needed/8 && count < 3; i++ {
		hMod := hModules[i]
		nameBuf := make([]uint16, 512)
		ret2, _, _ := procGetModuleFileName.Call(
			handle, hMod,
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(len(nameBuf)),
		)
		if ret2 != 0 {
			name := syscall.UTF16ToString(nameBuf[:ret2])
			fmt.Printf("  [%d] 0x%08x  %s\n", i, hMod, name)
			count++

			if strings.HasSuffix(strings.ToLower(name), "isky.exe") {
				iskyBase = hMod
			}

			// Test read
			buf := make([]byte, 4)
			var read uintptr
			ret3, _, _ := procReadProcessMemory.Call(
				handle, hMod,
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(4),
				uintptr(unsafe.Pointer(&read)),
			)
			if ret3 != 0 {
				fmt.Printf("       First bytes: %s\n", hex.EncodeToString(buf[:read]))
			} else {
				fmt.Printf("       Read FAILED!\n")
			}
		}
	}

	if iskyBase == 0 {
		fmt.Println("\nWARNING: isky.exe not found in modules")
	} else {
		fmt.Printf("\nisky.exe base: 0x%08x\n", iskyBase)
	}

	// Step 2: Scan all memory for target strings
	fmt.Println("\n--- Scanning all readable memory ---")

	targetStrings := []string{
		"code4setEncryptFileLow",
		"encrypt4encryptFileHook",
		"SAVEKEY",
		"snzp",
		"101.245.71.27",
		"DES part of SSLeay",
		"GEDEBDDEJDGDCECEAAPL",
	}

	type MEMORY_BASIC_INFORMATION struct {
		BaseAddress       uintptr
		AllocationBase    uintptr
		AllocationProtect uint32
		RegionSize        uintptr
		State             uint32
		Protect           uint32
		Type              uint32
	}

	type MemRegion struct {
		Base  uintptr
		Size  uintptr
		Type  uint32
		Prot  uint32
		Data  []byte
	}

	var regions []MemRegion
	procVirtualQuery := modKernel32.NewProc("VirtualQueryEx")

	var addr uintptr
	for addr = 0; addr < 0x7FFFFFFF; {
		var mbi MEMORY_BASIC_INFORMATION
		ret, _, _ := procVirtualQuery.Call(
			handle, addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.State == 0x1000 && mbi.RegionSize > 0 { // MEM_COMMIT
			if mbi.Protect&0xE0 != 0 { // Readable
				size := int(mbi.RegionSize)
				if size > 0x200000 {
					size = 0x200000
				}

				buf := make([]byte, size)
				var read uintptr
				ret2, _, _ := procReadProcessMemory.Call(
					handle, mbi.BaseAddress,
					uintptr(unsafe.Pointer(&buf[0])),
					uintptr(len(buf)),
					uintptr(unsafe.Pointer(&read)),
				)
				if ret2 != 0 && read > 0 {
					buf = buf[:read]

					// Search for target strings
					for _, target := range targetStrings {
						idx := bytes.Index(buf, []byte(target))
						if idx >= 0 {
							foundAddr := mbi.BaseAddress + uintptr(idx)
							fmt.Printf("\n  *** FOUND '%s' at 0x%08x ***\n", target, foundAddr)
							fmt.Printf("      Region: base=0x%08x size=0x%x type=0x%x prot=0x%x\n",
								mbi.BaseAddress, mbi.RegionSize, mbi.Type, mbi.Protect)

							ctxStart := idx - 32
							if ctxStart < 0 {
								ctxStart = 0
							}
							ctxEnd := idx + len(target) + 64
							if ctxEnd > len(buf) {
								ctxEnd = len(buf)
							}
							fmt.Printf("      Context: %q\n", buf[ctxStart:ctxEnd])

							// Save this region
							saveName := fmt.Sprintf("f:/code/trade_decipher/data/region_%s.bin", strings.ReplaceAll(target, " ", "_"))
							os.WriteFile(saveName, buf, 0644)
							fmt.Printf("      => Saved to %s\n", saveName)

							regions = append(regions, MemRegion{
								Base: mbi.BaseAddress,
								Size: mbi.RegionSize,
								Type: mbi.Type,
								Prot: mbi.Protect,
								Data: buf,
							})
						}
					}
				}
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}

	fmt.Printf("\nTotal regions with matches: %d\n", len(regions))

	// Step 3: Dump isky.exe full memory if we found its base
	if iskyBase != 0 {
		fmt.Println("\n--- Dumping isky.exe full image ---")

		// Read the entire IMAGE region
		imgSize := 0x00d91000 // 10MB
		imgBuf := make([]byte, imgSize)
		totalRead := 0

		fmt.Println("  Reading in chunks...")
		for off := 0; off < imgSize; off += 0x100000 {
			chunkSize := 0x100000
			if off+chunkSize > imgSize {
				chunkSize = imgSize - off
			}

			var read uintptr
			ret, _, _ := procReadProcessMemory.Call(
				handle, iskyBase+uintptr(off),
				uintptr(unsafe.Pointer(&imgBuf[off])),
				uintptr(chunkSize),
				uintptr(unsafe.Pointer(&read)),
			)
			if ret != 0 {
				totalRead += int(read)
			}
			if off%0x400000 == 0 {
				fmt.Printf("    Read 0x%x/%x bytes...\n", off, imgSize)
			}
		}

		fmt.Printf("  Total read: %d/%d bytes\n", totalRead, imgSize)

		if totalRead > 0 {
			outPath := "f:/code/trade_decipher/data/isky_full_dump.bin"
			os.WriteFile(outPath, imgBuf[:totalRead], 0644)
			fmt.Printf("  => Saved to %s\n", outPath)

			// Scan for crypto strings
			fmt.Println("\n--- Scanning dumped memory for crypto strings ---")
			memData := imgBuf[:totalRead]
			cryptoStrings := []string{
				"code4setEncryptFileLow",
				"encrypt4encryptFileHook",
				"SAVEKEY",
				"snzp",
				"101.245.71.27",
				"DES part of SSLeay",
				"SSLeay",
				"DES_",
				"des_",
				"AES",
				"Rijndael",
				"Crypt",
				"encrypt",
				"decrypt",
				"key",
				"Key",
			}

			for _, s := range cryptoStrings {
				idx := 0
				count := 0
				for {
					pos := bytes.Index(memData[idx:], []byte(s))
					if pos == -1 {
						break
					}
					absPos := idx + pos
					fmt.Printf("  0x%08x (offset 0x%06x): %s\n",
						iskyBase+uintptr(absPos), absPos, s)
					idx = absPos + len(s)
					count++
					if count > 10 {
						fmt.Printf("    ... (%d more occurrences)\n", 0)
						break
					}
				}
			}
		}
	}

	fmt.Println("\n=== Done ===")
}
