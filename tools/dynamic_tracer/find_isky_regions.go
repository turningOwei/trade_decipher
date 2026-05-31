package main

import (
	"bytes"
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
	procK32GetMappedFileName = syscall.NewLazyDLL("kernel32.dll").NewProc("K32GetMappedFileNameW")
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

type MemRegion struct {
	Base   uintptr
	Size   uintptr
	Protect uint32
	Type   uint32
}

func main() {
	pid := uint32(34928)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}

	fmt.Printf("=== isky.exe Memory Region Analysis ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// Step 1: Enumerate all memory regions and identify isky.exe's regions
	fmt.Println("--- Memory Regions ---")
	var regions []MemRegion
	var addr uintptr

	for addr = 0; addr < 0x7FFFFFFF; {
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

		if mbi.State == MEM_COMMIT {
			typeStr := "PRIVATE"
			if mbi.Type == MEM_IMAGE {
				typeStr = "IMAGE"
			} else if mbi.Type == 0x40000 { // MEM_MAPPED
				typeStr = "MAPPED"
			}

			protStr := protectString(mbi.Protect)

			fmt.Printf("  0x%08x - 0x%08x  %8d bytes  %-8s %s\n",
				mbi.BaseAddress, mbi.BaseAddress+mbi.RegionSize, mbi.RegionSize, typeStr, protStr)

			if mbi.Type == MEM_PRIVATE || mbi.Type == MEM_IMAGE {
				regions = append(regions, MemRegion{
					Base:   mbi.BaseAddress,
					Size:   mbi.RegionSize,
					Protect: mbi.Protect,
					Type:   mbi.Type,
				})
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}

	fmt.Printf("\nTotal regions: %d\n\n", len(regions))

	// Step 2: Search in PRIVATE memory regions for isky.exe function names
	// MPRESS unpacks to PRIVATE memory
	fmt.Println("--- Searching PRIVATE memory for isky.exe strings ---")

	iskyStrings := []string{
		"code4setEncryptFileLow",
		"encrypt4encryptFileHook",
		"SendPrice",
		"WriteDetailThread",
		"OpenDataFile",
		"InitInstance",
		"DES part of SSLeay",
		"snzp",
		"SAVEKEY",
		"SYSINFONEW2",
		"101.245.71.27",
		"Encrypt",
		"Decrypt",
		"Socket",
		"Connect",
	}

	for _, s := range iskyStrings {
		for _, region := range regions {
			if region.Type != MEM_PRIVATE {
				continue
			}
			// Only scan executable regions
			if region.Protect != 0x20 && region.Protect != 0x40 { // PAGE_EXECUTE_READ or EXECUTE_READWRITE
				continue
			}

			buf := make([]byte, region.Size)
			if region.Size > 0x100000 {
				buf = buf[:0x100000]
			}
			var read uintptr
			ret, _, _ := procReadProcessMemory.Call(
				handle,
				region.Base,
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(len(buf)),
				uintptr(unsafe.Pointer(&read)),
			)
			if ret == 0 || read == 0 {
				continue
			}

			idx := bytes.Index(buf[:read], []byte(s))
			if idx >= 0 {
				actualAddr := region.Base + uintptr(idx)
				fmt.Printf("  Found '%s' at 0x%x (PRIVATE region 0x%x, offset 0x%x)\n",
					s, actualAddr, region.Base, idx)

				// Show context
				start := idx - 20
				if start < 0 {
					start = 0
				}
				end := idx + len(s) + 40
				if end > int(read) {
					end = int(read)
				}
				fmt.Printf("    Context: %q\n", buf[start:end])
			}
		}
	}

	// Step 3: Search in IMAGE memory for PE headers (to identify loaded modules)
	fmt.Println("\n--- Loaded Modules (IMAGE regions with MZ header) ---")
	for _, region := range regions {
		if region.Type != MEM_IMAGE {
			continue
		}
		buf := make([]byte, 0x200)
		var read uintptr
		ret, _, _ := procReadProcessMemory.Call(
			handle,
			region.Base,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&read)),
		)
		if ret == 0 || read == 0 {
			continue
		}

		if buf[0] == 'M' && buf[1] == 'Z' {
			fmt.Printf("  0x%08x: PE Image (%d bytes)\n", region.Base, region.Size)
			// Try to get the module name
			nameBuf := make([]uint16, 512)
			ret2, _, _ := procK32GetMappedFileName.Call(
				handle,
				region.Base,
				uintptr(unsafe.Pointer(&nameBuf[0])),
				uintptr(len(nameBuf)),
			)
			if ret2 != 0 {
				name := syscall.UTF16ToString(nameBuf)
				fmt.Printf("    -> %s\n", name)
			}
		}
	}

	// Step 4: Dump all private executable regions that could contain unpacked code
	fmt.Println("\n--- Dumping executable PRIVATE regions (potential unpacked code) ---")
	os.MkdirAll("isky_private_regions", 0755)
	dumpCount := 0

	for _, region := range regions {
		if region.Type != MEM_PRIVATE {
			continue
		}
		// Only dump executable regions
		if region.Protect != 0x20 && region.Protect != 0x40 {
			continue
		}
		if region.Size < 0x1000 || region.Size > 0x10000000 {
			continue
		}

		buf := make([]byte, region.Size)
		var read uintptr
		ret, _, _ := procReadProcessMemory.Call(
			handle,
			region.Base,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&read)),
		)
		if ret == 0 || read == 0 {
			continue
		}

		// Check if it has interesting strings
		hasInteresting := false
		for _, s := range iskyStrings {
			if bytes.Contains(buf[:read], []byte(s)) {
				hasInteresting = true
				break
			}
		}

		if hasInteresting || region.Size > 0x10000 {
			filename := fmt.Sprintf("isky_private_regions/private_0x%x_%d.bin", region.Base, read)
			os.WriteFile(filename, buf[:read], 0644)
			fmt.Printf("  Dumped 0x%x (%d bytes, protect=0x%x) -> %s [interesting=%v]\n",
				region.Base, read, region.Protect, filename, hasInteresting)
			dumpCount++
		}
	}

	fmt.Printf("\nTotal dumped private regions: %d\n", dumpCount)
}

func protectString(prot uint32) string {
	switch prot {
	case 0x02:
		return "READ"
	case 0x04:
		return "READWRITE"
	case 0x20:
		return "EXECUTE_READ"
	case 0x40:
		return "EXECUTE_READWRITE"
	case 0x01:
		return "NOACCESS"
	case 0x10:
		return "EXECUTE"
	case 0x80:
		return "EXECUTE_WRITECOPY"
	case 0x08:
		return "WRITECOPY"
	default:
		return fmt.Sprintf("0x%x", prot)
	}
}
