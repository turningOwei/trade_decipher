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
	MEM_MAPPED         = 0x40000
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

type ScanResult struct {
	VA      uintptr
	Type    string
	Match   string
	Context []byte
}

func main() {
	pid := uint32(0)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}
	if pid == 0 {
		fmt.Println("Usage: dy2_scanner <pid>")
		return
	}

	fmt.Printf("=== .DY2 File Loading Analysis ===\n")
	fmt.Printf("Target: PID %d (isky.exe)\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	var results []ScanResult
	var mbi MEMORY_BASIC_INFORMATION
	var addr uintptr
	totalScanned := 0

	// Search patterns
	patterns := [][]byte{
		[]byte(".DY2"),
		[]byte("DriverRTA"),
		[]byte("MIN.DY2"),
		[]byte("DETAIL.DY2"),
		[]byte("DAY.DY2"),
		[]byte("5MIN.DY2"),
		[]byte("ORDER.DY2"),
		[]byte("TRANSACTION.DY2"),
		[]byte("E:\\trade\\DATA"),
		[]byte("CreateFile"),
		[]byte("ReadFile"),
		[]byte(".dy2"),
		[]byte("DATA\\"),
	}

	fmt.Println("Scanning for file I/O related data...")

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

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 {
			// Only scan PRIVATE and MAPPED regions (skip IMAGE for now)
			typeName := "IMAGE"
			if mbi.Type == MEM_PRIVATE {
				typeName = "PRIVATE"
			} else if mbi.Type == MEM_MAPPED {
				typeName = "MAPPED"
			}

			if mbi.Protect&0xE0 != 0 || mbi.Protect == 0x02 || mbi.Protect == 0x04 {
				size := int(mbi.RegionSize)
				if size > 0x400000 {
					size = 0x400000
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
					totalScanned += len(buf)

					for _, pattern := range patterns {
						idx := 0
						for {
							pos := bytes.Index(buf[idx:], pattern)
							if pos < 0 {
								break
							}
							absPos := idx + pos
							ctx := buf[max(0, absPos-16):min(absPos+64, len(buf))]

							// Skip if already found nearby
							dup := false
							for _, r := range results {
								if r.Match == string(pattern) && absPos >= int(r.VA-mbi.BaseAddress)-50 && absPos <= int(r.VA-mbi.BaseAddress)+50 {
									dup = true
									break
								}
							}
							if !dup {
								results = append(results, ScanResult{
									VA:      mbi.BaseAddress + uintptr(absPos),
									Type:    typeName,
									Match:   string(pattern),
									Context: ctx,
								})
							}
							idx = absPos + 1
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

	fmt.Printf("Scanned %d bytes (%.1f MB)\n\n", totalScanned, float64(totalScanned)/1024/1024)
	fmt.Printf("=== Found %d matches ===\n\n", len(results))

	// Group by region
	lastRegion := ^uintptr(0)
	for _, r := range results {
		region := r.VA & ^uintptr(0xFFFF)
		if region != lastRegion {
			fmt.Printf("\n--- Region starting at VA 0x%08x (%s) ---\n", region, r.Type)
			lastRegion = region
		}
		offset := r.VA - region
		fmt.Printf("  VA 0x%08x (+0x%05x): \"%s\"\n", r.VA, offset, r.Match)
		// Print context
		asciiCtx := ""
		for _, b := range r.Context {
			if b >= 0x20 && b < 0x7F {
				asciiCtx += string(rune(b))
			} else {
				asciiCtx += "."
			}
		}
		fmt.Printf("    Context: %s\n", asciiCtx)

		// Try to parse any struct data around the match
		if r.Match == ".DY2" || r.Match == "DriverRTA" {
			printStructData(handle, r.VA, r.Context)
		}
	}

	// Also look for file handles and memory-mapped files
	fmt.Println("\n\n=== Searching for file handle patterns ===")
	searchFileHandles(handle)
}

func printStructData(handle uintptr, va uintptr, context []byte) {
	// Dump 128 bytes around this location for analysis
	buf := make([]byte, 128)
	var read uintptr
	base := va - 32
	ret, _, _ := procReadProcess.Call(
		handle, base,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)

	if ret != 0 && read >= 128 {
		fmt.Printf("    Full dump at VA 0x%08x:\n", base)
		for i := 0; i < int(read); i += 16 {
			end := i + 16
			if end > int(read) {
				end = int(read)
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
			fmt.Printf("      0x%08x: %-48s %s\n", uint32(base+uintptr(i)), hexStr, asciiStr)
		}

		// Try to interpret as potential struct
		fmt.Printf("    DWORD[0]: 0x%08x (%d)\n", binary.LittleEndian.Uint32(buf[0:4]), binary.LittleEndian.Uint32(buf[0:4]))
		fmt.Printf("    DWORD[1]: 0x%08x (%d)\n", binary.LittleEndian.Uint32(buf[4:8]), binary.LittleEndian.Uint32(buf[4:8]))
		if read >= 12 {
			fmt.Printf("    DWORD[2]: 0x%08x (%d)\n", binary.LittleEndian.Uint32(buf[8:12]), binary.LittleEndian.Uint32(buf[8:12]))
		}
	}
}

func searchFileHandles(handle uintptr) {
	// Try to read PEB and check if there are file handles
	// Also search for patterns like "CreateFileA", "CreateFileW" in IMAGE regions

	patterns := [][]byte{
		[]byte("kernel32.dll"),
		[]byte("CreateFileA"),
		[]byte("CreateFileW"),
		[]byte("ReadFile"),
		[]byte("SetFilePointer"),
	}

	var mbi MEMORY_BASIC_INFORMATION
	var addr uintptr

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
					for _, pattern := range patterns {
						idx := 0
						for {
							pos := bytes.Index(buf[idx:], pattern)
							if pos < 0 {
								break
							}
							absPos := idx + pos
							fmt.Printf("  Found \"%s\" at VA 0x%08x\n", string(pattern), mbi.BaseAddress+uintptr(absPos))
							idx = absPos + 1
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
