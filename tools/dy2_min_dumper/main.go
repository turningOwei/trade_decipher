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
		fmt.Println("Usage: dy2_min_dumper <pid>")
		return
	}

	fmt.Printf("=== MIN.DY2 Memory Dumper ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// Known locations from previous analysis:
	// MIN.DY2 path at VA 0x04f3e7a0
	// MIN.DY2 header at VA 0x04f3e8a0

	// 1. Read and verify the path
	fmt.Println("Step 1: Verifying file path...")
	pathBuf := make([]byte, 128)
	if readMemory(handle, 0x04f3e7a0, pathBuf) {
		pathLen := 0
		for pathLen < len(pathBuf) && pathBuf[pathLen] != 0 {
			pathLen++
		}
		fmt.Printf("  Path: %s\n\n", string(pathBuf[:pathLen]))
	}

	// 2. Read the full header (32 bytes) + stock index (~492 bytes for 41 stocks * 12 bytes)
	fmt.Println("Step 2: Reading header + stock index...")
	headerBuf := make([]byte, 512)
	if readMemory(handle, 0x04f3e8a0, headerBuf) {
		// Parse header
		magic := binary.LittleEndian.Uint32(headerBuf[0:4])
		sep := string(headerBuf[4:8])
		stockCount := binary.LittleEndian.Uint32(headerBuf[12:16])
		recSize := binary.LittleEndian.Uint32(headerBuf[20:24])
		dataSize := binary.LittleEndian.Uint32(headerBuf[24:28])
		dataType := binary.LittleEndian.Uint32(headerBuf[28:32])

		fmt.Printf("  Magic: %d\n", magic)
		fmt.Printf("  Separator: %q\n", sep)
		fmt.Printf("  Stock count: %d\n", stockCount)
		fmt.Printf("  Record size: %d\n", recSize)
		fmt.Printf("  Data size: %d\n", dataSize)
		fmt.Printf("  Data type: %d (2=MIN)\n", dataType)

		// Parse stock index (starts at offset 0x20)
		fmt.Printf("\n  Stock index (%d entries):\n", stockCount)
		for i := 0; i < int(stockCount); i++ {
			off := 0x20 + i*12
			if off+12 > len(headerBuf) {
				break
			}
			recCount := binary.LittleEndian.Uint32(headerBuf[off : off+4])
			nameBytes := headerBuf[off+4 : off+8]
			field3 := binary.LittleEndian.Uint32(headerBuf[off+8 : off+12])

			nameStr := gbkDecode(nameBytes)
			fmt.Printf("    [%2d] count=%5d  name=%s  field3=%d\n", i, recCount, nameStr, field3)
		}

		// Save header
		os.WriteFile("f:/code/trade_decipher/data/min/header.bin", headerBuf, 0644)
		fmt.Printf("\n  => Saved header to data/min/header.bin\n")
	}

	// 3. Dump the full PRIVATE region containing MIN.DY2 data
	fmt.Println("\nStep 3: Dumping full MIN.DY2 memory region...")

	// Find the extent of the MIN.DY2 region
	// The region starts around 0x04f3e770 and goes to 0x04f3ef20 (where DAY.DY2 starts)
	regionStart := uint32(0x04f3e770)
	regionEnd := uint32(0x04f3ef20)
	regionSize := regionEnd - regionStart

	regionBuf := make([]byte, regionSize)
	if readMemory(handle, regionStart, regionBuf) {
		// Count non-zero bytes
		nonZero := 0
		for _, b := range regionBuf {
			if b != 0 {
				nonZero++
			}
		}
		fmt.Printf("  Region: 0x%08x - 0x%08x (%d bytes)\n", regionStart, regionEnd, regionSize)
		fmt.Printf("  Non-zero bytes: %d / %d (%.1f%%)\n", nonZero, regionSize, float64(nonZero)/float64(regionSize)*100)

		os.WriteFile("f:/code/trade_decipher/data/min/min_region.bin", regionBuf, 0644)
		fmt.Printf("  => Saved to data/min/min_region.bin\n")
	}

	// 4. Also dump the full file comparison
	fmt.Println("\nStep 4: Comparing memory data with disk file...")
	diskData, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Printf("  Failed to read disk file: %v\n", err)
	} else {
		fmt.Printf("  Disk file size: %d bytes\n", len(diskData))

		// Compare header (first 32 bytes)
		memHeader := make([]byte, 32)
		if readMemory(handle, 0x04f3e8a0, memHeader) {
			match := true
			for i := 0; i < 32; i++ {
				if memHeader[i] != diskData[i] {
					match = false
					break
				}
			}
			if match {
				fmt.Printf("  Header (32 bytes): MATCH\n")
			} else {
				fmt.Printf("  Header (32 bytes): MISMATCH!\n")
			}
		}

		// Compare stock index region (next ~492 bytes)
		memIndex := make([]byte, 512)
		if readMemory(handle, 0x04f3e8c0, memIndex) {
			match := true
			diffCount := 0
			for i := 0; i < 512; i++ {
				if memIndex[i] != diskData[32+i] {
					match = false
					diffCount++
				}
			}
			if match {
				fmt.Printf("  Stock index (512 bytes): MATCH\n")
			} else {
				fmt.Printf("  Stock index (512 bytes): %d bytes differ\n", diffCount)
			}
		}

		// Save disk copy for comparison
		os.WriteFile("f:/code/trade_decipher/data/min/disk_MIN.DY2_header.bin", diskData[:544], 0644)
		fmt.Printf("  => Saved disk header to data/min/disk_MIN.DY2_header.bin\n")
	}

	// 5. Dump the entire PRIVATE memory region for analysis
	fmt.Println("\nStep 5: Scanning for all .DY2 data in process memory...")
	scanDY2Data(handle)

	fmt.Println("\n=== Done ===")
}

func scanDY2Data(handle uintptr) {
	var mbi MEMORY_BASIC_INFORMATION
	addr := uintptr(0x04f00000)
	endAddr := uintptr(0x05000000)

	for addr < endAddr {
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

		if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE {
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
					// Look for .DY2 header markers
					idx := 0
					for {
						pos := indexOf(buf[idx:], []byte{0x02, 0x00, 0x00, 0x00, 0x5f, 0x5f, 0x5f, 0x5f})
						if pos < 0 {
							break
						}
						absPos := idx + pos
						va := mbi.BaseAddress + uintptr(absPos)

						// Check what type based on [0x1C]
						if absPos+32 <= len(buf) {
							dataType := binary.LittleEndian.Uint32(buf[absPos+28 : absPos+32])
							stockCount := binary.LittleEndian.Uint32(buf[absPos+12 : absPos+16])
							fmt.Printf("  Found .DY2 header at VA 0x%08x: type=%d, stocks=%d\n",
								va, dataType, stockCount)
						}

						idx = absPos + 8
						if idx >= len(buf) {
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

func readMemory(handle uintptr, va uint32, buf []byte) bool {
	var read uintptr
	ret, _, _ := procReadProcess.Call(
		handle, uintptr(va),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	return ret != 0 && read > 0
}

func gbkDecode(bytes []byte) string {
	result := ""
	for _, b := range bytes {
		if b == 0 {
			break
		}
		if b >= 0x20 && b < 0x7F {
			result += string(rune(b))
		} else {
			result += fmt.Sprintf("\\x%02x", b)
		}
	}
	return result
}

func indexOf(buf, pattern []byte) int {
	for i := 0; i+len(pattern) <= len(buf); i++ {
		match := true
		for j := range pattern {
			if buf[i+j] != pattern[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
