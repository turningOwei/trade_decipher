package main

import (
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
)

const PROCESS_ALL_ACCESS = 0x1F0FFF

// File structures found in memory at 0x04f3xxxx region
// Each .DY2 file has its header + index loaded in memory
type DY2File struct {
	Name     string
	HeaderVA uint32
	IndexVA  uint32
}

func main() {
	pid := uint32(0)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}
	if pid == 0 {
		fmt.Println("Usage: dy2_dumper <pid>")
		return
	}

	fmt.Printf("=== .DY2 Memory Dumper ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// The .DY2 files are loaded in memory as file path + header structures
	// Each file path string is followed by a block containing:
	//   - File handle pointers (3 DWORDs at ~0x04f3e770 for MIN.DY2)
	//   - A header marker (02 00 00 00 ff 7f 00 00 ...)
	//   - The full file header + index (same as on-disk format)

	// Based on the previous dump, we know exact locations:
	// MIN.DY2 path at 0x04f3e7a0, header at 0x04f3e8a0
	// DETAIL.DY2 path at 0x04f3e460, header at 0x04f3e560
	// 5MIN.DY2 path at 0x04f3eae0, header at 0x04f3ebe0
	// DAY.DY2 path at 0x04f3ee20, header at 0x04f3ef20

	dy2Files := []struct {
		name      string
		pathVA    uint32
		headerVA  uint32
	}{
		{"DETAIL.DY2", 0x04f3e460, 0x04f3e560},
		{"MIN.DY2", 0x04f3e7a0, 0x04f3e8a0},
		{"5MIN.DY2", 0x04f3eae0, 0x04f3ebe0},
		{"DAY.DY2", 0x04f3ee20, 0x04f3ef20},
	}

	for _, f := range dy2Files {
		fmt.Printf("=== Dumping %s ===\n", f.name)
		fmt.Printf("  Path VA:  0x%08x\n", f.pathVA)
		fmt.Printf("  Header VA: 0x%08x\n", f.headerVA)

		// First, read the path string to verify
		pathBuf := make([]byte, 128)
		readPath(handle, f.pathVA, pathBuf)

		// Find null terminator
		pathLen := 0
		for pathLen < len(pathBuf) && pathBuf[pathLen] != 0 {
			pathLen++
		}
		fmt.Printf("  Path: %s\n\n", string(pathBuf[:pathLen]))

		// Now dump the file header region (first 1KB to see structure)
		headerBuf := make([]byte, 1024)
		if readPath(handle, f.headerVA, headerBuf) {
			fmt.Printf("  Header dump (first 256 bytes):\n")
			for i := 0; i < 256; i += 16 {
				chunk := headerBuf[i : i+16]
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
				fmt.Printf("    0x%08x: %-48s %s\n", f.headerVA+uint32(i), hexStr, asciiStr)
			}

			// Save to file
			outPath := fmt.Sprintf("f:/code/trade_decipher/data/mem_%s_header.bin", f.name)
			os.WriteFile(outPath, headerBuf, 0644)
			fmt.Printf("  => Saved header to %s\n", outPath)
		}
		fmt.Println()
	}

	// Now try to dump the full MIN.DY2 data from memory
	// The data is loaded as a contiguous block starting from the header
	// Let's read a large chunk from the DETAIL.DY2 region which seems to have the full header+index
	fmt.Println("=== Full MIN.DY2 data dump ===")
	dumpFullFile(handle, "MIN.DY2", 0x04f3e770, 0x1000)
}

func dumpFullFile(handle uintptr, name string, baseVA uint32, size uint32) {
	// The memory structure around each .DY2 file:
	// [VA-0x20]: 3 pointer DWORDs
	// [VA]: Some markers (02 00 00 00 ff 7f 00 00 ...)
	// [VA+0x10]: Full file header + index (32 bytes header + stock index)
	// The actual data content is NOT in memory as a full file copy,
	// but rather as parsed/processed records

	// Let's dump a larger region to see what's available
	buf := make([]byte, size)
	if readPath(handle, baseVA, buf) {
		fmt.Printf("Region at 0x%08x (%d bytes):\n", baseVA, size)

		// Find the header start (02 00 00 00 5f 5f 5f 5f)
		for i := 0; i+8 < len(buf); i++ {
			if buf[i] == 0x02 && buf[i+1] == 0x00 && buf[i+2] == 0x00 && buf[i+3] == 0x00 &&
				buf[i+4] == 0x5f && buf[i+5] == 0x5f && buf[i+6] == 0x5f && buf[i+7] == 0x5f {
				fmt.Printf("  Found .DY2 header marker at offset 0x%x (VA 0x%08x)\n", i, baseVA+uint32(i))

				// Read the full header
				header := buf[i : i+32]
				fmt.Printf("  Full header:\n")
				for j := 0; j < 32; j += 16 {
					chunk := header[j : j+16]
					hexStr := ""
					for _, b := range chunk {
						hexStr += fmt.Sprintf("%02x ", b)
					}
					fmt.Printf("    0x%08x: %s\n", baseVA+uint32(i+j), hexStr)
				}
				break
			}
		}

		// Save
		outPath := fmt.Sprintf("f:/code/trade_decipher/data/mem_%s_region.bin", name)
		os.WriteFile(outPath, buf, 0644)
		fmt.Printf("  => Saved to %s\n", outPath)
	}
}

func readPath(handle uintptr, va uint32, buf []byte) bool {
	var read uintptr
	ret, _, _ := procReadProcess.Call(
		handle, uintptr(va),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	return ret != 0 && read > 0
}
