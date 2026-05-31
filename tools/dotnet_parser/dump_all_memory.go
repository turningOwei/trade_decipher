package main

import (
	"encoding/binary"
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
		fmt.Println("Usage: dump_all_memory <pid>")
		fmt.Println("Dumps all committed memory regions from the target process.")
		return
	}

	fmt.Printf("Dumping all memory from PID %d...\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("Failed to open process: %v\nRun as Administrator.\n", err)
		return
	}
	defer procCloseHandle.Call(handle)
	fmt.Println("Process opened.")

	// Scan all memory regions
	var addr uintptr
	totalDumped := uint64(0)
	regionCount := 0

	// Output directory
	os.MkdirAll("memory_dump", 0755)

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

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 && mbi.RegionSize < 0x10000000 {
			// Read this region
			regionCount++
			buf := make([]byte, mbi.RegionSize)
			readSize := uint64(0)
			err := readMemory(handle, mbi.BaseAddress, buf, &readSize)
			if err == nil && readSize > 0 {
				// Check if it contains interesting data
				nonZero := countNonZero(buf)
				if float64(nonZero)/float64(readSize) > 0.05 {
					// Save this region
					filename := fmt.Sprintf("memory_dump/region_%08x_%d.bin", mbi.BaseAddress, readSize)
					os.WriteFile(filename, buf[:readSize], 0644)
					totalDumped += readSize
					fmt.Printf("  Region 0x%x: %d bytes (%.1f%% non-zero) -> %s\n",
						mbi.BaseAddress, readSize, float64(nonZero)/float64(readSize)*100, filename)
				}
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}

	fmt.Printf("\nTotal: %d regions, %d bytes (%.2f MB) dumped\n", regionCount, totalDumped, float64(totalDumped)/1024/1024)
	fmt.Println("\nNow run: dotnet_parser.exe memory_dump/")
}

func readMemory(handle uintptr, addr uintptr, buf []byte, bytesRead *uint64) error {
	var read uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle,
		addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	if ret == 0 {
		return fmt.Errorf("ReadProcessMemory failed at 0x%x", addr)
	}
	*bytesRead = uint64(read)
	return nil
}

func countNonZero(data []byte) uint64 {
	count := uint64(0)
	for _, b := range data {
		if b != 0 {
			count++
		}
	}
	return count
}
