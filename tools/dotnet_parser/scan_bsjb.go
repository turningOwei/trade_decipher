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
		fmt.Println("Usage: scan_bsjb <pid>")
		fmt.Println("Scans all process memory for .NET metadata (BSJB) signatures.")
		return
	}

	fmt.Printf("Scanning PID %d for .NET metadata...\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("Failed to open process: %v\nRun as Administrator.\n", err)
		return
	}
	defer procCloseHandle.Call(handle)
	fmt.Println("Process opened.")

	// Scan all committed memory regions for BSJB
	var addr uintptr
	found := 0
	buf := make([]byte, 0x10000) // 64KB chunks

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
			// Read chunk by chunk
			size := int(mbi.RegionSize)
			if size > 0x100000 {
				size = 0x100000 // Limit to 1MB per region
			}

			// Search in this region
			for offset := 0; offset < size; offset += 0x10000 {
				chunkSize := 0x10000
				if offset+chunkSize > size {
					chunkSize = size - offset
				}
				chunk := buf[:chunkSize]

				var read uintptr
				ret2, _, _ := procReadProcessMemory.Call(
					handle,
					mbi.BaseAddress+uintptr(offset),
					uintptr(unsafe.Pointer(&chunk[0])),
					uintptr(chunkSize),
					uintptr(unsafe.Pointer(&read)),
				)
				if ret2 == 0 || read == 0 {
					continue
				}

				// Search for BSJB in this chunk
				for i := 0; i < int(read)-32; i++ {
					if chunk[i] == 0x42 && chunk[i+1] == 0x4A &&
						chunk[i+2] == 0x53 && chunk[i+3] == 0x42 {

						majorV := binary.LittleEndian.Uint16(chunk[i+4:])
						if majorV != 1 && majorV != 2 {
							continue
						}
						verLen := binary.LittleEndian.Uint32(chunk[i+12:])
						if verLen < 4 || verLen > 60 {
							continue
						}
						if i+16+int(verLen) >= int(read) {
							continue
						}
						ver := string(chunk[i+16 : i+16+int(verLen)])
						if ver[0] != 'v' {
							continue
						}

						// Valid metadata found!
						found++
						regionAddr := mbi.BaseAddress + uintptr(offset) + uintptr(i)
						fmt.Printf("\n  [FOUND #%d] .NET metadata at 0x%x\n", found, regionAddr)
						fmt.Printf("    Version: %s\n", ver)
						fmt.Printf("    Region type: 0x%x (IMAGE=0x1000000, PRIVATE=0x20000)\n", mbi.Type)

						// Parse stream headers
						streamHeaderOff := i + 16 + int(verLen)
						for streamHeaderOff%4 != 0 {
							streamHeaderOff++
						}
						if streamHeaderOff+4 < int(read) {
							numStreams := int(binary.LittleEndian.Uint16(chunk[streamHeaderOff+2:]))
							if numStreams > 0 && numStreams < 20 {
								fmt.Printf("    Streams: %d\n", numStreams)
								sp := streamHeaderOff + 4
								for j := 0; j < numStreams && sp+8 < int(read); j++ {
									off := binary.LittleEndian.Uint32(chunk[sp:])
									sz := binary.LittleEndian.Uint32(chunk[sp+4:])
									sp += 8
									nEnd := sp
									for nEnd < int(read) && chunk[nEnd] != 0 {
										nEnd++
									}
									sName := string(chunk[sp:nEnd])
									fmt.Printf("      %-15s RVA=0x%08x Size=0x%x\n", sName, off, sz)
									nEnd++
									for nEnd%4 != 0 {
										nEnd++
									}
									sp = nEnd
								}
							}
						}

						// Dump this region to file
						dumpRegion(handle, mbi.BaseAddress+uintptr(offset), size, regionAddr)
					}
				}
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}

	if found == 0 {
		fmt.Println("No .NET metadata found in process memory.")
	} else {
		fmt.Printf("\nFound %d .NET metadata regions.\n", found)
	}
}

func dumpRegion(handle uintptr, baseAddr uintptr, size int, metadataAddr uintptr) {
	buf := make([]byte, size)
	var read uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle,
		baseAddr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(size),
		uintptr(unsafe.Pointer(&read)),
	)
	if ret == 0 {
		fmt.Printf("    Failed to dump region\n")
		return
	}

	filename := fmt.Sprintf("metadata_0x%x.bin", metadataAddr)
	os.WriteFile(filename, buf[:read], 0644)
	fmt.Printf("    Dumped to %s (%d bytes)\n", filename, read)
}
