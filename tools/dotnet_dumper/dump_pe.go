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
	modKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess   = modKernel32.NewProc("OpenProcess")
	procCloseHandle   = modKernel32.NewProc("CloseHandle")
	procVirtualQuery  = modKernel32.NewProc("VirtualQueryEx")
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

type PESection struct {
	Name    string
	VirtOff uint32
	Size    uint32
	RawOff  uint32
}

func main() {
	pid := uint32(34928)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}

	fmt.Printf("Dumping PID %d...\n", pid)

	handle, _, _ := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Println("Failed to open process. Run as Administrator.")
		return
	}
	defer procCloseHandle.Call(handle)
	fmt.Println("Process opened.")

	// Find the main PE image base (typically 0x00400000 for exe or 0x10000000 for dll)
	// Scan for the first MZ header that's a valid PE
	targets := []uintptr{0x00400000, 0x10000000}
	for _, base := range targets {
		dumpModule(handle, base, fmt.Sprintf("isky_base_0x%x_dump.exe", base))
	}

	// Also scan all MEM_IMAGE regions
	fmt.Println("\nScanning for MEM_IMAGE regions...")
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
			addr += 0x10000
			continue
		}

		if mbi.State == MEM_COMMIT && mbi.Type == 0x1000000 { // MEM_IMAGE
			// Check if it's a PE
			buf := make([]byte, 0x1000)
			err := readMemory(handle, mbi.AllocationBase, buf)
			if err == nil && buf[0] == 'M' && buf[1] == 'Z' {
				e_lfanew := binary.LittleEndian.Uint32(buf[0x3C:])
				if int(e_lfanew)+4 < len(buf) && buf[e_lfanew] == 'P' && buf[e_lfanew+1] == 'E' {
					magic := binary.LittleEndian.Uint16(buf[e_lfanew+24:])
					if magic == 0x10B || magic == 0x20B {
						fmt.Printf("  Found PE at 0x%x (%s)\n", mbi.AllocationBase, func() string {
							if magic == 0x10B {
								return "PE32"
							}
							return "PE32+"
						}())

						// Skip known system DLLs (check for common base addresses)
						if mbi.AllocationBase >= 0x70000000 {
							// Could be system DLLs, skip
							continue
						}

						// Dump this module
						dumpModule(handle, mbi.AllocationBase, fmt.Sprintf("module_0x%x.dll", mbi.AllocationBase))
					}
				}
			}
		}

		addr = mbi.BaseAddress + mbi.RegionSize
		if mbi.RegionSize == 0 {
			addr += 0x1000
		}
	}

	fmt.Println("\nDone. Use dnSpy to open the dumped files.")
}

func dumpModule(handle uintptr, base uintptr, filename string) {
	// Read the PE header to get section info
	buf := make([]byte, 0x2000)
	err := readMemory(handle, base, buf)
	if err != nil {
		return
	}

	if buf[0] != 'M' || buf[1] != 'Z' {
		return
	}

	e_lfanew := binary.LittleEndian.Uint32(buf[0x3C:])
	if int(e_lfanew)+4 >= len(buf) || buf[e_lfanew] != 'P' || buf[e_lfanew+1] != 'E' {
		return
	}

	magic := binary.LittleEndian.Uint16(buf[e_lfanew+24:])
	if magic != 0x10B && magic != 0x20B {
		return
	}

	// Get image size from optional header
	var imageSize uint32
	if magic == 0x10B {
		imageSize = binary.LittleEndian.Uint32(buf[e_lfanew+80:])
	} else {
		imageSize = binary.LittleEndian.Uint32(buf[e_lfanew+96:])
	}

	numSections := binary.LittleEndian.Uint16(buf[e_lfanew+6:])

	fmt.Printf("  %s: Size=0x%x (%d), Sections=%d\n", filename, imageSize, imageSize, numSections)
	if imageSize == 0 || imageSize > 0x20000000 {
		fmt.Printf("    Skipping (invalid size)\n")
		return
	}

	// Read the entire module
	moduleBuf := make([]byte, imageSize)
	totalRead := 0
	for i := uint32(0); i < imageSize; i += 0x1000 {
		chunkSize := uint32(imageSize) - i
		if chunkSize > 0x1000 {
			chunkSize = 0x1000
		}
		chunk := make([]byte, chunkSize)
		err := readMemory(handle, base+uintptr(i), chunk)
		if err == nil {
			copy(moduleBuf[i:], chunk)
			totalRead += int(chunkSize)
		}
	}

	fmt.Printf("    Read %d/%d bytes\n", totalRead, imageSize)

	// Fix section raw pointers (in memory dump, VirtualAddress = RawAddress)
	sectionOff := int(e_lfanew) + 24 + int(binary.LittleEndian.Uint16(buf[e_lfanew+20:]))
	for i := 0; i < int(numSections) && sectionOff+40 <= len(moduleBuf); i++ {
		secOff := sectionOff + i*40
		// Read section virtual address and size
		virtOff := binary.LittleEndian.Uint32(moduleBuf[secOff+12:])
		virtSize := binary.LittleEndian.Uint32(moduleBuf[secOff+8:])
		// Fix the raw pointer to match virtual address
		binary.LittleEndian.PutUint32(moduleBuf[secOff+20:], virtOff)
		binary.LittleEndian.PutUint32(moduleBuf[secOff+16:], virtSize)
	}

	err = os.WriteFile(filename, moduleBuf, 0644)
	if err != nil {
		fmt.Printf("    Write error: %v\n", err)
		return
	}
	fmt.Printf("    => Saved to %s\n", filename)

	// Check for CLR header
	if magic == 0x10B {
		numDataDirs := int(binary.LittleEndian.Uint16(buf[e_lfanew+224:]))
		if numDataDirs > 14 {
			dataDirOff := int(e_lfanew) + 226
			clrRVA := binary.LittleEndian.Uint32(buf[dataDirOff+14*8:])
			clrSize := binary.LittleEndian.Uint32(buf[dataDirOff+14*8+4:])
			if clrRVA != 0 && clrSize != 0 {
				fmt.Printf("    => .NET Assembly! (CLR RVA=0x%x, Size=0x%x)\n", clrRVA, clrSize)
			}
		}
	}
}

func readMemory(handle uintptr, addr uintptr, buf []byte) error {
	var bytesRead uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle,
		addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ret == 0 {
		return fmt.Errorf("ReadProcessMemory failed at 0x%x", addr)
	}
	// Check if we found MZ header
	if len(buf) > 0x100 && buf[0] == 'M' && buf[1] == 'Z' {
		// Check for PE signature
		e_lfanew := binary.LittleEndian.Uint32(buf[0x3C:])
		if int(e_lfanew)+4 < len(buf) && buf[e_lfanew] == 'P' && buf[e_lfanew+1] == 'E' {
			return nil
		}
		// Check for .NET metadata stream nearby
		if bytes.Contains(buf, []byte("#~")) {
			return nil
		}
	}
	return nil
}
