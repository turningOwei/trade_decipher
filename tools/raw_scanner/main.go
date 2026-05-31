package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess  = modKernel32.NewProc("OpenProcess")
	procCloseHandle  = modKernel32.NewProc("CloseHandle")
	procReadProcess  = modKernel32.NewProc("ReadProcessMemory")
	procVirtualQuery = modKernel32.NewProc("VirtualQueryEx")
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
		fmt.Println("Usage: raw_scanner <pid>")
		return
	}

	fmt.Printf("=== Raw Memory Scanner ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// Step 1: Walk the full 32-bit address space with VirtualQueryEx
	fmt.Println("--- Walking address space ---")

	type RawRegion struct {
		Base   uintptr
		Size   uintptr
		State  uint32
		Prot   uint32
		Type   uint32
		AllocB uintptr
		Data   []byte
	}

	var allRegions []RawRegion
	var committedRegions []RawRegion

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

		typeName := "?"
		switch mbi.Type {
		case 0x01000000:
			typeName = "IMAGE"
		case 0x00020000:
			typeName = "PRIVATE"
		case 0x00040000:
			typeName = "MAPPED"
		}

		if mbi.State == MEM_COMMIT {
			protName := ""
			switch mbi.Protect {
			case 0x01:
				protName = "NOACCESS"
			case 0x02:
				protName = "READONLY"
			case 0x04:
				protName = "READWRITE"
			case 0x10:
				protName = "EXECUTE"
			case 0x20:
				protName = "EXEC_READ"
			case 0x40:
				protName = "EXEC_READWRITE"
			case 0x80:
				protName = "EXEC_WRITECOPY"
			default:
				protName = fmt.Sprintf("0x%x", mbi.Protect)
			}

			fmt.Printf("  VA 0x%08x size 0x%08x type %-7s prot %s\n",
				mbi.BaseAddress, mbi.RegionSize, typeName, protName)

			// Try to read
			if mbi.Protect&0xE0 != 0 || mbi.Protect == 0x02 || mbi.Protect == 0x04 {
				size := int(mbi.RegionSize)
				if size > 0x200000 {
					size = 0x200000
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
					region := RawRegion{
						Base: mbi.BaseAddress,
						Size: mbi.RegionSize,
						State: mbi.State,
						Prot: mbi.Protect,
						Type: mbi.Type,
						AllocB: mbi.AllocationBase,
						Data: buf,
					}
					committedRegions = append(committedRegions, region)

					// Search for key strings
					for _, target := range []string{
						"snzp", "SAVEKEY", "GEDEBD", "GEDEBDDEJDGDCECEAAPL",
						"DES part", "encrypt", "decrypt", "key_sched",
						"CryptDeriveKey", "CryptEncrypt", "CryptDecrypt",
						"Authorization", "password", "Password",
						"101.245.71.27", "6666",
					} {
						idx := bytes.Index(buf, []byte(target))
						if idx >= 0 {
							foundAddr := mbi.BaseAddress + uintptr(idx)
							fmt.Printf("    *** FOUND '%s' at 0x%08x ***\n", target, foundAddr)
							// Show hex context
							ctxStart := idx - 16
							if ctxStart < 0 {
								ctxStart = 0
							}
							ctxEnd := idx + len(target) + 64
							if ctxEnd > len(buf) {
								ctxEnd = len(buf)
							}
							ctx := buf[ctxStart:ctxEnd]
							// Hex dump
							for i := 0; i < len(ctx); i += 16 {
								end := i + 16
								if end > len(ctx) {
									end = len(ctx)
								}
								chunk := ctx[i:end]
								hStr := hex.EncodeToString(chunk)
								aStr := ""
								for _, b := range chunk {
									if b >= 0x20 && b < 0x7F {
										aStr += string(rune(b))
									} else {
										aStr += "."
									}
								}
								fmt.Printf("      0x%08x: %-48s %s\n",
									mbi.BaseAddress+uintptr(ctxStart)+uintptr(i),
									hStr, aStr)
							}

							// Save the full region
							outPath := fmt.Sprintf("f:/code/trade_decipher/data/raw_region_%s_0x%08x.bin",
								target, uint32(mbi.BaseAddress))
							os.WriteFile(outPath, buf, 0644)
							fmt.Printf("      => Saved %d bytes to %s\n", len(buf), outPath)
						}
					}
				} else {
					fmt.Printf("    (read failed)\n")
				}
			}
		}

		allRegions = append(allRegions, RawRegion{
			Base: mbi.BaseAddress,
			Size: mbi.RegionSize,
			Type: mbi.Type,
			State: mbi.State,
			Prot: mbi.Protect,
			AllocB: mbi.AllocationBase,
		})

		nextAddr := mbi.BaseAddress + mbi.RegionSize
		if nextAddr <= addr {
			addr += 0x1000
		} else {
			addr = nextAddr
		}
	}

	fmt.Printf("\nTotal regions: %d\n", len(allRegions))
	fmt.Printf("Committed regions read: %d\n", len(committedRegions))

	// Count by type
	typeCounts := make(map[string]int)
	for _, r := range allRegions {
		name := "?"
		switch r.Type {
		case 0x01000000:
			name = "IMAGE"
		case 0x00020000:
			name = "PRIVATE"
		case 0x00040000:
			name = "MAPPED"
		}
		typeCounts[name]++
	}
	for name, count := range typeCounts {
		fmt.Printf("  %s: %d regions\n", name, count)
	}

	fmt.Println("\n=== Done ===")
}
