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

func main() {
	pid := uint32(13788)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}

	fmt.Printf("=== isky.exe 完整脱壳工具 ===\n")
	fmt.Printf("PID: %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// Step 1: Read first 4KB to find PE header
	fmt.Println("Step 1: 读取 DOS+PE 头部...")
	dosHeader := make([]byte, 4096)
	if !readMemory(handle, 0x00400000, dosHeader) {
		fmt.Println("读取 DOS 头部失败")
		return
	}

	if dosHeader[0] != 'M' || dosHeader[1] != 'Z' {
		fmt.Println("不是有效的 PE 文件 (缺少 MZ 标记)")
		return
	}
	fmt.Println("  MZ 标记: OK")

	peOffset := binary.LittleEndian.Uint32(dosHeader[0x3C:0x40])
	fmt.Printf("  PE Header 偏移: 0x%08X\n", peOffset)

	// Read from 0x00400000 to 0x00400000 + peOffset + enough for full headers
	readSize := peOffset + 256 // PE sig + COFF + Optional header
	if readSize > 4096 {
		readSize = 4096
	}

	peSig := dosHeader[peOffset : peOffset+4]
	if peSig[0] != 'P' || peSig[1] != 'E' || peSig[2] != 0 || peSig[3] != 0 {
		fmt.Printf("不是有效的 PE 标记: %02x %02x %02x %02x\n", peSig[0], peSig[1], peSig[2], peSig[3])
		return
	}
	fmt.Println("  PE 标记: OK")

	// COFF header at peOffset+4
	coffBase := peOffset + 4
	machine := binary.LittleEndian.Uint16(dosHeader[coffBase : coffBase+2])
	numSections := binary.LittleEndian.Uint16(dosHeader[coffBase+2 : coffBase+4])
	timeDate := binary.LittleEndian.Uint32(dosHeader[coffBase+4 : coffBase+8])
	optionalHeaderSize := binary.LittleEndian.Uint16(dosHeader[coffBase+16 : coffBase+18])

	fmt.Printf("  Machine: 0x%X (%s)\n", machine, func() string {
		if machine == 0x014C {
			return "i386 (32-bit)"
		}
		return "unknown"
	}())
	fmt.Printf("  节区数量: %d\n", numSections)
	fmt.Printf("  TimeDateStamp: 0x%08X\n", timeDate)
	fmt.Printf("  Optional Header 大小: %d bytes (0x%X)\n", optionalHeaderSize, optionalHeaderSize)

	// Optional header at peOffset+4+20 = peOffset+24
	optBase := peOffset + 24
	if optBase+uint32(optionalHeaderSize) > uint32(len(dosHeader)) {
		// Need to read more
		fmt.Println("  需要读取更多数据...")
	}

	magic := binary.LittleEndian.Uint16(dosHeader[optBase : optBase+2])
	sizeOfImage := binary.LittleEndian.Uint32(dosHeader[optBase+56 : optBase+60])
	imageBase := binary.LittleEndian.Uint32(dosHeader[optBase+28 : optBase+32])
	addressOfEntryPoint := binary.LittleEndian.Uint32(dosHeader[optBase+16 : optBase+20])

	fmt.Printf("  Magic: 0x%X (%s)\n", magic, func() string {
		if magic == 0x10B {
			return "PE32"
		}
		return "unknown"
	}())
	fmt.Printf("  ImageBase: 0x%08X\n", imageBase)
	fmt.Printf("  AddressOfEntryPoint: 0x%08X (VA)\n", addressOfEntryPoint)
	fmt.Printf("  SizeOfImage: 0x%08X (%d bytes)\n", sizeOfImage, sizeOfImage)

	if sizeOfImage < 0x100000 || sizeOfImage > 0x2000000 {
		fmt.Printf("  SizeOfImage 异常 (0x%X), 使用 MEM_IMAGE 区域大小...\n", sizeOfImage)
		// Fall back to scanning MEM_IMAGE regions
	}

	// Step 2: Scan MEM_IMAGE regions to determine true image size
	fmt.Println("\nStep 2: 扫描 MEM_IMAGE 区域...")
	var mbi MEMORY_BASIC_INFORMATION
	var totalImageSize uintptr
	var firstImageBase uintptr

	addr := uintptr(0x00400000)
	endAddr := uintptr(0x02000000) // 32-bit process typical range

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
		if mbi.Type == MEM_IMAGE {
			if firstImageBase == 0 {
				firstImageBase = mbi.BaseAddress
			}
			totalImageSize += mbi.RegionSize
			fmt.Printf("  MEM_IMAGE: VA 0x%08X Size: 0x%06X\n", mbi.BaseAddress, mbi.RegionSize)
		}
		addr = mbi.BaseAddress + mbi.RegionSize
	}

	fmt.Printf("  总 IMAGE 大小: 0x%X (%d bytes, %.1f MB)\n",
		totalImageSize, totalImageSize, float64(totalImageSize)/(1024*1024))

	// Use the larger of SizeOfImage or scanned size
	trueSize := sizeOfImage
	if uint32(totalImageSize) > trueSize {
		trueSize = uint32(totalImageSize)
	}

	// Step 3: Dump full image
	fmt.Printf("\nStep 3: 完整 dump (0x%X bytes)...\n", trueSize)
	if trueSize > 0x10000000 {
		fmt.Println("Size too large, capping at 16MB")
		trueSize = 0x10000000
	}

	imageBuf := make([]byte, trueSize)
	if !readMemory(handle, 0x00400000, imageBuf) {
		fmt.Println("读取完整镜像失败")
		return
	}

	// Count non-zero bytes
	nonZero := 0
	for _, b := range imageBuf {
		if b != 0 {
			nonZero++
		}
	}
	fmt.Printf("  非零字节: %d / %d (%.1f%%)\n", nonZero, trueSize, float64(nonZero)/float64(trueSize)*100)

	outPath := "f:/code/trade_decipher/data/isky_unpacked.exe"
	err = os.WriteFile(outPath, imageBuf, 0644)
	if err != nil {
		fmt.Printf("写入文件失败: %v\n", err)
		return
	}
	fmt.Printf("  已保存脱壳镜像到: %s (%d bytes)\n", outPath, trueSize)

	// Step 4: Parse and dump sections
	fmt.Println("\nStep 4: 节区解析...")
	sectionTableOffset := optBase + uint32(optionalHeaderSize)

	for i := uint16(0); i < numSections; i++ {
		off := sectionTableOffset + uint32(i)*40
		if int(off)+40 > len(dosHeader) {
			// Need to read more of the PE header
			moreHeader := make([]byte, 40)
			readMemory(handle, 0x00400000+off, moreHeader)
			// Continue with what we have
		}
		if int(off)+40 > len(dosHeader) {
			fmt.Printf("  节区 %d: 数据不足 (off=0x%X)\n", i, off)
			continue
		}

		nameBytes := dosHeader[off : off+8]
		name := ""
		for _, b := range nameBytes {
			if b == 0 {
				break
			}
			name += string(rune(b))
		}

		vSize := binary.LittleEndian.Uint32(dosHeader[off+8 : off+12])
		vAddr := binary.LittleEndian.Uint32(dosHeader[off+12 : off+16])
		rawSize := binary.LittleEndian.Uint32(dosHeader[off+16 : off+20])
		rawOffset := binary.LittleEndian.Uint32(dosHeader[off+20 : off+24])
		chars := binary.LittleEndian.Uint32(dosHeader[off+36 : off+40])

		fmt.Printf("  [%2d] %-8s VA:0x%08X VSize:0x%06X RawOff:0x%06X RawSize:0x%06X Chars:0x%08X\n",
			i, name, vAddr, vSize, rawOffset, rawSize, chars)

		// Dump code sections
		if vSize > 0 && vSize < 0x800000 && (chars&0x20000000) != 0 { // IMAGE_SCN_MEM_EXECUTE
			secBuf := make([]byte, vSize)
			if readMemory(handle, 0x00400000+vAddr, secBuf) {
				secPath := fmt.Sprintf("f:/code/trade_decipher/data/sec_%s.bin", name)
				os.WriteFile(secPath, secBuf, 0644)
				fmt.Printf("       -> 已保存到 sec_%s.bin (%d bytes)\n", name, vSize)
			}
		}
	}

	// Step 5: Dump PRIVATE memory regions
	fmt.Println("\nStep 5: PRIVATE 内存区域 (.DY2 数据等)...")
	addr = uintptr(0x04f00000)
	endAddr = uintptr(0x05000000)

	for addr < endAddr {
		ret, _, _ := procVirtualQuery.Call(
			handle, addr,
			uintptr(unsafe.Pointer(&mbi)),
			unsafe.Sizeof(mbi),
		)
		if ret == 0 {
			break
		}

		if mbi.RegionSize > 0 && mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE {
			size := int(mbi.RegionSize)
			if size >= 0x1000 {
				fmt.Printf("  PRIVATE: VA 0x%08X Size: 0x%06X (%d KB) Protect: 0x%02X\n",
					mbi.BaseAddress, mbi.RegionSize, size/1024, mbi.Protect)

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
					regionPath := fmt.Sprintf("f:/code/trade_decipher/data/mem_0x%08x.bin", mbi.BaseAddress)
					os.WriteFile(regionPath, buf, 0644)
					fmt.Printf("    -> 已保存到 %s (%d bytes)\n", regionPath, read)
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

	fmt.Println("\n=== 脱壳完成 ===")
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
