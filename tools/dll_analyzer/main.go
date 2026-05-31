package main

import (
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func main() {
	tradeDir := "E:/trade"
	dllFiles := []string{
		"C4dll.dll",
		"SkyEng.dll",
		"SkyCHT.dll",
		"vic32.dll",
		"ZipArchive.dll",
	}

	for _, dllName := range dllFiles {
		path := filepath.Join(tradeDir, dllName)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			fmt.Printf("\n=== %s: NOT FOUND ===\n\n", dllName)
			continue
		}

		fmt.Printf("\n%s\n", strings.Repeat("=", 60))
		fmt.Printf("=== %s ===\n", dllName)
		fmt.Printf("%s\n\n", strings.Repeat("=", 60))

		// Read raw bytes
		rawData, err := os.ReadFile(path)
		if err != nil {
			fmt.Printf("Error reading file: %v\n\n", err)
			continue
		}
		fmt.Printf("文件大小: %d bytes (%.2f MB)\n\n", len(rawData), float64(len(rawData))/1024/1024)

		// Parse PE
		f, err := pe.Open(path)
		if err != nil {
			fmt.Printf("PE解析错误: %v\n", err)
			continue
		}

		// PE Header info
		fmt.Printf("--- PE 头信息 ---\n")
		fmt.Printf("  Machine: %s\n", machineName(f.FileHeader.Machine))
		fmt.Printf("  Sections: %d\n", f.FileHeader.NumberOfSections)
		fmt.Printf("  TimeDateStamp: 0x%x\n", f.FileHeader.TimeDateStamp)
		fmt.Printf("  Characteristics: 0x%x\n", f.FileHeader.Characteristics)

		// Optional header
		if opt, ok := f.OptionalHeader.(*pe.OptionalHeader64); ok {
			fmt.Printf("  Type: PE32+ (64-bit)\n")
			fmt.Printf("  ImageBase: 0x%x\n", opt.ImageBase)
			fmt.Printf("  EntryPoint: 0x%x\n", opt.AddressOfEntryPoint)
		} else if opt, ok := f.OptionalHeader.(*pe.OptionalHeader32); ok {
			fmt.Printf("  Type: PE32 (32-bit)\n")
			fmt.Printf("  ImageBase: 0x%x\n", opt.ImageBase)
			fmt.Printf("  EntryPoint: 0x%x\n", opt.AddressOfEntryPoint)
		}

		// Sections
		fmt.Printf("\n--- 节区信息 ---\n")
		for _, sec := range f.Sections {
			fmt.Printf("  %-10s  VirtSize: 0x%06x  RawAddr: 0x%06x  RawSize: 0x%06x  Chars: 0x%08x\n",
				secName(sec), sec.VirtualSize, sec.Offset, sec.Size, sec.Characteristics)
		}

		// Import DLLs - manual parsing
		fmt.Printf("\n--- 导入的 DLL ---\n")
		importDLLs := extractImportDLLs(rawData, f)
		if len(importDLLs) > 0 {
			for _, dll := range importDLLs {
				fmt.Printf("  %s\n", dll)
			}
		} else {
			// Fallback: search for .dll strings in .rdata section
			for _, sec := range f.Sections {
				name := secName(sec)
				if name == ".rdata" {
					secData := rawData[sec.Offset : sec.Offset+sec.Size]
					dllRe := regexp.MustCompile(`[a-zA-Z0-9_-]+\.dll`)
					matches := dllRe.FindAllString(string(secData), -1)
					seen := make(map[string]bool)
					for _, m := range matches {
						lower := strings.ToLower(m)
						if !seen[lower] {
							fmt.Printf("  %s\n", m)
							seen[lower] = true
						}
					}
				}
			}
		}

		// Extract strings and search for crypto/network patterns
		fmt.Printf("\n--- 密码学/网络相关字符串 ---\n")
		cryptoPatterns := []*regexp.Regexp{
			regexp.MustCompile(`(?i)(encrypt|decrypt|cipher|crypto|crypt)`),
			regexp.MustCompile(`(?i)(aes|des\b|rc4|tea\b|xor|blowfish)`),
			regexp.MustCompile(`(?i)(md5|sha1|sha256|sha512|hash)`),
			regexp.MustCompile(`(?i)(password|passwd|passw|auth|authoriz)`),
			regexp.MustCompile(`(?i)(keygen|license|serial|token)`),
			regexp.MustCompile(`(?i)(tcp|socket|connect|send|recv|wsa)`),
			regexp.MustCompile(`(?i)(ssl|tls|https|cert)`),
			regexp.MustCompile(`(?i)(savekey|snzp|private)`),
			regexp.MustCompile(`(?i)(101\.245|6666)`),
		}

		strings := extractStrings(rawData, 5)
		found := false
		for _, s := range strings {
			for _, pat := range cryptoPatterns {
				if pat.MatchString(s.Str) {
					fmt.Printf("  0x%06x: %s\n", s.Offset, s.Str)
					found = true
					break
				}
			}
		}
		if !found {
			fmt.Printf("  (未找到相关字符串)\n")
		}

		// Search for key-like byte patterns (16, 32 byte sequences that could be keys)
		fmt.Printf("\n--- 可能的硬编码密钥/常量 ---\n")
		findPossibleKeys(rawData)

		// Check if it's a .NET assembly
		fmt.Printf("\n--- .NET 检测 ---\n")
		if isDotNet(rawData) {
			fmt.Printf("  检测到 .NET 程序集!\n")
		} else {
			fmt.Printf("  非 .NET 程序集 (原生 PE)\n")
		}

		f.Close()
		fmt.Println()
	}
}

type StringEntry struct {
	Offset int
	Str    string
}

func extractStrings(data []byte, minLen int) []StringEntry {
	var result []StringEntry
	var current strings.Builder
	startOff := 0

	for i := 0; i < len(data); i++ {
		c := data[i]
		if c >= 0x20 && c < 0x7F {
			if current.Len() == 0 {
				startOff = i
			}
			current.WriteByte(c)
		} else {
			if current.Len() >= minLen {
				result = append(result, StringEntry{Offset: startOff, Str: current.String()})
			}
			current.Reset()
		}
	}
	return result
}

func findPossibleKeys(data []byte) {
	// Look for 16-byte and 32-byte aligned blocks of non-zero data
	// that could be AES keys, IVs, or other crypto constants
	keySizes := []int{16, 32}
	for _, size := range keySizes {
		for i := 0; i < len(data)-size; i += 16 {
			block := data[i : i+size]
			allNonZero := true
			hasPattern := false
			for _, b := range block {
				if b == 0 {
					allNonZero = false
				}
			}
			// Check if it's a repeating pattern (like 0x01020304...)
			for j := 1; j < size; j++ {
				if block[j] != block[j-1]+1 {
					hasPattern = true
					break
				}
			}
			if allNonZero && hasPattern && size <= 32 {
				// Check if adjacent blocks are also non-zero (skip if too many)
				nonZeroNeighbors := 0
				for j := i - 16; j >= 0 && j < i; j -= 16 {
					neighbor := data[j : j+16]
					allNz := true
					for _, b := range neighbor {
						if b == 0 {
							allNz = false
						}
					}
					if allNz {
						nonZeroNeighbors++
					} else {
						break
					}
				}
				if nonZeroNeighbors >= 2 && nonZeroNeighbors <= 10 {
					// Could be a key block
					hex := fmt.Sprintf("% 02x", block)
					// Check if near interesting strings
					fmt.Printf("  [0x%06x] (%d bytes): %s...\n", i, size, hex[:47])
				}
			}
		}
	}
}

func isDotNet(data []byte) bool {
	// Check for .NET metadata directory in PE optional header
	if len(data) < 0x100 {
		return false
	}

	// Read e_lfanew
	e_lfanew := binary.LittleEndian.Uint32(data[0x3C:])
	if int(e_lfanew)+6 >= len(data) {
		return false
	}

	// Check PE signature
	if string(data[e_lfanew:e_lfanew+4]) != "PE\x00\x00" {
		return false
	}

	// Optional header starts at e_lfanew + 24
	optOff := int(e_lfanew) + 24
	if optOff+4 >= len(data) {
		return false
	}

	magic := binary.LittleEndian.Uint16(data[optOff:])
	var numDataDirs int
	var dataDirOff int

	if magic == 0x10B { // PE32
		numDataDirs = int(binary.LittleEndian.Uint16(data[optOff+224:]))
		dataDirOff = optOff + 224 + 2
	} else if magic == 0x20B { // PE32+
		numDataDirs = int(binary.LittleEndian.Uint16(data[optOff+240:]))
		dataDirOff = optOff + 240 + 2
	} else {
		return false
	}

	// CLR header is data directory entry 14 (COM descriptor)
	if numDataDirs > 14 {
		clrOff := dataDirOff + 14*8
		if clrOff+8 <= len(data) {
			rva := binary.LittleEndian.Uint32(data[clrOff:])
			size := binary.LittleEndian.Uint32(data[clrOff+4:])
			return rva != 0 && size != 0
		}
	}
	return false
}

func extractImportDLLs(rawData []byte, f *pe.File) []string {
	// Manual import table parsing
	if len(rawData) < 0x100 {
		return nil
	}

	e_lfanew := binary.LittleEndian.Uint32(rawData[0x3C:])
	optOff := int(e_lfanew) + 24
	if optOff+4 >= len(rawData) {
		return nil
	}

	magic := binary.LittleEndian.Uint16(rawData[optOff:])
	var dataDirOff, numDataDirs int
	if magic == 0x10B {
		numDataDirs = int(binary.LittleEndian.Uint16(rawData[optOff+224:]))
		dataDirOff = optOff + 224 + 2
	} else if magic == 0x20B {
		numDataDirs = int(binary.LittleEndian.Uint16(rawData[optOff+240:]))
		dataDirOff = optOff + 240 + 2
	} else {
		return nil
	}

	if numDataDirs < 2 {
		return nil
	}

	// Import directory is entry 1
	impRVA := binary.LittleEndian.Uint32(rawData[dataDirOff+1*8:])
	impSize := binary.LittleEndian.Uint32(rawData[dataDirOff+1*8+4:])
	if impRVA == 0 || impSize == 0 {
		return nil
	}

	// Convert RVA to file offset
	impOffset := rvaToFileOffset(f, impRVA)
	if impOffset == 0 || int(impOffset) >= len(rawData) {
		return nil
	}

	var result []string
	// Each import directory entry is 20 bytes
	for i := 0; i < int(impSize)/20; i++ {
		entryOff := int(impOffset) + i*20
		if entryOff+20 > len(rawData) {
			break
		}
		nameRVA := binary.LittleEndian.Uint32(rawData[entryOff+12:])
		if nameRVA == 0 {
			break
		}
		nameOff := int(rvaToFileOffset(f, nameRVA))
		if nameOff == 0 || nameOff >= len(rawData) {
			continue
		}
		// Read DLL name
		nameEnd := nameOff
		for nameEnd < len(rawData) && rawData[nameEnd] != 0 {
			nameEnd++
		}
		dllName := string(rawData[nameOff:nameEnd])
		if dllName != "" {
			result = append(result, dllName)
		}
	}
	return result
}

func rvaToFileOffset(f *pe.File, rva uint32) uint32 {
	for _, sec := range f.Sections {
		if rva >= sec.VirtualAddress && rva < sec.VirtualAddress+sec.Size {
			return rva - sec.VirtualAddress + sec.Offset
		}
	}
	return 0
}
func machineName(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_I386:
		return "i386 (x86)"
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "AMD64 (x64)"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "ARM64"
	default:
		return fmt.Sprintf("0x%x", m)
	}
}

func secName(sec *pe.Section) string {
	name := strings.TrimSpace(sec.Name)
	if name == "" {
		return "(empty)"
	}
	return name
}
