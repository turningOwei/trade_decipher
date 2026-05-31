package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	path := "f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe"
	if len(os.Args) >= 2 {
		path = os.Args[1]
	}

	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("Read error: %v\n", err)
		return
	}

	fmt.Printf("File: %s (%d bytes)\n\n", path, len(data))

	// The CLR data directory was zeroed by the packer on disk.
	// But the packer should have written a valid CLR directory at the correct
	// PE data directory offset before patching the entry point.
	// Let's check if the data directory at offset e_lfanew + 226 + 14*8 was
	// patched or not.

	e_lfanew := binary.LittleEndian.Uint32(data[0x3C:])
	fmt.Printf("PE header at 0x%x\n", e_lfanew)
	magic := binary.LittleEndian.Uint16(data[e_lfanew+24:])
	fmt.Printf("Magic: 0x%x (PE32)\n", magic)

	// Check number of data directories field
	numDirs := binary.LittleEndian.Uint16(data[e_lfanew+224:])
	fmt.Printf("Number of data directories: %d\n", numDirs)

	// In a valid PE, should be 16. If 0, the entire data directory array is zeroed.
	if numDirs == 0 {
		fmt.Println("\nData directory count is 0 - packer zeroed the entire data directory array.")
		fmt.Println("The CLR header exists in memory but was cleared from this dump.")
		fmt.Println("\nThis means: the memory dump captured the process AFTER the packer")
		fmt.Println("decrypted the code into memory, but the CLR data directory field")
		fmt.Println("in the PE header was already zeroed by the packer.")
		fmt.Println("\nThe .NET CLR metadata is at a different RVA that we need to find.")
	}

	// Strategy: scan for valid .NET metadata signature (BSJB) with proper version string
	fmt.Println("\n--- Scanning for .NET metadata (BSJB) with validation ---")
	count := 0
	for i := 0; i < len(data)-32; i++ {
		// BSJB signature
		if data[i] != 0x42 || data[i+1] != 0x4A || data[i+2] != 0x53 || data[i+3] != 0x42 {
			continue
		}
		majorV := binary.LittleEndian.Uint16(data[i+4:])
		minorV := binary.LittleEndian.Uint16(data[i+6:])
		_ = minorV
		if majorV != 1 && majorV != 2 {
			continue
		}
		verLen := binary.LittleEndian.Uint32(data[i+12:])
		if verLen < 4 || verLen > 60 {
			continue
		}
		if int(i)+16+int(verLen) >= len(data) {
			continue
		}
		ver := string(data[i+16 : i+16+int(verLen)])
		// Version should look like "v2.0.50727" or "v4.0.30319"
		if ver[0] != 'v' {
			continue
		}
		// Check stream headers follow
		streamHeaderOff := i + 16 + int(verLen)
		// Align to 4
		for streamHeaderOff%4 != 0 {
			streamHeaderOff++
		}
		if streamHeaderOff+4 >= len(data) {
			continue
		}
		reserved := binary.LittleEndian.Uint32(data[streamHeaderOff:])
		numStreams := int(binary.LittleEndian.Uint16(data[streamHeaderOff+2:]))
		if numStreams < 3 || numStreams > 10 {
			continue
		}

		count++
		fmt.Printf("\n  [FOUND #%d] .NET metadata at offset 0x%x\n", count, i)
		fmt.Printf("    Version: %s\n", ver)
		fmt.Printf("    Streams: %d (reserved=0x%x)\n", numStreams, reserved)

		// Parse stream names
		sp := streamHeaderOff + 4
		for j := 0; j < numStreams && sp+8 < len(data); j++ {
			off := binary.LittleEndian.Uint32(data[sp:])
			sz := binary.LittleEndian.Uint32(data[sp+4:])
			sp += 8
			nEnd := sp
			for nEnd < len(data) && data[nEnd] != 0 {
				nEnd++
			}
			sName := string(data[sp:nEnd])
			fmt.Printf("    Stream: %-15s RVA=0x%08x Size=0x%x\n", sName, off, sz)
			nEnd++
			for nEnd%4 != 0 {
				nEnd++
			}
			sp = nEnd
		}
	}

	if count == 0 {
		fmt.Println("  No valid .NET metadata found.")
		fmt.Println("\n  Possible reasons:")
		fmt.Println("  1. The memory dump captured the packed PE image, not the runtime CLR image")
		fmt.Println("  2. The CLR metadata is loaded at a different memory region")
		fmt.Println("  3. The .NET runtime loads the metadata separately from the PE image")
		fmt.Println("\n  Next step: use dnSpy to open the dump file manually, or dump the")
		fmt.Println("  process again after the CLR has fully loaded the assembly.")
	}
}

func dumpRawStrings(data []byte, minLen int, maxCount int) {
	fmt.Printf("\n--- Raw strings (minLen=%d) ---\n", minLen)
	count := 0
	var current []byte
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c >= 0x20 && c < 0x7F {
			current = append(current, c)
		} else {
			if len(current) >= minLen {
				s := string(current)
				if bytes.Contains(bytes.ToLower(current), []byte("encrypt")) ||
					bytes.Contains(bytes.ToLower(current), []byte("des")) ||
					bytes.Contains(bytes.ToLower(current), []byte("crypto")) ||
					bytes.Contains(bytes.ToLower(current), []byte("tcp")) ||
					bytes.Contains(bytes.ToLower(current), []byte("socket")) ||
					bytes.Contains(bytes.ToLower(current), []byte("key")) ||
					bytes.Contains(bytes.ToLower(current), []byte("snzp")) {
					fmt.Printf("  0x%06x: %s\n", i-len(current), s)
					count++
					if count >= maxCount {
						return
					}
				}
			}
			current = nil
		}
	}
}
