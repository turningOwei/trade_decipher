package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

func main() {
	path := "f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe"
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("Read error: %v\n", err)
		return
	}

	fmt.Printf("=== Deep Memory Dump Analysis ===\n")
	fmt.Printf("File: %s (%d bytes)\n\n", path, len(data))

	// 1. Section analysis
	fmt.Println("--- PE Section Analysis ---")
	e_lfanew := binary.LittleEndian.Uint32(data[0x3C:])
	magic := binary.LittleEndian.Uint16(data[e_lfanew+24:])
	_ = magic

	coffOff := e_lfanew + 4
	numSections := binary.LittleEndian.Uint16(data[coffOff+2:])
	optHdrSize := binary.LittleEndian.Uint16(data[coffOff+16:])
	secTableOff := e_lfanew + 24 + uint32(optHdrSize)

	fmt.Printf("Number of sections: %d\n", numSections)
	fmt.Printf("Optional header size: %d\n", optHdrSize)

	for i := uint16(0); i < numSections; i++ {
		secOff := int(secTableOff) + int(i)*40
		name := strings.TrimSpace(string(data[secOff : secOff+8]))
		virtSize := binary.LittleEndian.Uint32(data[secOff+8:])
		virtAddr := binary.LittleEndian.Uint32(data[secOff+12:])
		rawSize := binary.LittleEndian.Uint32(data[secOff+16:])
		rawOff := binary.LittleEndian.Uint32(data[secOff+20:])
		chars := binary.LittleEndian.Uint32(data[secOff+36:])

		fmt.Printf("  %-8s VirtAddr=0x%08x VirtSize=0x%x RawOff=0x%x RawSize=0x%x Chars=0x%x\n",
			name, virtAddr, virtSize, rawOff, rawSize, chars)

		// Analyze section content
		if rawOff > 0 && rawSize > 0 && int(rawOff+rawSize) <= len(data) {
			secData := data[rawOff : rawOff+rawSize]
			nonZero := countNonZero(secData)
			fmt.Printf("           %.1f%% non-zero data\n", float64(nonZero)/float64(rawSize)*100)

			// Check for strings in this section
			if name == ".text" || name == ".rdata" || name == ".data" || name == "C4" || name == "SKY" {
				extractInterestingStrings(secData, rawOff)
			}
		}
	}

	// 2. Search for DES/AES constants
	fmt.Println("\n--- Crypto Constants Search ---")
	searchCryptoConstants(data)

	// 3. Search for specific function names
	fmt.Println("\n--- Function Name Search ---")
	searchFunctionNames(data)
}

func countNonZero(data []byte) int {
	count := 0
	for _, b := range data {
		if b != 0 {
			count++
		}
	}
	return count
}

func extractInterestingStrings(data []byte, baseOffset uint32) {
	keywords := []string{
		"encrypt", "decrypt", "cipher", "crypto", "DES", "AES",
		"tcp", "socket", "connect", "send", "recv", "network",
		"key", "password", "secret", "auth", "login",
		"savekey", "snzp", "config", "server", "client",
	}

	current := make([]byte, 0)
	startOff := 0
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c >= 0x20 && c < 0x7F {
			if len(current) == 0 {
				startOff = i
			}
			current = append(current, c)
		} else {
			if len(current) >= 5 {
				s := string(current)
				lower := strings.ToLower(s)
				for _, kw := range keywords {
					if strings.Contains(lower, kw) {
						fmt.Printf("  0x%06x: %s\n", baseOffset+uint32(startOff), s)
						break
					}
				}
			}
			current = nil
		}
	}
}

func searchCryptoConstants(data []byte) {
	// AES S-box
	aesSBox := []byte{0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5}
	idx := bytes.Index(data, aesSBox)
	if idx >= 0 {
		fmt.Printf("  AES S-box found at 0x%x\n", idx)
	}

	// DES S-boxes (S1)
	_ = []byte{
		0x36, 0x39, 0x35, 0x37, 0x33, 0x38, 0x30, 0x31,
		0x34, 0x32, 0x3a, 0x3b, 0x3d, 0x3c, 0x3e, 0x3f,
	}
	// Look for the numeric values instead
	for i := 0; i < len(data)-16; i++ {
		if data[i] == 0x36 && data[i+1] == 0x39 && data[i+2] == 0x35 &&
			data[i+3] == 0x37 && data[i+4] == 0x33 {
			fmt.Printf("  Possible DES S-box at 0x%x\n", i)
			break
		}
	}

	// SSLeay string
	idx = bytes.Index(data, []byte("SSLeay"))
	if idx >= 0 {
		fmt.Printf("  SSLeay string at 0x%x\n", idx)
		// Show context
		start := idx - 20
		if start < 0 {
			start = 0
		}
		end := idx + 60
		if end > len(data) {
			end = len(data)
		}
		fmt.Printf("    Context: %q\n", string(data[start:end]))
	}

	// DES string
	idx = bytes.Index(data, []byte("DES"))
	if idx >= 0 {
		fmt.Printf("  DES string at 0x%x\n", idx)
		start := idx - 20
		if start < 0 {
			start = 0
		}
		end := idx + 60
		if end > len(data) {
			end = len(data)
		}
		fmt.Printf("    Context: %q\n", string(data[start:end]))
	}

	// Rijndael
	idx = bytes.Index(data, []byte("Rijndael"))
	if idx >= 0 {
		fmt.Printf("  Rijndael string at 0x%x\n", idx)
	}

	// crypto
	idx = bytes.Index(data, []byte("crypto"))
	if idx >= 0 {
		fmt.Printf("  crypto string at 0x%x\n", idx)
	}
}

func searchFunctionNames(data []byte) {
	// Search for function name patterns
	names := []string{
		"Encrypt",
		"Decrypt",
		"code4set",
		"encrypt4",
		"decrypt4",
		"hook",
		"Hook",
		"Connect",
		"Socket",
		"Send",
		"Recv",
		"Read",
		"Write",
		"Open",
		"Close",
		"Init",
		"Login",
		"Auth",
	}

	for _, name := range names {
		idx := 0
		for {
			idx = bytes.Index(data[idx:], []byte(name))
			if idx == -1 {
				break
			}
			// Check if it's part of a longer identifier (has alphanumeric before/after)
			pos := idx
			if pos > 0 && (data[pos-1] >= 'a' && data[pos-1] <= 'z' || data[pos-1] >= 'A' && data[pos-1] <= 'Z' || data[pos-1] == '_') {
				pos++
				continue
			}
			after := pos + len(name)
			if after < len(data) && (data[after] >= 'a' && data[after] <= 'z' || data[after] >= 'A' && data[after] <= 'Z' || data[after] == '_' || data[after] >= '0' && data[after] <= '9') {
				// Part of longer name, print the full identifier
				idStart := pos
				idEnd := after
				for idStart > 0 && (data[idStart-1] >= 'a' && data[idStart-1] <= 'z' || data[idStart-1] >= 'A' && data[idStart-1] <= 'Z' || data[idStart-1] == '_' || data[idStart-1] >= '0' && data[idStart-1] <= '9') {
					idStart--
				}
				for idEnd < len(data) && (data[idEnd] >= 'a' && data[idEnd] <= 'z' || data[idEnd] >= 'A' && data[idEnd] <= 'Z' || data[idEnd] == '_' || data[idEnd] >= '0' && data[idEnd] <= '9') {
					idEnd++
				}
				fmt.Printf("  0x%06x: %s\n", idx, string(data[idStart:idEnd]))
			} else {
				// Standalone word
				fmt.Printf("  0x%06x: %s\n", pos, name)
			}
			idx = after
			break // Just show first occurrence
		}
	}
}
