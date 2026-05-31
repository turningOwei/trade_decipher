package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
)

func main() {
	data, err := os.ReadFile("f:/code/trade_decipher/data/isky_full_dump.bin")
	if err != nil {
		fmt.Printf("Read error: %v\n", err)
		return
	}
	fmt.Printf("=== Crypto Analysis ===\n")
	fmt.Printf("Loaded %d bytes\n\n", len(data))

	base := uintptr(0x00400000)

	// 1. Extract strings around SAVEKEY
	fmt.Println("--- SAVEKEY region analysis ---")
	savekeyOff := findStr(data, "SAVEKEY")
	if savekeyOff >= 0 {
		start := savekeyOff - 64
		if start < 0 { start = 0 }
		end := savekeyOff + 128
		if end > len(data) { end = len(data) }
		region := data[start:end]
		fmt.Printf("  Offset 0x%x: %s\n", start, hex.EncodeToString(region))

		// Extract all printable strings in this region
		fmt.Println("  Strings:")
		extractStrings(region, start)
	}

	// 2. Analyze code4setEncryptFileLow function
	fmt.Println("\n--- code4setEncryptFileLow function analysis ---")
	fnOff := findStr(data, "code4setEncryptFileLow")
	if fnOff >= 0 {
		// Look for xrefs to this string (pointer to its address)
		strAddr := uint32(fnOff) + 0x00400000
		fmt.Printf("  String at offset 0x%x (addr 0x%x)\n", fnOff, strAddr)

		// Search for pointers to this string
		ptr := make([]byte, 4)
		binary.LittleEndian.PutUint32(ptr, strAddr)
		idx := bytes.Index(data, ptr)
		if idx >= 0 {
			fmt.Printf("  Pointer to string found at offset 0x%x\n", idx)
			// Show surrounding code
			codeStart := idx - 32
			if codeStart < 0 { codeStart = 0 }
			codeEnd := idx + 32
			if codeEnd > len(data) { codeEnd = len(data) }
			fmt.Printf("  Context: %s\n", hex.EncodeToString(data[codeStart:codeEnd]))
		}
	}

	// 3. Find crypto functions by looking for common crypto patterns
	fmt.Println("\n--- Crypto function identification ---")

	// Look for functions near the crypto strings
	cryptoFuncAreas := []struct {
		Name string
		Offset uint32
	}{
		{"code4setEncryptFileLow", 0x69aad0},
		{"encrypt4encryptFileHook", 0x69aa18},
		{"Authorization", 0x60b9d5},
		{"SendPrice", 0x610351},
	}

	for _, area := range cryptoFuncAreas {
		off := int(area.Offset)
		if off+64 > len(data) { continue }
		code := data[off : off+64]
		fmt.Printf("  %s (0x%x): %s\n", area.Name, area.Offset, hex.EncodeToString(code))
	}

	// 4. Look for DES S-box or key expansion tables
	fmt.Println("\n--- DES/AES crypto tables ---")

	// AES S-box
	aesSBox := []byte{
		0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
		0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	}
	idx := bytes.Index(data, aesSBox)
	if idx >= 0 {
		fmt.Printf("  AES S-box found at offset 0x%x (addr 0x%x)\n", idx, uintptr(idx)+base)
	}

	// DES S-box permutation tables
	desInitialPerm := []byte{
		58, 50, 42, 34, 26, 18, 10, 2,
		60, 52, 44, 36, 28, 20, 12, 4,
	}
	idx = findBytes(data, desInitialPerm)
	if idx >= 0 {
		fmt.Printf("  DES initial permutation table at offset 0x%x\n", idx)
	}

	// Common DES S-box values
	desSBox1 := []byte{14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7}
	idx = findBytes(data, desSBox1)
	if idx >= 0 {
		fmt.Printf("  DES S-box S1 at offset 0x%x\n", idx)
	}

	// 5. Look for the encryption loop pattern
	fmt.Println("\n--- Encryption loop patterns ---")
	// Common pattern in DES: XOR with key (0x31 for XOR)
	// Look for push immediate followed by call (likely crypto API)
	pushCallPattern := []byte{0x68, 0x00, 0x00, 0x00, 0x00, 0xE8}
	findPatternOccurrences(data, pushCallPattern, 5)

	// 6. Analyze the region between SAVEKEY and snzp for config/credentials
	fmt.Println("\n--- Config/credential region (SAVEKEY to snzp) ---")
	snzpOff := findStr(data, "snzp")
	if savekeyOff >= 0 && snzpOff >= 0 && snzpOff > savekeyOff {
		region := data[savekeyOff-16 : snzpOff+64]
		fmt.Println("  All strings in this region:")
		extractStrings(region, savekeyOff-16)

		// Look for password-like data
		fmt.Println("\n  Potential password/config data (hex around strings):")
		for _, s := range []int{savekeyOff, snzpOff} {
			start := s - 16
			if start < 0 { start = 0 }
			end := s + 64
			if end > len(data) { end = len(data) }
			fmt.Printf("  At 0x%x: %s\n", start, hex.EncodeToString(data[start:end]))
		}
	}

	// 7. High-entropy region analysis (likely encrypted data or key material)
	fmt.Println("\n--- High-entropy regions (potential keys) ---")
	for i := 0x600000; i < 0xc00000; i += 0x1000 {
		if i+256 > len(data) { break }
		entropy := calcEntropy(data[i : i+256])
		if entropy > 7.5 {
			fmt.Printf("  High entropy (=%.2f) at offset 0x%x (addr 0x%x)\n",
				entropy, i, uintptr(i)+base)
		}
	}

	// 8. Extract all strings near crypto function addresses
	fmt.Println("\n--- Strings in crypto function area (0x69a000-0x6a0000) ---")
	cryptoArea := data[0x69a000:0x6a0000]
	extractStrings(cryptoArea, 0x69a000)

	// 9. Look for hardcoded key material (8-byte, 16-byte, 24-byte blocks)
	fmt.Println("\n--- Potential hardcoded keys ---")
	// Search for regions with specific byte patterns that look like keys
	keyAreas := []int{0x69be00, 0x69e000, 0x761200}
	for _, off := range keyAreas {
		if off+32 > len(data) { continue }
		fmt.Printf("  At 0x%x: %s\n", off, hex.EncodeToString(data[off:off+32]))
	}

	fmt.Println("\n=== Done ===")
}

func findStr(data []byte, s string) int {
	return bytes.Index(data, []byte(s))
}

func findBytes(data []byte, pattern []byte) int {
	return bytes.Index(data, pattern)
}

func extractStrings(data []byte, baseOff int) {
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
			if len(current) >= 4 {
				fmt.Printf("    0x%06x: %s\n", baseOff+startOff, string(current))
			}
			current = nil
		}
	}
	if len(current) >= 4 {
		fmt.Printf("    0x%06x: %s\n", baseOff+startOff, string(current))
	}
}

func calcEntropy(data []byte) float64 {
	freq := make([]int, 256)
	for _, b := range data {
		freq[b]++
	}
	var entropy float64
	n := float64(len(data))
	for _, f := range freq {
		if f > 0 {
			p := float64(f) / n
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func findPatternOccurrences(data []byte, pattern []byte, maxResults int) {
	count := 0
	idx := 0
	for {
		pos := bytes.Index(data[idx:], pattern)
		if pos == -1 || count >= maxResults {
			break
		}
		absPos := idx + pos
		fmt.Printf("  Pattern at offset 0x%x\n", absPos)
		idx = absPos + 1
		count++
	}
}
