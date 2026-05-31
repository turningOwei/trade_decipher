package main

import (
	"crypto/des"
	"encoding/hex"
	"fmt"
	"strings"
)

func main() {
	fmt.Println("=== Offline DES Decryption Test ===")
	fmt.Println()

	// Key found in memory at VA 0x0019ed41
	key := []byte{0xc9, 0xf1, 0xc5, 0xa9, 0xd5, 0xe9, 0xc6, 0xb7}
	// Next 8 bytes as potential IV
	iv := []byte{0xd0, 0xd0, 0xc7, 0xe9, 0xb7, 0xd6, 0xce, 0xf6}
	// A-P decoded key
	apKey := []byte{0x64, 0x34, 0x13, 0x34, 0x93, 0x63, 0x24, 0x24}

	fmt.Printf("Key: %s\n", hex.EncodeToString(key))
	fmt.Printf("Potential IV: %s\n", hex.EncodeToString(iv))
	fmt.Printf("A-P Key: %s\n", hex.EncodeToString(apKey))
	fmt.Println()

	// Test ciphertext samples
	// If there's no captured traffic, we can try the encoded data itself
	// The 48-byte encoded block might BE the encrypted data

	encodedData := []byte{
		0xc9, 0xf1, 0xc5, 0xa9, 0xd5, 0xe9, 0xc6, 0xb7,
		0xd0, 0xd0, 0xc7, 0xe9, 0xb7, 0xd6, 0xce, 0xf6,
		0xcf, 0xb5, 0xcd, 0xb3, 0x2e, 0x31, 0x33, 0x32,
		0x2d, 0xc9, 0xf1, 0xc5, 0xa9, 0xd3, 0xf9, 0xc6,
		0xb7, 0x2d, 0xcc, 0xec, 0xcd, 0xf5, 0xb2, 0xce,
		0x20, 0x31, 0xb7, 0xd6, 0x20, 0xcf, 0xc2, 0x20,
	}

	fmt.Println("--- Test 1: DES-ECB decrypt encoded data with itself as key ---")
	tryDESDecrypt(encodedData, key, nil, "ECB")

	fmt.Println("\n--- Test 2: DES-CBC decrypt encoded data (key + IV from next 8 bytes) ---")
	tryDESDecrypt(encodedData[16:], key, iv, "CBC")

	fmt.Println("\n--- Test 3: DES-ECB decrypt with A-P decoded key ---")
	tryDESDecrypt(encodedData, apKey, nil, "ECB")

	fmt.Println("\n--- Test 4: DES-CBC decrypt with A-P decoded key + IV ---")
	tryDESDecrypt(encodedData[8:], apKey, iv, "CBC")

	fmt.Println("\n--- Test 5: XOR decrypt encoded data with key ---")
	xorDecrypt(encodedData, key)

	fmt.Println("\n--- Test 6: Try common TCP message patterns ---")
	// If the first message is a login response, it might contain:
	// - "OK" or "LOGIN" or similar
	// - User info
	// - Market data headers

	// Try decrypting with different keys
	allKeys := [][]byte{
		key, apKey,
		[]byte("snzpsnzp"),  // username repeated
		[]byte("ISKYISKY"),   // app name
		[]byte("SKYCHTSK"),   // skycht.dll
		[]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	}

	for _, k := range allKeys {
		fmt.Printf("\n  Key: %s\n", hex.EncodeToString(k))
		// Try decrypting first 8 bytes of encoded data
		pt := desDecryptBlock(encodedData[:8], k)
		if pt != nil {
			fmt.Printf("    Decrypt first 8: %s (%q)\n", hex.EncodeToString(pt), string(pt))
			if isPrintable(pt) {
				fmt.Printf("    *** PRINTABLE TEXT! ***\n")
			}
		}
	}
}

func tryDESDecrypt(ciphertext []byte, key []byte, iv []byte, mode string) {
	if len(ciphertext) < 8 {
		fmt.Println("  Data too short")
		return
	}

	cipher, err := des.NewCipher(key)
	if err != nil {
		fmt.Printf("  Key error: %v\n", err)
		return
	}

	// Round up to 8-byte blocks
	alignedLen := (len(ciphertext) + 7) & ^7
	if alignedLen > len(ciphertext) {
		aligned := make([]byte, alignedLen)
		copy(aligned, ciphertext)
		ciphertext = aligned
	}

	decrypted := make([]byte, len(ciphertext))

	if mode == "ECB" {
		for i := 0; i < len(ciphertext); i += 8 {
			cipher.Decrypt(decrypted[i:i+8], ciphertext[i:i+8])
		}
	} else if mode == "CBC" {
		prevBlock := make([]byte, 8)
		copy(prevBlock, iv)
		for i := 0; i < len(ciphertext); i += 8 {
			cipher.Decrypt(decrypted[i:i+8], ciphertext[i:i+8])
			for j := 0; j < 8; j++ {
				decrypted[i+j] ^= prevBlock[j]
			}
			copy(prevBlock, ciphertext[i:i+8])
		}
	}

	printable := countPrintable(decrypted)
	pct := float64(printable) / float64(len(decrypted)) * 100

	fmt.Printf("  Decrypted (%.0f%% printable): %q\n", pct, decrypted[:min(60, len(decrypted))])
	fmt.Printf("  Hex: %s\n", hex.EncodeToString(decrypted[:min(32, len(decrypted))]))

	if pct > 50 {
		fmt.Printf("  *** HIGH PRINTABLE RATIO! ***\n")
		// Check for GBK Chinese characters
		checkGBK(decrypted)
	}

	// Also check first block only
	fmt.Printf("  First block: %s (%q)\n", hex.EncodeToString(decrypted[:8]), string(decrypted[:8]))
}

func xorDecrypt(data []byte, key []byte) {
	result := make([]byte, len(data))
	for i := range data {
		result[i] = data[i] ^ key[i%len(key)]
	}
	printable := countPrintable(result)
	pct := float64(printable) / float64(len(result)) * 100
	fmt.Printf("  XOR decrypted (%.0f%% printable): %q\n", pct, result[:min(60, len(result))])
}

func desDecryptBlock(ct []byte, key []byte) []byte {
	cipher, err := des.NewCipher(key)
	if err != nil {
		return nil
	}
	pt := make([]byte, 8)
	cipher.Decrypt(pt, ct)
	return pt
}

func isPrintable(data []byte) bool {
	printable := 0
	for _, b := range data {
		if (b >= 0x20 && b < 0x7F) || b >= 0x80 {
			printable++
		}
	}
	return float64(printable)/float64(len(data)) > 0.8
}

func countPrintable(data []byte) int {
	count := 0
	for _, b := range data {
		if (b >= 0x20 && b < 0x7F) || b >= 0x80 {
			count++
		}
	}
	return count
}

func checkGBK(data []byte) {
	// Look for GBK-encoded Chinese characters
	for i := 0; i+1 < len(data); i++ {
		if data[i] >= 0x81 && data[i] <= 0xFE {
			if data[i+1] >= 0x40 && data[i+1] <= 0xFE && data[i+1] != 0x7F {
				fmt.Printf("  Potential GBK at offset %d: %s\n", i, hex.EncodeToString(data[i:i+2]))
			}
		}
	}

	// Check for known strings
	strs := []string{"SNZ", "snz", "SNZX", "LOGIN", "OK", "行情", "神农", "用户"}
	for _, s := range strs {
		if strings.Contains(string(data), s) {
			fmt.Printf("  Found \"%s\"!\n", s)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
