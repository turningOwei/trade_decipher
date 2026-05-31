package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"bytes"
)

func main() {
	path := "E:/trade/isky.exe"
	if len(os.Args) >= 2 {
		path = os.Args[1]
	}

	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("Read error: %v\n", err)
		return
	}

	fmt.Printf("=== CLR Header Analysis ===\n")
	fmt.Printf("File: %s (%d bytes)\n\n", path, len(data))

	if len(data) < 0x100 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("Not a valid PE file")
		return
	}

	e_lfanew := binary.LittleEndian.Uint32(data[0x3C:])
	magic := binary.LittleEndian.Uint16(data[e_lfanew+24:])
	fmt.Printf("PE header at 0x%x, magic: 0x%x", e_lfanew, magic)
	if magic == 0x10B {
		fmt.Println(" (PE32)")
	} else if magic == 0x20B {
		fmt.Println(" (PE32+)")
	}

	var clrRVA, clrSize uint32
	if magic == 0x10B {
		numDirs := binary.LittleEndian.Uint16(data[e_lfanew+224:])
		dataDirOff := e_lfanew + 226
		if numDirs > 14 {
			clrRVA = binary.LittleEndian.Uint32(data[dataDirOff+14*8:])
			clrSize = binary.LittleEndian.Uint32(data[dataDirOff+14*8+4:])
		}
	}

	fmt.Printf("CLR header: RVA=0x%x, Size=0x%x\n", clrRVA, clrSize)

	if clrRVA == 0 {
		fmt.Println("No CLR header found")
		return
	}

	// Resolve CLR RVA to file offset
	clrOff := resolveRVA(data, clrRVA)
	if clrOff == 0 {
		fmt.Printf("Could not resolve CLR RVA 0x%x\n", clrRVA)
		return
	}

	fmt.Printf("CLR header at file offset: 0x%x\n\n", clrOff)

	// Parse CLR header
	cb := binary.LittleEndian.Uint32(data[clrOff:])
	runtimeVer := binary.LittleEndian.Uint16(data[clrOff+4:])
	metaRVA := binary.LittleEndian.Uint32(data[clrOff+8:])
	metaSize := binary.LittleEndian.Uint32(data[clrOff+12:])
	flags := binary.LittleEndian.Uint32(data[clrOff+16:])

	fmt.Printf("--- CLR Header ---\n")
	fmt.Printf("  cb: %d\n", cb)
	fmt.Printf("  Runtime version: %d\n", runtimeVer)
	fmt.Printf("  Metadata RVA: 0x%x, Size: 0x%x\n", metaRVA, metaSize)
	fmt.Printf("  Flags: 0x%x\n", flags)
	if flags&0x0001 != 0 {
		fmt.Println("  -> 32BITREQUIRED")
	}
	if flags&0x0002 != 0 {
		fmt.Println("  -> ILONLY")
	}

	// Resolve metadata
	metaOff := resolveRVA(data, metaRVA)
	fmt.Printf("  Metadata at file offset: 0x%x (from RVA 0x%x)\n", metaOff, metaRVA)

	if metaOff == 0 || int(metaOff)+16 >= len(data) {
		// The metadata is likely in the .reloc section or a non-standard section
		fmt.Println("\nMetadata RVA not in normal sections. Scanning file for metadata...")
		scanForMetadata(data)
		return
	}

	// Parse metadata header
	sig := binary.LittleEndian.Uint32(data[metaOff:])
	fmt.Printf("  Signature: 0x%x\n", sig)
	if sig != 0x424A5342 {
		fmt.Println("  Signature mismatch! Scanning near metadata offset...")
		for i := int(metaOff) - 200; i < int(metaOff)+0x2000; i++ {
			if i < 0 || i+4 >= len(data) {
				continue
			}
			if binary.LittleEndian.Uint32(data[i:]) == 0x424A5342 {
				majorV := binary.LittleEndian.Uint16(data[i+4:])
				if majorV >= 1 && majorV <= 3 {
					verLen := binary.LittleEndian.Uint32(data[i+12:])
					if verLen > 0 && verLen < 200 && i+16+int(verLen) <= len(data) {
						ver := string(data[i+16 : i+16+int(verLen)])
						fmt.Printf("  Found valid metadata at 0x%x: version %s\n", i, ver)
						metaOff = uint32(i)
						break
					}
				}
			}
		}
	}
}

func resolveRVA(data []byte, rva uint32) uint32 {
	if len(data) < 0x100 {
		return 0
	}
	e_lfanew := binary.LittleEndian.Uint32(data[0x3C:])
	coffOff := e_lfanew + 4
	numSections := binary.LittleEndian.Uint16(data[coffOff+2:])
	optOff := coffOff + 20
	secTableOff := optOff + uint32(binary.LittleEndian.Uint16(data[coffOff+16:]))

	for i := uint16(0); i < numSections; i++ {
		secOff := int(secTableOff) + int(i)*40
		virtAddr := binary.LittleEndian.Uint32(data[secOff+12:])
		virtSize := binary.LittleEndian.Uint32(data[secOff+8:])
		rawOff := binary.LittleEndian.Uint32(data[secOff+20:])

		if rva >= virtAddr && rva < virtAddr+virtSize {
			return rawOff + (rva - virtAddr)
		}
	}
	return 0
}

func scanForMetadata(data []byte) {
	fmt.Println("\n--- Searching for BSJB signature ---")
	count := 0
	for i := 0; i < len(data)-4; i++ {
		if data[i] == 0x42 && data[i+1] == 0x4A && data[i+2] == 0x53 && data[i+3] == 0x42 {
			count++
			fmt.Printf("  [%d] Offset: 0x%x\n", count, i)
			if i+20 < len(data) {
				fmt.Printf("      Bytes: % x\n", data[i:i+20])
			}
		}
	}
	if count == 0 {
		fmt.Println("  No BSJB signatures found in the file!")
		fmt.Println("  This confirms the file is packed - CLR metadata is encrypted/compressed on disk.")
	}
}

func searchStrings(data []byte) {
	fmt.Println("\n=== Searching for .NET keywords ===")
	keywords := []string{
		"System.Security.Cryptography",
		"System.Net.Sockets",
		"DESCryptoServiceProvider",
		"AesManaged",
		"Rijndael",
		"TcpClient",
		"NetworkStream",
		"Encrypt",
		"Decrypt",
		"SAVEKEY",
		"snzp",
		"SSLeay",
		"code4setEncrypt",
	}

	for _, kw := range keywords {
		idx := bytes.Index(data, []byte(kw))
		if idx >= 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", kw, idx)
		}
	}
}
