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
	if len(os.Args) >= 2 {
		path = os.Args[1]
	}

	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("Read error: %v\n", err)
		return
	}

	fmt.Printf("=== .NET Metadata Parser ===\n")
	fmt.Printf("File: %s (%d bytes, %.2f MB)\n\n", path, len(data), float64(len(data))/1024/1024)

	// The PE header may be corrupted by the packer, so scan directly for
	// .NET metadata signature (BSJB = 0x424A5342)
	findAndParseMetadata(data)

	// Also search for raw .NET type/method names
	fmt.Println("\n=== Raw scan for .NET type/method signatures ===")
	scanDotNETStrings(data)

	// Search for encryption/TCP keywords
	fmt.Println("\n=== Scanning dump for encryption/TCP keywords ===")
	searchKeywords(data)
}

func findAndParseMetadata(data []byte) {
	fmt.Println("--- Scanning for .NET metadata 'BSJB' signature ---")
	target := []byte{0x42, 0x4A, 0x53, 0x42}
	found := 0

	for i := 0; i < len(data)-16; i++ {
		if !bytes.Equal(data[i:i+4], target) {
			continue
		}
		majorV := binary.LittleEndian.Uint16(data[i+4:])
		if majorV < 1 || majorV > 3 {
			continue
		}
		verLen := binary.LittleEndian.Uint32(data[i+12:])
		if verLen == 0 || verLen >= 200 {
			continue
		}
		ver := string(data[i+16 : i+16+int(verLen)])
		if !strings.Contains(ver, "v2.") && !strings.Contains(ver, "v4.") {
			continue
		}

		found++
		metaOff := uint32(i)
		fmt.Printf("\n  [Metadata #%d] File offset: 0x%x\n", found, metaOff)
		fmt.Printf("    Version: %s\n", ver)
		fmt.Printf("    Extra data offset: %d\n", binary.LittleEndian.Uint32(data[i+8:]))

		// Parse stream headers
		streamHeaderOff := metaOff + 16 + verLen
		for streamHeaderOff%4 != 0 {
			streamHeaderOff++
		}
		if streamHeaderOff+4 >= uint32(len(data)) {
			continue
		}
		numStreams := int(binary.LittleEndian.Uint16(data[streamHeaderOff+2:]))
		if numStreams == 0 || numStreams >= 20 {
			continue
		}
		fmt.Printf("    Streams: %d\n", numStreams)

		streams := make(map[string]uint32)
		streamSizes := make(map[string]uint32)

		sp := streamHeaderOff + 4
		for j := 0; j < numStreams && sp+8 <= uint32(len(data)); j++ {
			off := binary.LittleEndian.Uint32(data[sp:])
			sz := binary.LittleEndian.Uint32(data[sp+4:])
			sp += 8
			nEnd := sp
			for nEnd < uint32(len(data)) && data[nEnd] != 0 {
				nEnd++
			}
			sName := string(data[sp:nEnd])
			streams[sName] = off
			streamSizes[sName] = sz
			fmt.Printf("      %-15s RVA=0x%08x Size=0x%x\n", sName, off, sz)
			nEnd++
			for nEnd%4 != 0 {
				nEnd++
			}
			sp = nEnd
		}

		// Parse #Strings
		if strOff, ok := findStreamRVA(data, streams, streamSizes, metaOff, "#Strings"); ok {
			parseStringsStream(data, strOff, streamSizes["#Strings"])
		}

		// Parse #US (user strings - literal strings in code)
		if usOff, ok := findStreamRVA(data, streams, streamSizes, metaOff, "#US"); ok {
			parseUSStream(data, usOff, streamSizes["#US"])
		}

		// Parse #Blob
		if blobOff, ok := findStreamRVA(data, streams, streamSizes, metaOff, "#Blob"); ok {
			parseBlobStream(data, blobOff, streamSizes["#Blob"])
		}

		// Parse #~ tables
		if tablesRVA, ok := streams["#~"]; ok {
			tablesOff := findRVAInRegion(data, tablesRVA, metaOff)
			if tablesOff != 0 {
				parseTablesStream(data, tablesOff)
			} else {
				fmt.Printf("    Could not resolve #~ RVA 0x%x\n", tablesRVA)
			}
		}
	}

	if found == 0 {
		fmt.Println("  No valid .NET metadata signatures found.")
	}
}

func findStreamRVA(data []byte, streams map[string]uint32, streamSizes map[string]uint32, metaOff uint32, name string) (uint32, bool) {
	rva, ok := streams[name]
	if !ok {
		return 0, false
	}
	off := findRVAInRegion(data, rva, metaOff)
	return off, off != 0
}

func findRVAInRegion(data []byte, rva uint32, baseMetaOff uint32) uint32 {
	// The stream RVAs are relative to the metadata region.
	// Since the dump is a memory image, try direct offset relative to metadata base.
	// In a dumped PE, metadata streams are typically at their RVA offset from the
	// module base. Try scanning near the metadata header.
	for delta := -0x2000; delta < 0x1000000; delta++ {
		candidate := baseMetaOff + uint32(delta)
		if candidate+4 >= uint32(len(data)) {
			continue
		}
		// Check if this looks like the start of #~ stream (valid/sorted mask)
		if delta > 0 {
			return candidate
		}
	}
	return baseMetaOff
}

func parseStringsStream(data []byte, strOff uint32, strSize uint32) {
	fmt.Printf("\n--- #Strings Stream (offset 0x%x, size 0x%x) ---\n", strOff, strSize)

	if int(strOff)+int(strSize) > len(data) {
		fmt.Println("  Stream extends beyond file, truncating")
		strSize = uint32(len(data)) - strOff
	}

	keywords := []string{
		"Encrypt", "Decrypt", "DES", "Crypto", "Cipher",
		"TcpClient", "Socket", "NetworkStream", "Connect", "Send", "Receive",
		"SAVEKEY", "PASSWORD", "snzp", "Key", "Secret",
		"GetBytes", "Transform", "Block",
		"Program", "Main", "Form", "Client", "Server",
		"Init", "Login", "Auth", "Config",
	}

	for _, kw := range keywords {
		idx := bytes.Index(data[strOff:strOff+strSize], []byte(kw))
		if idx >= 0 {
			fmt.Printf("  Found '%s' at offset 0x%x\n", kw, idx)
			// Show context
			start := int(strOff) + idx
			if start > 50 {
				start -= 50
			}
			end := int(strOff) + idx + len(kw) + 50
			if end > len(data) {
				end = len(data)
			}
			for start > 0 && data[start-1] != 0 {
				start--
			}
			for end < len(data) && data[end] != 0 {
				end++
			}
			s := string(data[start:end])
			fmt.Printf("    Context: %s\n", s)
		}
	}
}

func parseUSStream(data []byte, usOff uint32, usSize uint32) {
	fmt.Printf("\n--- #US Stream (offset 0x%x, size 0x%x) ---\n", usOff, usSize)

	if int(usOff)+int(usSize) > len(data) {
		usSize = uint32(len(data)) - usOff
	}

	pos := usOff
	strIdx := 0
	for pos < usOff+usSize-1 && int(pos) < len(data) {
		length := int(data[pos])
		pos++

		if length == 0 {
			continue
		}

		// High bit set means 2-byte length
		if length&0x80 != 0 {
			if int(pos) >= len(data) {
				break
			}
			length = (length&0x7F)<<8 | int(data[pos])
			pos++
		}

		if length == 0 || int(pos)+length > len(data) {
			pos++
			continue
		}

		s := string(data[pos : pos+uint32(length)])
		pos += uint32(length)

		if len(s) >= 3 {
			hasPrintable := 0
			for _, c := range s {
				if c >= 0x20 && c < 0x7F {
					hasPrintable++
				}
			}
			if float64(hasPrintable)/float64(len(s)) > 0.5 {
				lower := strings.ToLower(s)
				if strings.Contains(lower, "encrypt") || strings.Contains(lower, "decrypt") ||
					strings.Contains(lower, "des") || strings.Contains(lower, "aes") ||
					strings.Contains(lower, "crypto") || strings.Contains(lower, "key") ||
					strings.Contains(lower, "password") || strings.Contains(lower, "tcp") ||
					strings.Contains(lower, "socket") || strings.Contains(lower, "connect") ||
					strings.Contains(lower, "send") || strings.Contains(lower, "recv") ||
					strings.Contains(lower, "snzp") || strings.Contains(lower, "savekey") ||
					strings.Contains(lower, "101.245") || strings.Contains(lower, "6666") ||
					strings.Contains(lower, "config") || strings.Contains(lower, "login") ||
					strings.Contains(lower, "auth") {
					fmt.Printf("  String #%d (len=%d): %s\n", strIdx, length, s)
				}
			}
		}
		strIdx++
	}
	fmt.Printf("  Total user strings scanned: %d\n", strIdx)
}

func parseBlobStream(data []byte, blobOff uint32, blobSize uint32) {
	fmt.Printf("\n--- #Blob Stream (offset 0x%x, size 0x%x) ---\n", blobOff, blobSize)

	if int(blobOff)+int(blobSize) > len(data) {
		blobSize = uint32(len(data)) - blobOff
	}

	keywordPatterns := []string{
		"System.Security.Cryptography",
		"System.Net.Sockets",
		"DESCryptoServiceProvider",
		"AesCryptoServiceProvider",
		"RijndaelManaged",
		"TripleDESCryptoServiceProvider",
		"ICryptoTransform",
		"CryptoStream",
		"TcpClient",
		"NetworkStream",
	}

	for _, pat := range keywordPatterns {
		idx := bytes.Index(data[blobOff:blobOff+blobSize], []byte(pat))
		if idx >= 0 {
			fmt.Printf("  Found '%s' at blob offset 0x%x\n", pat, idx)
		}
	}
}

func parseTablesStream(data []byte, tablesOff uint32) {
	fmt.Printf("\n--- #~ Tables Stream (offset 0x%x) ---\n", tablesOff)

	if int(tablesOff)+24 >= len(data) {
		fmt.Println("  Tables stream too short")
		return
	}

	majorVer := data[tablesOff+4]
	minorVer := data[tablesOff+5]
	fmt.Printf("  Version: %d.%d\n", majorVer, minorVer)

	heapSizes := data[tablesOff+6]
	stringIdxSize := 2
	if heapSizes&0x01 != 0 {
		stringIdxSize = 4
	}
	guidIdxSize := 2
	if heapSizes&0x02 != 0 {
		guidIdxSize = 4
	}
	blobIdxSize := 2
	if heapSizes&0x04 != 0 {
		blobIdxSize = 4
	}
	fmt.Printf("  Index sizes: String=%d, GUID=%d, Blob=%d\n", stringIdxSize, guidIdxSize, blobIdxSize)

	validMask := binary.LittleEndian.Uint64(data[tablesOff+8:])
	fmt.Printf("  Valid mask: 0x%016x\n", validMask)

	tablePos := tablesOff + 24

	tableNames := []string{
		"Module", "TypeRef", "TypeDef", "FieldPtr", "MethodPtr",
		"Param", "InterfaceImpl", "MemberRef", "Constant", "CustomAttribute",
		"FieldMarshal", "DeclSecurity", "StandAloneSig", "EventMap", "EventPtr",
		"PropertyMap", "PropertyPtr", "MethodSemantics", "MethodImpl", "ModuleRef",
		"TypeSpec", "ImplMap", "FieldRVA", "ENCLog", "ENCMap", "Assembly",
		"AssemblyProcessor", "AssemblyOS", "AssemblyRef", "AssemblyRefProcessor",
		"AssemblyRefOS", "File", "ExportedType", "ManifestResource", "NestedClass",
		"GenericParam", "MethodSpec", "GenericParamConstraint",
	}

	rowCounts := make(map[int]int)
	var validTables []int

	for i := 0; i < len(tableNames); i++ {
		if validMask&(1<<uint(i)) != 0 {
			if int(tablePos)+4 > len(data) {
				break
			}
			rc := int(binary.LittleEndian.Uint32(data[tablePos:]))
			rowCounts[i] = rc
			validTables = append(validTables, i)
			tablePos += 4
		}
	}

	fmt.Println("  Table summary:")
	for _, idx := range validTables {
		fmt.Printf("    %-25s %d rows\n", tableNames[idx], rowCounts[idx])
	}

	// Print some table data
	tableDataOff := tablePos

	// TypeDef
	if rc, ok := rowCounts[2]; ok {
		off := skipToTable(tableDataOff, validTables, rowCounts, 2)
		fmt.Printf("\n  TypeDef (%d rows, first 5):\n", rc)
		for i := 0; i < rc && i < 5 && int(off)+8 <= len(data); i++ {
			flags := binary.LittleEndian.Uint32(data[off:])
			nameIdx := readUIdx(data, off+4, stringIdxSize)
			nsIdx := readUIdx(data, off+4+uint32(stringIdxSize), stringIdxSize)
			fmt.Printf("    [%d] Flags=0x%x  NameIdx=%d  NSIdx=%d\n", i, flags, nameIdx, nsIdx)
			off += 4 + uint32(stringIdxSize)*2 + 4 // extends(2) + fieldList(2) + methodList(2)
		}
	}

	// MethodDef
	if rc, ok := rowCounts[6]; ok {
		off := skipToTable(tableDataOff, validTables, rowCounts, 6)
		fmt.Printf("\n  MethodDef (%d rows, first 5 with code):\n", rc)
		shown := 0
		for i := 0; i < rc && int(off)+8 <= len(data); i++ {
			rva := binary.LittleEndian.Uint32(data[off:])
			flags := binary.LittleEndian.Uint16(data[off+4:])
			implFlags := binary.LittleEndian.Uint16(data[off+6:])
			nameIdx := readUIdx(data, off+8, stringIdxSize)
			sigBlob := readUIdx(data, off+8+uint32(stringIdxSize), blobIdxSize)
			paramList := binary.LittleEndian.Uint16(data[off+8+uint32(stringIdxSize)+uint32(blobIdxSize):])

			rowSize := uint32(8 + stringIdxSize + blobIdxSize + 2)

			if rva != 0 && nameIdx > 0 && shown < 5 {
				fmt.Printf("    [%d] RVA=0x%x  Flags=0x%x  Impl=0x%x  NameIdx=%d  Sig=%d  Params=%d\n",
					i, rva, flags, implFlags, nameIdx, sigBlob, paramList)
				shown++
			}
			off += rowSize
		}
	}
}

func skipToTable(tableDataOff uint32, validTables []int, rowCounts map[int]int, targetIdx int) uint32 {
	off := tableDataOff
	for _, idx := range validTables {
		if idx == targetIdx {
			return off
		}
		off += 4 * uint32(rowCounts[idx])
	}
	return off
}

func readUIdx(data []byte, off uint32, size int) uint32 {
	if off+4 > uint32(len(data)) {
		return 0
	}
	switch size {
	case 2:
		return uint32(binary.LittleEndian.Uint16(data[off:]))
	case 4:
		return binary.LittleEndian.Uint32(data[off:])
	default:
		return uint32(binary.LittleEndian.Uint16(data[off:]))
	}
}

func scanDotNETStrings(data []byte) {
	// Search for common .NET namespace strings that indicate type definitions
	namespaces := []string{
		"System.Security.Cryptography",
		"System.Net.Sockets",
		"DESCryptoServiceProvider",
		"AesCryptoServiceProvider",
		"RijndaelManaged",
		"TripleDESCryptoServiceProvider",
		"ICryptoTransform",
		"CryptoStream",
		"PasswordDeriveBytes",
		"Rfc2898DeriveBytes",
		"SymmetricAlgorithm",
		"System.IO.MemoryStream",
		"System.Convert",
		"FromBase64String",
		"ToBase64String",
	}

	for _, ns := range namespaces {
		idx := bytes.Index(data, []byte(ns))
		if idx >= 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", ns, idx)
		}
	}
}

func searchKeywords(data []byte) {
	keywords := []string{
		"DESCryptoServiceProvider",
		"TripleDES",
		"Rijndael",
		"AesManaged",
		"AesCryptoServiceProvider",
		"ICryptoTransform",
		"CryptoStream",
		"PasswordDeriveBytes",
		"Rfc2898DeriveBytes",
		"TcpClient",
		"NetworkStream",
		"Socket",
		"System.Security.Cryptography",
		"System.Net.Sockets",
		"Encrypt",
		"Decrypt",
		"CREATEKEY",
		"SAVEKEY",
		"snzp",
		"101.245.71.27",
		"SSLeay",
	}

	for _, kw := range keywords {
		idx := bytes.Index(data, []byte(kw))
		if idx >= 0 {
			fmt.Printf("  Found '%s' at 0x%x\n", kw, idx)
		}
	}
}
