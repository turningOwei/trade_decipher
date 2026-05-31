package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWS2_32   = windows.NewLazySystemDLL("ws2_32.dll")
	modIPHLPAPI = windows.NewLazySystemDLL("iphlpapi.dll")
)

// TCP connection tracker - track connections to 101.245.71.27
type TCPFlow struct {
	LocalIP   string
	LocalPort uint16
	RemoteIP  string
	RemotePort uint16
	Data      []byte
	Timestamp time.Time
}

// Parse IP header from raw packet
func parseIPPacket(data []byte) (protocol byte, srcIP, dstIP string, payload []byte) {
	if len(data) < 20 {
		return 0, "", "", nil
	}
	version := (data[0] >> 4) & 0xF
	if version != 4 {
		return 0, "", "", nil
	}
	headerLen := int(data[0]&0x0F) * 4
	if headerLen < 20 || headerLen > len(data) {
		return 0, "", "", nil
	}
	protocol = data[9]
	srcIP = fmt.Sprintf("%d.%d.%d.%d", data[12], data[13], data[14], data[15])
	dstIP = fmt.Sprintf("%d.%d.%d.%d", data[16], data[17], data[18], data[19])
	if headerLen < len(data) {
		payload = data[headerLen:]
	}
	return protocol, srcIP, dstIP, payload
}

// Parse TCP header
func parseTCPPacket(data []byte) (srcPort, dstPort uint16, tcpPayload []byte) {
	if len(data) < 20 {
		return 0, 0, nil
	}
	srcPort = binary.BigEndian.Uint16(data[0:2])
	dstPort = binary.BigEndian.Uint16(data[2:4])
	dataOffset := int((data[12] >> 4) & 0xF) * 4
	if dataOffset < 20 || dataOffset > len(data) {
		return srcPort, dstPort, nil
	}
	if dataOffset < len(data) {
		tcpPayload = data[dataOffset:]
	}
	return srcPort, dstPort, tcpPayload
}

// Simple DES implementation for decryption
// ECB mode
func desDecryptBlock(ciphertext []byte, key []byte) []byte {
	if len(ciphertext) != 8 || len(key) != 8 {
		return nil
	}
	// DES key schedule
	subkeys := desKeySchedule(key)

	pt := make([]byte, 8)
	copy(pt, ciphertext)

	// Initial permutation
	pt = desIP(pt)

	// 16 rounds
	L := make([]byte, 4)
	R := make([]byte, 4)
	copy(L, pt[0:4])
	copy(R, pt[4:8])

	for round := 15; round >= 0; round-- {
		oldR := make([]byte, 4)
		copy(oldR, R)
		f := desF(R, subkeys[round])
		for i := 0; i < 4; i++ {
			R[i] = L[i] ^ f[i]
		}
		copy(L, oldR)
	}

	// Swap R+L (undo the swap from encryption)
	combined := append(R, L...)
	// Final permutation (inverse of IP)
	pt = desFP(combined)

	return pt
}

// Simplified DES for testing - use this if full DES is too complex
// Actually, let's use a simpler approach: XOR-based analysis first
func simpleDecrypt(data []byte, key []byte) []byte {
	result := make([]byte, len(data))
	for i := range data {
		result[i] = data[i] ^ key[i%len(key)]
	}
	return result
}

// DES implementation
// This is a simplified but functional DES

// DES Initial Permutation table
var desIPTable = []int{
	58, 50, 42, 34, 26, 18, 10, 2,
	60, 52, 44, 36, 28, 20, 12, 4,
	62, 54, 46, 38, 30, 22, 14, 6,
	64, 56, 48, 40, 32, 24, 16, 8,
	57, 49, 41, 33, 25, 17, 9, 1,
	59, 51, 43, 35, 27, 19, 11, 3,
	61, 53, 45, 37, 29, 21, 13, 5,
	63, 55, 47, 39, 31, 23, 15, 7,
}

// DES Final Permutation table (IP^-1)
var desFPTable = []int{
	40, 8, 48, 16, 56, 24, 64, 32,
	39, 7, 47, 15, 55, 23, 63, 31,
	38, 6, 46, 14, 54, 22, 62, 30,
	37, 5, 45, 13, 53, 21, 61, 29,
	36, 4, 44, 12, 52, 20, 60, 28,
	35, 3, 43, 11, 51, 19, 59, 27,
	34, 2, 42, 10, 50, 18, 58, 26,
	33, 1, 41, 9, 49, 17, 57, 25,
}

// DES Expansion table
var desETable = []int{
	32, 1, 2, 3, 4, 5,
	4, 5, 6, 7, 8, 9,
	8, 9, 10, 11, 12, 13,
	12, 13, 14, 15, 16, 17,
	16, 17, 18, 19, 20, 21,
	20, 21, 22, 23, 24, 25,
	24, 25, 26, 27, 28, 29,
	28, 29, 30, 31, 32, 1,
}

// DES S-boxes (from SSLeay/libdes)
var desSBoxes = [8][64]int{
	{ // S1
		14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
		0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
		4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
		15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
	},
	{ // S2
		15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
		3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
		0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
		13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
	},
	{ // S3
		10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
		13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
		13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
		1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
	},
	{ // S4
		7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
		13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
		10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
		3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
	},
	{ // S5
		2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
		14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
		4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
		11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
	},
	{ // S6
		12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
		10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
		9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
		4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
	},
	{ // S7
		4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
		13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
		1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
		6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
	},
	{ // S8
		13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
		1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 2, 0, 14, 9, 11,
		7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
		2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
	},
}

// DES P permutation
var desPTable = []int{
	16, 7, 20, 21, 29, 12, 28, 17,
	1, 15, 23, 26, 5, 18, 31, 10,
	2, 8, 24, 14, 32, 27, 3, 9,
	19, 13, 30, 6, 22, 11, 4, 25,
}

// DES PC-1 (Permuted Choice 1)
var desPC1 = []int{
	57, 49, 41, 33, 25, 17, 9,
	1, 58, 50, 42, 34, 26, 18,
	10, 2, 59, 51, 43, 35, 27,
	19, 11, 3, 60, 52, 44, 36,
	63, 55, 47, 39, 31, 23, 15,
	7, 62, 54, 46, 38, 30, 22,
	14, 6, 61, 53, 45, 37, 29,
	21, 13, 5, 28, 20, 12, 4,
}

// DES PC-2 (Permuted Choice 2)
var desPC2 = []int{
	14, 17, 11, 24, 1, 5,
	3, 28, 15, 6, 21, 10,
	23, 19, 12, 4, 26, 8,
	16, 7, 27, 20, 13, 2,
	41, 52, 31, 37, 47, 55,
	30, 40, 51, 45, 33, 48,
	44, 49, 39, 56, 34, 53,
	46, 42, 50, 36, 29, 32,
}

// DES left shift schedule
var desShiftSchedule = []int{1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1}

func bitAt(data []byte, bitPos int) int {
	byteIdx := bitPos / 8
	bitIdx := 7 - (bitPos % 8)
	if byteIdx >= len(data) {
		return 0
	}
	return int((data[byteIdx] >> bitIdx) & 1)
}

func permute(input []byte, table []int, outputBits int) []byte {
	output := make([]byte, (outputBits+7)/8)
	for i, pos := range table {
		if bitAt(input, pos-1) == 1 {
			output[i/8] |= (1 << (7 - (i % 8)))
		}
	}
	return output
}

func leftShift(bits []byte, n int) []byte {
	// bits is 28 bits stored in 4 bytes
	result := make([]byte, 4)
	for shift := 0; shift < n; shift++ {
		copy(result, bits)
		for i := 0; i < 3; i++ {
			result[i] = ((bits[i] << 1) & 0xFF) | ((bits[i+1] >> 7) & 1)
		}
		result[3] = ((bits[3] << 1) & 0xFE) | ((bits[0] >> 7) & 1)
		copy(bits, result)
	}
	return result
}

func desKeySchedule(key []byte) [16][]byte {
	// Permuted Choice 1
	key56 := permute(key, desPC1, 56)
	C := key56[:4]
	D := key56[4:]

	subkeys := [16][]byte{}
	for i := 0; i < 16; i++ {
		leftShift(C, desShiftSchedule[i])
		leftShift(D, desShiftSchedule[i])
		cd := append(C[:4], D[:4]...)
		subkeys[i] = permute(cd, desPC2, 48)
	}
	return subkeys
}

func desIP(block []byte) []byte {
	return permute(block, desIPTable, 64)
}

func desFP(block []byte) []byte {
	return permute(block, desFPTable, 64)
}

func expand(right []byte) []byte {
	return permute(right, desETable, 48)
}

func sBoxLookup(row, col int, box int) int {
	return desSBoxes[box][row*16+col]
}

func desF(right []byte, subkey []byte) []byte {
	// Expand 32 bits to 48 bits
	expanded := expand(right)

	// XOR with subkey
	xored := make([]byte, 6)
	for i := 0; i < 6; i++ {
		xored[i] = expanded[i] ^ subkey[i]
	}

	// S-box substitution
	output := 0
	for i := 0; i < 8; i++ {
		row := int((xored[i] >> 4) & 0x11) | ((xored[i] >> 7) & 0x10) | ((xored[i] >> 3) & 0x01)
		// Actually: row = bit0|bit5, col = bits 1-4
		rowBits := ((xored[i] >> 4) & 0x08) | ((xored[i] >> 2) & 0x04) | ((xored[i] >> 0) & 0x02) | ((xored[i] >> 6) & 0x01)
		// Simplified: row = (bit0 << 1) | bit5
		r := ((xored[i] & 0x80) >> 6) | ((xored[i] & 0x10) >> 4)
		c := (xored[i] & 0x78) >> 3
		val := sBoxLookup(r, c, i)
		output = (output << 4) | val
	}

	// P permutation
	result := make([]byte, 4)
	outBits := make([]byte, 4)
	binary.BigEndian.PutUint32(outBits, uint32(output))
	pOut := permute(outBits, desPTable, 32)
	copy(result, pOut)
	return result
}

// Full DES decrypt
func desDecrypt(ct []byte, key []byte) []byte {
	subkeys := desKeySchedule(key)
	// Apply initial permutation
	ip := desIP(ct)
	L := make([]byte, 4)
	R := make([]byte, 4)
	copy(L, ip[:4])
	copy(R, ip[4:])

	for i := 15; i >= 0; i-- {
		newR := make([]byte, 4)
		copy(newR, L)
		f := desF(R, subkeys[i])
		for j := 0; j < 4; j++ {
			newR[j] ^= f[j]
		}
		copy(L, R)
		copy(R, newR)
	}

	// Combine (R then L for DES final)
	combined := append(R, L...)
	return desFP(combined)
}

// Check if data looks like GBK/ASCII text
func looksLikeText(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	printable := 0
	for _, b := range data {
		if (b >= 0x20 && b < 0x7F) || (b >= 0x80) {
			printable++
		}
	}
	return float64(printable)/float64(len(data)) > 0.6
}

// isGBK checks if bytes could be GBK encoded Chinese
func isGBK(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	i := 0
	for i < len(data) {
		if data[i] < 0x80 {
			i++
			continue
		}
		// GBK lead byte: 0x81-0xFE
		if data[i] >= 0x81 && data[i] <= 0xFE && i+1 < len(data) {
			// Trail byte: 0x40-0xFE (excluding 0x7F)
			if data[i+1] >= 0x40 && data[i+1] <= 0xFE && data[i+1] != 0x7F {
				i += 2
				continue
			}
		}
		return false
	}
	return true
}

// Capture raw sockets - uses AF_INET with IPPROTO_IP to capture all IP packets
func main() {
	fmt.Println("=== TCP Traffic Decryptor ===")
	fmt.Println("Target: 101.245.71.27:6666")
	fmt.Println("DES Key: c9 f1 c5 a9 d5 e9 c6 b7")
	fmt.Println()

	// The DES key found in memory
	desKey := []byte{0xc9, 0xf1, 0xc5, 0xa9, 0xd5, 0xe9, 0xc6, 0xb7}

	// Try to read captured pcap data if available
	// Or use raw socket capture

	// First, let's try to read any saved capture files
	captureDir := "f:/code/trade_decipher/data/"
	entries, _ := os.ReadDir(captureDir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pcap") || strings.HasSuffix(e.Name(), ".pcapng") {
			fmt.Printf("Found capture file: %s\n", e.Name())
			data, _ := os.ReadFile(captureDir + e.Name())
			processPCAP(data, desKey)
		}
	}

	fmt.Println("\n=== Attempting raw socket capture ===")
	fmt.Println("This requires administrator privileges.")
	fmt.Println("Looking for traffic to 101.245.71.27...")

	// Try to create a raw socket
	rawSocket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		fmt.Printf("Raw socket failed: %v\n", err)
		fmt.Println("\nFalling back to manual capture mode...")
		fmt.Println("Please:")
		fmt.Println("1. Open Wireshark")
		fmt.Println("2. Filter: ip.addr == 101.245.71.27")
		fmt.Println("3. Capture some traffic")
		fmt.Println("4. Save as data/capture.pcap")
		fmt.Println("5. Re-run this tool")
		return
	}
	defer syscall.CloseHandle(syscall.Handle(rawSocket))

	// Bind to all interfaces
	addr := syscall.SockaddrInet4{
		Family: syscall.AF_INET,
		Addr:   [4]byte{0, 0, 0, 0},
	}
	if err := syscall.Bind(rawSocket, &addr); err != nil {
		fmt.Printf("Bind failed: %v\n", err)
		return
	}

	// Enable promiscuous mode (IOCTL)
	// SIO_RCVALL = 0x98000001
	ioctlCode := uint32(0x98000001)
	mode := uint32(1)
	var bytesReturned uint32
	syscall.WSAIoctl(syscall.Handle(rawSocket), ioctlCode,
		(*byte)(unsafe.Pointer(&mode)), 4,
		nil, 0, &bytesReturned, nil, nil)

	fmt.Println("[+] Raw socket listening...")

	buf := make([]byte, 65536)
	packetCount := 0

	for packetCount < 50 { // Capture up to 50 packets
		syscall.SetsockoptInt(rawSocket, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, 5000)
		n, _, err := syscall.Recvfrom(rawSocket, buf, 0)
		if err != nil {
			if packetCount > 0 {
				break
			}
			continue
		}

		packet := buf[:n]
		protocol, srcIP, dstIP, payload := parseIPPacket(packet)

		if protocol != 6 { // Not TCP
			continue
		}

		if srcIP != "101.245.71.27" && dstIP != "101.245.71.27" {
			continue
		}

		srcPort, dstPort, tcpPayload := parseTCPPacket(payload)
		if tcpPayload == nil || len(tcpPayload) == 0 {
			continue
		}

		packetCount++
		direction := "SEND"
		if dstIP == "101.245.71.27" {
			direction = "RECV"
		}

		fmt.Printf("\n--- Packet #%d [%s] %s:%d -> %s:%d (%d bytes) ---\n",
			packetCount, direction, srcIP, srcPort, dstIP, dstPort, len(tcpPayload))
		fmt.Printf("  Hex: %s\n", hex.EncodeToString(tcpPayload[:min(64, len(tcpPayload))]))

		// Try DES decryption
		if len(tcpPayload) >= 8 && len(tcpPayload)%8 == 0 {
			decrypted := desDecryptECB(tcpPayload, desKey)
			if decrypted != nil && looksLikeText(decrypted) {
				fmt.Printf("  [SUCCESS] DES decrypted: %q\n", decrypted[:min(40, len(decrypted))])
				if isGBK(decrypted) {
					fmt.Printf("  [GBK TEXT!] Possible Chinese text detected\n")
				}
			} else if decrypted != nil {
				// Check if first few bytes look like text
				if len(decrypted) >= 4 {
					printable := 0
					for _, b := range decrypted[:min(8, len(decrypted))] {
						if (b >= 0x20 && b < 0x7F) || b >= 0x80 {
							printable++
						}
					}
					if float64(printable)/float64(min(8, len(decrypted))) > 0.5 {
						fmt.Printf("  [PARTIAL] DES decrypted (partial match): %s\n",
							hex.EncodeToString(decrypted[:min(16, len(decrypted))]))
					}
				}
			}
		} else if len(tcpPayload) >= 8 {
			// Not aligned to 8 bytes - try first block only
			block := tcpPayload[:8]
			decrypted := desDecrypt(block, desKey)
			fmt.Printf("  DES decrypt (first block): %s\n", hex.EncodeToString(decrypted))
		}
	}

	fmt.Printf("\n=== Captured %d packets ===\n", packetCount)
}

func desDecryptECB(ciphertext []byte, key []byte) []byte {
	result := make([]byte, len(ciphertext))
	for i := 0; i < len(ciphertext); i += 8 {
		block := ciphertext[i : i+8]
		pt := desDecrypt(block, key)
		copy(result[i:], pt)
	}
	return result
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func processPCAP(data []byte, desKey []byte) {
	fmt.Println("Processing PCAP file...")
	// Simple PCAP parser
	offset := 24 // Skip global header
	count := 0
	for offset < len(data) {
		if offset+16 > len(data) {
			break
		}
		// Packet header: timestamp (4), micro (4), caplen (4), len (4)
		capLen := binary.LittleEndian.Uint32(data[offset+8 : offset+12])
		offset += 16

		if offset+int(capLen) > len(data) {
			break
		}
		packet := data[offset : offset+int(capLen)]
		offset += int(capLen)

		_, srcIP, dstIP, payload := parseIPPacket(packet)
		if srcIP != "101.245.71.27" && dstIP != "101.245.71.27" {
			continue
		}

		_, _, tcpPayload := parseTCPPacket(payload)
		if tcpPayload == nil || len(tcpPayload) == 0 {
			continue
		}

		count++
		direction := "RECV"
		if dstIP == "101.245.71.27" {
			direction = "SEND"
		}

		fmt.Printf("\n--- PCAP Packet #%d [%s] (%d bytes) ---\n", count, direction, len(tcpPayload))
		fmt.Printf("  Hex: %s\n", hex.EncodeToString(tcpPayload[:min(64, len(tcpPayload))]))

		// Try DES decryption
		if len(tcpPayload) >= 8 && len(tcpPayload)%8 == 0 {
			decrypted := desDecryptECB(tcpPayload, desKey)
			if decrypted != nil {
				// Check for text
				printable := 0
				for _, b := range decrypted {
					if (b >= 0x20 && b < 0x7F) || b >= 0x80 {
						printable++
					}
				}
				pct := float64(printable) / float64(len(decrypted))
				if pct > 0.5 {
					fmt.Printf("  [MATCH %.0f%%] Decrypted: %q\n", pct*100,
						decrypted[:min(60, len(decrypted))])
				}
			}
		} else if len(tcpPayload) >= 8 {
			block := tcpPayload[:8]
			decrypted := desDecrypt(block, desKey)
			fmt.Printf("  DES (first 8): %s\n", hex.EncodeToString(decrypted))
		}

		if count > 30 {
			break
		}
	}
	fmt.Printf("\nProcessed %d packets from PCAP\n", count)
}
