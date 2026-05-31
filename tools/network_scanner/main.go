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
		fmt.Println("Usage: network_scanner <pid>")
		return
	}

	fmt.Printf("=== Network Data Scanner ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_ACCESS), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\n", err)
		return
	}
	defer procCloseHandle.Call(handle)

	// The server IP 101.245.71.27 as bytes
	serverIP := []byte{101, 245, 71, 27}
	serverIP_str := []byte("101.245.71.27")

	// Scan all committed, readable regions
	var mbi MEMORY_BASIC_INFORMATION
	var addr uintptr
	totalScanned := 0

	fmt.Println("Scanning for network-related data...")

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

		if mbi.State == MEM_COMMIT && mbi.RegionSize > 0 {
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
					totalScanned += len(buf)

					// 1. Search for the server IP bytes
					ipIdx := bytes.Index(buf, serverIP)
					if ipIdx >= 0 {
						// Check if this is the string version
						strIdx := bytes.Index(buf[ipIdx-5:], serverIP_str)
						if strIdx >= 0 {
							// Skip - this is the IP string we already found
							// Only report if there's binary data after it
							afterIP := buf[strIdx+13:]
							if len(afterIP) > 20 {
								hasBinary := false
								for _, b := range afterIP[:20] {
									if b > 0x7F || (b < 0x20 && b != 0x0A && b != 0x0D && b != 0x00) {
										hasBinary = true
										break
									}
								}
								if hasBinary {
									fmt.Printf("\n*** Binary data near IP string at VA 0x%08x ***\n", mbi.BaseAddress+uintptr(strIdx))
									fmt.Printf("  After IP: %s\n", hex.EncodeToString(afterIP[:min(64, len(afterIP))]))
									// Save
									outPath := fmt.Sprintf("f:/code/trade_decipher/data/net_data_ip_0x%08x.bin", uint32(mbi.BaseAddress+uintptr(strIdx)))
									os.WriteFile(outPath, afterIP[:min(1024, len(afterIP))], 0644)
									fmt.Printf("  => Saved to %s\n", outPath)
								}
							}
						}
					}

					// 2. Search for socket-related patterns
					// Winsock socket data structure
					for _, pattern := range [][]byte{
						[]byte{0x02, 0x00, 0x1A, 0x0A}, // sockaddr_in: AF_INET=2, port=6666 (0x1A0A in network byte order)
						[]byte("WSAData"),
						[]byte("WSABUF"),
					} {
						idx := 0
						for {
							pos := bytes.Index(buf[idx:], pattern)
							if pos < 0 {
								break
							}
							absPos := idx + pos
							fmt.Printf("\n*** Found socket pattern at VA 0x%08x ***\n", mbi.BaseAddress+uintptr(absPos))
							ctx := buf[max(0, absPos-16):min(absPos+64, len(buf))]
							fmt.Printf("  Hex: %s\n", hex.EncodeToString(ctx))
							asciiStr := ""
							for _, b := range ctx {
								if b >= 0x20 && b < 0x7F {
									asciiStr += string(rune(b))
								} else {
									asciiStr += "."
								}
							}
							fmt.Printf("  ASCII: %s\n", asciiStr)
							idx = absPos + 1
						}
					}

					// 3. Search for port 6666 in network byte order: 0x1A 0x0A
					portPattern := []byte{0x1A, 0x0A}
					idx := 0
					for {
						pos := bytes.Index(buf[idx:], portPattern)
						if pos < 0 {
							break
						}
						absPos := idx + pos
						// Check if preceded by AF_INET (0x0002)
						if absPos >= 2 {
							if buf[absPos-2] == 0x00 && buf[absPos-1] == 0x02 {
								// This is a sockaddr_in struct!
								fmt.Printf("\n*** Found sockaddr_in (port 6666) at VA 0x%08x ***\n", mbi.BaseAddress+uintptr(absPos-2))
								// Dump 32 bytes
								ctx := buf[max(0, absPos-16):min(absPos+32, len(buf))]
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
									fmt.Printf("    0x%08x: %-48s %s\n",
										mbi.BaseAddress+uintptr(max(0, absPos-16+i)),
										hStr, aStr)
								}

								// Save this region
								outPath := fmt.Sprintf("f:/code/trade_decipher/data/net_sockaddr_0x%08x.bin", uint32(mbi.BaseAddress+uintptr(absPos)))
								os.WriteFile(outPath, buf[max(0, absPos-32):min(absPos+64, len(buf))], 0644)
								fmt.Printf("  => Saved\n")
							}
						}
						idx = absPos + 2
					}

					// 4. Search for high-entropy blocks that might be encrypted data
					// Look for blocks with entropy > 6.0
					for i := 0; i+64 <= len(buf); i += 64 {
						block := buf[i : i+64]
						ent := shannonEntropy(block)
						if ent > 6.5 {
							// Check if this region has any recognizable patterns
							hasIP := bytes.Contains(block, serverIP) || bytes.Contains(block, serverIP_str)
							hasPort := bytes.Contains(block, portPattern)
							if hasIP || hasPort {
								fmt.Printf("\n*** High-entropy block with server ref at VA 0x%08x (entropy: %.2f) ***\n",
									mbi.BaseAddress+uintptr(i), ent)
								fmt.Printf("  Hex: %s\n", hex.EncodeToString(block))
							}
						}
					}

					// 5. Search for TCP-like message patterns
					// Many protocols start with a length prefix (2 or 4 bytes)
					// Look for sequences that might be length-prefixed messages
					for i := 4; i+10 < len(buf); i++ {
						// Check for 2-byte length prefix (big-endian)
						if buf[i] == 0x00 && buf[i+1] > 0 && buf[i+1] < 0x40 {
							msgLen := int(buf[i+1])
							if i+2+msgLen <= len(buf) {
								msg := buf[i+2 : i+2+msgLen]
								ent := shannonEntropy(msg)
								if ent > 5.0 {
									// Could be encrypted message
									fmt.Printf("\n*** Possible TCP message (len=%d) at VA 0x%08x (entropy: %.2f) ***\n",
										msgLen, mbi.BaseAddress+uintptr(i+2), ent)
									fmt.Printf("  Hex: %s\n", hex.EncodeToString(msg[:min(64, len(msg))]))

									// Try DES decryption
									desKey := []byte{0xc9, 0xf1, 0xc5, 0xa9, 0xd5, 0xe9, 0xc6, 0xb7}
									if len(msg) >= 8 && len(msg)%8 == 0 {
										decrypted := desDecryptECB(msg, desKey)
										printable := 0
										for _, b := range decrypted {
											if (b >= 0x20 && b < 0x7F) || b >= 0x80 {
												printable++
											}
										}
										pct := float64(printable) / float64(len(decrypted)) * 100
										if pct > 70 {
											// Check if it looks like real text
											asciiCount := 0
											for _, b := range decrypted {
												if b >= 0x20 && b < 0x7F {
													asciiCount++
												}
											}
											asciiPct := float64(asciiCount) / float64(len(decrypted)) * 100
											if asciiPct > 40 {
												fmt.Printf("  [DES-ECB decrypted (%.0f%% ASCII)]: %q\n", asciiPct,
													decrypted[:min(60, len(decrypted))])
											}
										}
									}

									// Save
									outPath := fmt.Sprintf("f:/code/trade_decipher/data/net_msg_0x%08x_len%d.bin",
										uint32(mbi.BaseAddress+uintptr(i+2)), msgLen)
									os.WriteFile(outPath, msg[:min(1024, len(msg))], 0644)
								}
							}
						}
					}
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

	fmt.Printf("\nTotal scanned: %d bytes (%.1f MB)\n", totalScanned, float64(totalScanned)/1024/1024)
	fmt.Println("\n=== Done ===")
}

func shannonEntropy(data []byte) float64 {
	freq := make(map[byte]int)
	for _, b := range data {
		freq[b]++
	}
	var ent float64
	for _, count := range freq {
		p := float64(count) / float64(len(data))
		if p > 0 {
			ent -= p * log2(p)
		}
	}
	return ent
}

func log2(x float64) float64 {
	// Simple log2
	return float64(uintptr(x)) // placeholder, use math.Log2
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
