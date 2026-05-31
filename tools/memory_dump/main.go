package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modKernel32         = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess     = modKernel32.NewProc("OpenProcess")
	procReadProcessMemory = modKernel32.NewProc("ReadProcessMemory")
	procCloseHandle     = modKernel32.NewProc("CloseHandle")
	procEnumProcesses   = modKernel32.NewProc("K32EnumProcesses")
	procGetProcessImageFileName = modKernel32.NewProc("K32GetProcessImageFileNameW")
)

const (
	PROCESS_VM_READ     = 0x0010
	PROCESS_QUERY_INFORMATION = 0x0400
	MAX_PATH            = 260
)

func openProcess(pid uint32) (syscall.Handle, error) {
	handle, _, err := procOpenProcess.Call(
		uintptr(PROCESS_VM_READ|PROCESS_QUERY_INFORMATION),
		0,
		uintptr(pid),
	)
	if handle == 0 {
		return 0, fmt.Errorf("OpenProcess failed for PID %d: %v", pid, err)
	}
	return syscall.Handle(handle), nil
}

func readProcessMemory(handle syscall.Handle, addr uintptr, buf []byte) error {
	var bytesRead uintptr
	ret, _, err := procReadProcessMemory.Call(
		uintptr(handle),
		addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ret == 0 {
		return fmt.Errorf("ReadProcessMemory at 0x%x failed: %v (read %d bytes)", addr, err, bytesRead)
	}
	return nil
}

func findProcesses() ([]ProcessInfo, error) {
	var pids [1024]uint32
	var needed uint32
	neededPtr := uintptr(unsafe.Pointer(&needed))

	ret, _, _ := procEnumProcesses.Call(
		uintptr(unsafe.Pointer(&pids[0])),
		uintptr(len(pids)*4),
		uintptr(unsafe.Pointer(neededPtr)),
	)
	if ret == 0 {
		return nil, fmt.Errorf("EnumProcesses failed")
	}

	count := needed / 4
	var result []ProcessInfo

	for i := uint32(0); i < count; i++ {
		if pids[i] == 0 {
			continue
		}
		path := getProcessPath(pids[i])
		result = append(result, ProcessInfo{PID: pids[i], Path: path})
	}
	return result, nil
}

func getProcessPath(pid uint32) string {
	handle, _, _ := procOpenProcess.Call(
		uintptr(PROCESS_QUERY_INFORMATION),
		0,
		uintptr(pid),
	)
	if handle == 0 {
		return ""
	}
	defer procCloseHandle.Call(handle)

	var pathBuf [MAX_PATH]uint16
	ret, _, _ := procGetProcessImageFileName.Call(
		handle,
		uintptr(unsafe.Pointer(&pathBuf[0])),
		uintptr(MAX_PATH),
	)
	if ret == 0 {
		return ""
	}
	return syscall.UTF16ToString(pathBuf[:])
}

type ProcessInfo struct {
	PID  uint32
	Path string
}

type MemoryRegion struct {
	Address uintptr
	Size    int
	Data    []byte
}

func main() {
	fmt.Println("=== 进程内存分析工具 ===")
	fmt.Println()

	// Step 1: Find running trade processes
	fmt.Println("--- 步骤1: 查找交易进程 ---")
	processes, err := findProcesses()
	if err != nil {
		fmt.Printf("查找进程失败: %v (非管理员可能权限不足)\n", err)
		fmt.Println("尝试以管理员权限运行此工具")
	}

	tradeProcesses := []ProcessInfo{}
	for _, p := range processes {
		if strings.Contains(p.Path, "神农") || strings.Contains(p.Path, "isky") ||
			strings.Contains(p.Path, "skyUpdate") || strings.Contains(p.Path, "C4dll") ||
			strings.Contains(p.Path, "SkyEng") || strings.Contains(p.Path, "trade") {
			fmt.Printf("  PID %d: %s\n", p.PID, p.Path)
			tradeProcesses = append(tradeProcesses, p)
		}
	}

	if len(tradeProcesses) == 0 {
		fmt.Println("  未找到运行中的交易进程")
		fmt.Println()
		fmt.Println("--- 备用方案: 静态分析 DLL ---")
		analyzeDLLsStatic()
		return
	}

	// Step 2: Read process memory
	fmt.Println()
	fmt.Println("--- 步骤2: 读取进程内存 ---")

	for _, proc := range tradeProcesses {
		fmt.Printf("\n分析进程: %s (PID %d)\n", proc.Path, proc.PID)

		handle, err := openProcess(proc.PID)
		if err != nil {
			fmt.Printf("  打开进程失败: %v\n", err)
			continue
		}
		defer procCloseHandle.Call(uintptr(handle))

		// Read the first 1MB of process memory in chunks
		// We'll look for interesting patterns
		fmt.Println("  扫描内存中的加密密钥/网络数据...")
		scanProcessMemory(handle)
	}

	// Also do static analysis
	fmt.Println()
	analyzeDLLsStatic()
}

func scanProcessMemory(handle syscall.Handle) {
	// Scan memory ranges that typically contain loaded DLLs and data
	// On Windows, DLLs are typically loaded at their preferred base address
	// or somewhere in the 0x10000000+ range

	// Try reading from the likely base address of C4dll.dll (0x10000000)
	baseAddr := uintptr(0x10000000)
	chunkSize := 4096

	for i := 0; i < 256; i++ { // Read first 1MB
		addr := baseAddr + uintptr(i)*uintptr(chunkSize)
		buf := make([]byte, chunkSize)
		err := readProcessMemory(handle, addr, buf)
		if err != nil {
			// Skip unreadable regions
			continue
		}

		// Look for patterns:
		// 1. SAVEKEY-like strings (A-P alphabet, 20 chars)
		// 2. IP addresses
		// 3. TCP session data
		// 4. Decrypted data blocks

		// Check for SAVEKEY pattern
		if bytes.Contains(buf, []byte("SAVEKEY")) {
			fmt.Printf("  [0x%08x] Found SAVEKEY!\n", addr)
		}
		// Check for IP address pattern
		ipRe := regexp.MustCompile(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`)
		if ipRe.Match(buf) {
			matches := ipRe.FindAll(buf, -1)
			for _, m := range matches {
				parts := bytes.Split(m, []byte("."))
				valid := true
				for _, p := range parts {
					n, _ := strconv.Atoi(string(p))
					if n < 0 || n > 255 {
						valid = false
						break
					}
				}
				if valid && len(matches) <= 5 {
					fmt.Printf("  [0x%08x] Found IP: %s\n", addr, string(m))
				}
			}
		}
		// Check for A-P encoded strings (20+ chars)
		apRe := regexp.MustCompile(`[A-P]{16,}`)
		if apRe.Match(buf) {
			matches := apRe.FindAll(buf, -1)
			for _, m := range matches {
				fmt.Printf("  [0x%08x] Found A-P encoded: %s\n", addr, string(m))
			}
		}
		// Check for SYSINFONEW2
		if bytes.Contains(buf, []byte("SYSINFONEW2")) {
			fmt.Printf("  [0x%08x] Found SYSINFONEW2!\n", addr)
		}
	}

	// Also scan the stack region (0x00xxxxxx typically)
	stackBase := uintptr(0x00100000)
	for i := 0; i < 64; i++ {
		addr := stackBase + uintptr(i)*uintptr(chunkSize)
		buf := make([]byte, chunkSize)
		err := readProcessMemory(handle, addr, buf)
		if err != nil {
			continue
		}

		if bytes.Contains(buf, []byte("snzp")) {
			fmt.Printf("  [0x%08x] Found credentials!\n", addr)
			// Print surrounding context
			idx := bytes.Index(buf, []byte("snzp"))
			start := max(0, idx-20)
			end := min(len(buf), idx+40)
			fmt.Printf("    Context: %s\n", string(buf[start:end]))
		}
	}
}

func analyzeDLLsStatic() {
	fmt.Println()
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("--- 静态分析 DLL ---")
	fmt.Println()

	tradeDir := "E:/trade"
	dllFiles := []string{"C4dll.dll", "SkyEng.dll", "SkyCHT.dll", "vic32.dll", "ZipArchive.dll"}

	for _, dllName := range dllFiles {
		path := filepath.Join(tradeDir, dllName)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		fmt.Printf("\n%s:\n", dllName)

		// Check if .NET
		if isDotNet(data) {
			fmt.Printf("  [!] .NET 程序集 - 可使用 dnSpy/ILSpy 反编译!\n")
			analyzeDotNet(path)
		}

		// PE info
		f, err := pe.Open(path)
		if err != nil {
			continue
		}

		// Check for encryption patterns in code
		fmt.Printf("  编译时间: %s (0x%x)\n", f.FileHeader.TimeDateStamp, f.FileHeader.TimeDateStamp)

		// Search for crypto constants
		findCryptoConstants(data)

		f.Close()
	}
}

func analyzeDotNet(path string) {
	// For .NET assemblies, we can use reflection without running the process
	fmt.Printf("  .NET 程序集: %s\n", path)
	fmt.Printf("  建议使用以下工具反编译:\n")
	fmt.Printf("    - dnSpy (https://github.com/dnSpy/dnSpy)\n")
	fmt.Printf("    - ILSpy (https://github.com/icsharpcode/ILSpy)\n")
	fmt.Printf("    - dotPeek (https://www.jetbrains.com/decompiler/)\n")
	fmt.Printf("  直接打开即可查看源代码和密钥!\n")
}

func findCryptoConstants(data []byte) {
	// Look for AES S-box
	aesSBox := []byte{0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5}
	idx := bytes.Index(data, aesSBox)
	if idx >= 0 {
		fmt.Printf("  [!] AES S-box found at 0x%x\n", idx)
	}

	// Look for common key sizes in data sections
	// 16-byte AES key patterns
	for i := 0; i < len(data)-16; i += 16 {
		block := data[i : i+16]
		// Skip all-zero or all-FF blocks
		allZero := true
		allFF := true
		for _, b := range block {
			if b != 0 {
				allZero = false
			}
			if b != 0xFF {
				allFF = false
			}
		}
		if allZero || allFF {
			continue
		}

		// Check if this looks like a key (non-repeating, non-zero, reasonable entropy)
		entropy := calcEntropy(block)
		if entropy > 3.5 && entropy < 4.5 {
			// Check if surrounded by other non-zero blocks (key might be part of a larger structure)
			nonZeroBefore := 0
			if i >= 16 {
				for _, b := range data[i-16 : i] {
					if b != 0 {
						nonZeroBefore++
					}
				}
			}
			nonZeroAfter := 0
			if i+32 <= len(data) {
				for _, b := range data[i+16 : i+32] {
					if b != 0 {
						nonZeroAfter++
					}
				}
			}
			if nonZeroBefore >= 8 && nonZeroAfter >= 8 {
				fmt.Printf("  [0x%06x] 可能密钥(16字节, 熵=%.2f): % x\n", i, entropy, block)
			}
		}
	}
}

func calcEntropy(data []byte) float64 {
	counts := make(map[byte]int)
	for _, b := range data {
		counts[b]++
	}
	entropy := 0.0
	n := float64(len(data))
	for _, c := range counts {
		p := float64(c) / n
		if p > 0 {
			entropy -= p * (log2(p))
		}
	}
	return entropy
}

func log2(x float64) float64 {
	return math.Log(x) / math.Log(2)
}

func isDotNet(data []byte) bool {
	if len(data) < 0x100 {
		return false
	}
	e_lfanew := binary.LittleEndian.Uint32(data[0x3C:])
	if int(e_lfanew)+6 >= len(data) {
		return false
	}
	if string(data[e_lfanew:e_lfanew+4]) != "PE\x00\x00" {
		return false
	}
	optOff := int(e_lfanew) + 24
	if optOff+4 >= len(data) {
		return false
	}
	magic := binary.LittleEndian.Uint16(data[optOff:])
	var numDataDirs, dataDirOff int
	if magic == 0x10B {
		numDataDirs = int(binary.LittleEndian.Uint16(data[optOff+224:]))
		dataDirOff = optOff + 226
	} else if magic == 0x20B {
		numDataDirs = int(binary.LittleEndian.Uint16(data[optOff+240:]))
		dataDirOff = optOff + 242
	} else {
		return false
	}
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

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
