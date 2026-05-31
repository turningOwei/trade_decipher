package main

import (
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	modDbgHelp               = syscall.NewLazyDLL("dbghelp.dll")
	procOpenProcess          = modKernel32.NewProc("OpenProcess")
	procCloseHandle          = modKernel32.NewProc("CloseHandle")
	procReadProcessMemory    = modKernel32.NewProc("ReadProcessMemory")
	procWriteProcessMemory   = modKernel32.NewProc("WriteProcessMemory")
	procDebugActiveProcess   = modKernel32.NewProc("DebugActiveProcess")
	procDebugActiveProcessStop = modKernel32.NewProc("DebugActiveProcessStop")
	procWaitForDebugEvent    = modKernel32.NewProc("WaitForDebugEvent")
	procContinueDebugEvent   = modKernel32.NewProc("ContinueDebugEvent")
	procGetThreadContext     = modKernel32.NewProc("GetThreadContext")
	procSetThreadContext     = modKernel32.NewProc("SetThreadContext")
	procOpenThread           = modKernel32.NewProc("OpenThread")
	procEnumerateProcessModules = modKernel32.NewProc("K32EnumProcessModulesEx")
	procGetModuleFileNameEx  = modKernel32.NewProc("K32GetModuleFileNameExW")
	procGetModuleInformation = syscall.NewLazyDLL("psapi.dll").NewProc("GetModuleInformation")
)

const (
	PROCESS_ALL_CONTENT     = 0x1F0FFF
	THREAD_GET_CONTEXT     = 0x0008
	THREAD_SET_CONTEXT     = 0x0010
	CONTEXT_i386           = 0x00010000
	CONTEXT_CONTROL        = CONTEXT_i386 | 0x00000001
	EXCEPTION_BREAKPOINT   = 0x80000003
	DBG_CONTINUE           = 0x00010002

	// Win32 debug event types
	EXCEPTION_DEBUG_EVENT      = 1
	CREATE_THREAD_DEBUG_EVENT  = 2
	CREATE_PROCESS_DEBUG_EVENT = 3
	EXIT_THREAD_DEBUG_EVENT    = 4
	EXIT_PROCESS_DEBUG_EVENT   = 5
	LOAD_DLL_DEBUG_EVENT       = 6
	UNLOAD_DLL_DEBUG_EVENT     = 7
	OUTPUT_DEBUG_STRING_EVENT  = 8
	RIP_EVENT                  = 9
)

// DEBUG_EVENT from Win32
type DEBUG_EVENT struct {
	EventType     uint32
	ProcessId     uint32
	ThreadId      uint32
	Union         [40]byte // CREATE_PROCESS_DEBUG_INFO / EXCEPTION_DEBUG_INFO / etc.
}

// x86 CONTEXT (aligned for GetThreadContext)
type CONTEXT32 struct {
	ContextFlags      uint32
	Dr0               uint32
	Dr1               uint32
	Dr2               uint32
	Dr3               uint32
	Dr6               uint32
	Dr7               uint32
	FloatSave         [112]byte
	SegGs             uint32
	SegFs             uint32
	SegEs             uint32
	SegDs             uint32
	Edi               uint32
	Esi               uint32
	Ebx               uint32
	Edx               uint32
	Ecx               uint32
	Eax               uint32
	Ebp               uint32
	Eip               uint32
	SegCs             uint32
	EFlags            uint32
	Esp               uint32
	SegSs             uint32
	ExtendedRegisters [512]byte
}

type Breakpoint struct {
	Address    uintptr
	OriginalByte byte
	Function   string
	ParamCount int
	HitCount   int
}

type ModuleInfo struct {
	Name string
	Base uintptr
	Size uint32
}

func main() {
	pid := uint32(0)
	if len(os.Args) >= 2 {
		fmt.Sscanf(os.Args[1], "%d", &pid)
	}
	if pid == 0 {
		fmt.Println("Usage: api_debugger <pid>")
		fmt.Println("Attaches to a running process and hooks CryptoAPI/send/recv functions.")
		return
	}

	fmt.Printf("=== API Debugger (方案B: 动态调试分析) ===\n")
	fmt.Printf("Target: PID %d\n\n", pid)

	// Open process for VM read/write (we'll use DebugActiveProcess for debug access)
	handle, _, err := procOpenProcess.Call(uintptr(PROCESS_ALL_CONTENT), 0, uintptr(pid))
	if handle == 0 {
		fmt.Printf("OpenProcess failed: %v\nRun as Administrator.\n", err)
		return
	}
	defer procCloseHandle.Call(handle)
	fmt.Println("[+] Process opened.")

	// Enumerate modules
	fmt.Println("\n--- Modules ---")
	modules := enumerateModules(handle, pid)
	for _, m := range modules {
		fmt.Printf("  0x%08x  %s\n", m.Base, m.Name)
	}

	crypt32Addr := findModuleByName(modules, "crypt32.dll")
	advapi32Addr := findModuleByName(modules, "advapi32.dll")
	wsock32Addr := findModuleByName(modules, "wsock32.dll")
	ws2_32Addr := findModuleByName(modules, "ws2_32.dll")

	fmt.Printf("\n  crypt32.dll:   0x%08x\n", crypt32Addr)
	fmt.Printf("  advapi32.dll:  0x%08x\n", advapi32Addr)
	fmt.Printf("  wsock32.dll:   0x%08x\n", wsock32Addr)
	fmt.Printf("  ws2_32.dll:    0x%08x\n", ws2_32Addr)

	// Target APIs: map function name -> local DLL to load
	apiTargets := []struct {
		Name       string
		DllName    string
		ParamCount int
	}{
		{"CryptDeriveKey", "advapi32.dll", 4},
		{"CryptEncrypt", "advapi32.dll", 7},
		{"CryptDecrypt", "advapi32.dll", 6},
		{"CryptCreateHash", "advapi32.dll", 4},
		{"CryptHashData", "advapi32.dll", 4},
		{"send", "ws2_32.dll", 4},
		{"recv", "ws2_32.dll", 4},
		{"WSASend", "ws2_32.dll", 7},
		{"WSARecv", "ws2_32.dll", 7},
	}

	var breakpoints []*Breakpoint
	fmt.Println("\n--- Resolving API addresses (via RVA mapping) ---")
	for _, t := range apiTargets {
		addr := resolveAPIAddress(t.DllName, t.Name, modules)
		if addr != 0 {
			origByte := readByte(handle, addr)
			fmt.Printf("  %-20s 0x%08x (first byte: 0x%02x)\n", t.Name, addr, origByte)
			breakpoints = append(breakpoints, &Breakpoint{
				Address:      addr,
				OriginalByte: origByte,
				Function:     t.Name,
				ParamCount:   t.ParamCount,
			})
		} else {
			fmt.Printf("  %-20s NOT FOUND\n", t.Name)
		}
	}

	if len(breakpoints) == 0 {
		fmt.Println("\nNo API functions found. Exiting.")
		return
	}

	// Attach debugger FIRST (this auto-suspends all threads)
	fmt.Println("\n--- Attaching debugger ---")
	ret, _, err := procDebugActiveProcess.Call(uintptr(pid))
	if ret == 0 {
		fmt.Printf("DebugActiveProcess failed: %v\n", err)
		return
	}
	fmt.Println("[+] Attached. All threads suspended.")

	// NOW set breakpoints (threads are suspended, safe to write)
	fmt.Println("\n--- Setting breakpoints (threads suspended) ---")
	for _, bp := range breakpoints {
		err := writeByte(handle, bp.Address, 0xCC)
		if err != nil {
			fmt.Printf("  FAILED: %s at 0x%x: %v\n", bp.Function, bp.Address, err)
		} else {
			fmt.Printf("  SET: %s at 0x%x\n", bp.Function, bp.Address)
		}
	}

	// Debug event loop
	fmt.Println("\n=== Monitoring API calls (Ctrl+C to stop) ===\n")
	maxHits := 50
	totalHits := 0

	for totalHits < maxHits {
		var event DEBUG_EVENT
		ret, _, _ = procWaitForDebugEvent.Call(
			uintptr(unsafe.Pointer(&event)),
			uintptr(5000), // 5s timeout
		)
		if ret == 0 {
			// Timeout - user can Ctrl+C
			continue
		}

		// Default: continue the event
		procContinueDebugEvent.Call(
			uintptr(event.ProcessId),
			uintptr(event.ThreadId),
			uintptr(DBG_CONTINUE),
		)

		switch event.EventType {
		case EXCEPTION_DEBUG_EVENT:
			// Check if it's our breakpoint
			excCode := binary.LittleEndian.Uint32(event.Union[0:4])
			if excCode == EXCEPTION_BREAKPOINT {
				excAddr := uintptr(binary.LittleEndian.Uint32(event.Union[12:16]))
				for _, bp := range breakpoints {
					if excAddr == bp.Address {
						processBreakpoint(handle, &event, bp, &totalHits)
						break
					}
				}
			}

		case CREATE_PROCESS_DEBUG_EVENT:
			fmt.Println("[+] Process created.")

		case EXIT_PROCESS_DEBUG_EVENT:
			fmt.Println("\n[!] Target process exited.")
			return
		}
	}

	// Cleanup: remove breakpoints
	fmt.Println("\n--- Cleaning up ---")
	for _, bp := range breakpoints {
		writeByte(handle, bp.Address, bp.OriginalByte)
		fmt.Printf("  Removed breakpoint: %s\n", bp.Function)
	}

	procDebugActiveProcessStop.Call(uintptr(pid))
	fmt.Println("[+] Detached.")
}

// ============================================================
// Helper functions
// ============================================================

func enumerateModules(handle uintptr, pid uint32) []ModuleInfo {
	var modules []ModuleInfo
	hModules := make([]uintptr, 1024)
	var needed uint32

	ret, _, _ := procEnumerateProcessModules.Call(
		handle,
		uintptr(unsafe.Pointer(&hModules[0])),
		uintptr(len(hModules)*8),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(0x03), // LIST_MODULES_ALL
	)
	if ret == 0 {
		return modules
	}

	count := needed / 8
	for i := uint32(0); i < count; i++ {
		hMod := hModules[i]
		nameBuf := make([]uint16, 512)
		ret2, _, _ := procGetModuleFileNameEx.Call(
			handle,
			hMod,
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(len(nameBuf)),
		)
		if ret2 == 0 {
			continue
		}
		name := syscall.UTF16ToString(nameBuf[:ret2])

		modules = append(modules, ModuleInfo{
			Name: name,
			Base: hMod,
			Size: 0,
		})
	}
	return modules
}

type MODULEINFO struct {
	lpBaseOfDll uintptr
	SizeOfImage uint32
	EntryPoint  uintptr
}

func findModuleByName(modules []ModuleInfo, name string) uintptr {
	for _, m := range modules {
		lowerName := strings.ToLower(m.Name)
		if len(lowerName) >= len(name) {
			if strings.HasSuffix(lowerName, strings.ToLower(name)) {
				return m.Base
			}
		}
	}
	return 0
}

func readByte(handle uintptr, addr uintptr) byte {
	buf := make([]byte, 1)
	var read uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle, addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	if ret != 0 && read == 1 {
		return buf[0]
	}
	return 0
}

func writeByte(handle uintptr, addr uintptr, b byte) error {
	buf := []byte{b}
	var written uintptr
	ret, _, _ := procWriteProcessMemory.Call(
		handle, addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&written)),
	)
	if ret == 0 {
		return fmt.Errorf("WriteProcessMemory failed at 0x%x", addr)
	}
	return nil
}

func readMemory(handle uintptr, addr uintptr, size int) []byte {
	buf := make([]byte, size)
	var read uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle, addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&read)),
	)
	if ret != 0 && read > 0 {
		return buf[:read]
	}
	return nil
}

// resolveAPIAddress computes the target address of a DLL function in the target process.
// Reads the 32-bit DLL from disk (SysWOW64), parses its export table, computes RVA,
// and maps to the target's loaded base.
func resolveAPIAddress(dllName string, funcName string, modules []ModuleInfo) uintptr {
	// Find the target process's loaded module base for this DLL
	var targetBase uintptr
	for _, m := range modules {
		lower := strings.ToLower(m.Name)
		if strings.HasSuffix(lower, strings.ToLower(dllName)) {
			targetBase = m.Base
			break
		}
	}
	if targetBase == 0 {
		fmt.Printf("    [debug] %s not found in target modules\n", dllName)
		return 0
	}

	// Try SysWOW64 first (32-bit DLL for WoW64 process), then System32
	possiblePaths := []string{
		filepath.Join(os.Getenv("WINDIR"), "SysWOW64", dllName),
		filepath.Join(os.Getenv("WINDIR"), "System32", dllName),
	}

	var rva uint32
	found := false

	for _, dllPath := range possiblePaths {
		f, err := os.Open(dllPath)
		if err != nil {
			continue
		}
		defer f.Close()

		p, err := pe.NewFile(f)
		if err != nil {
			continue
		}
		defer p.Close()

		if p.OptionalHeader == nil {
			continue
		}

		// Get export directory
		var expRVA uint32
		switch p.OptionalHeader.(type) {
		case *pe.OptionalHeader32:
			oh := p.OptionalHeader.(*pe.OptionalHeader32)
			if len(oh.DataDirectory) < 1 {
				continue
			}
			expRVA = oh.DataDirectory[0].VirtualAddress
		case *pe.OptionalHeader64:
			oh := p.OptionalHeader.(*pe.OptionalHeader64)
			if len(oh.DataDirectory) < 1 {
				continue
			}
			expRVA = oh.DataDirectory[0].VirtualAddress
		}

		if expRVA == 0 {
			continue
		}

		// Parse exports manually from the file
		section := getSectionByRVA(p, expRVA)
		if section == nil {
			continue
		}

		fileOff := expRVA - section.VirtualAddress + section.Offset

		// Read export directory (40 bytes)
		buf := make([]byte, 40)
		f.ReadAt(buf[:40], int64(fileOff))

		numberOfNames := binary.LittleEndian.Uint32(buf[24:])
		addressOfNamesRVA := binary.LittleEndian.Uint32(buf[32:])
		addressOfFunctionsRVA := binary.LittleEndian.Uint32(buf[28:])

		if numberOfNames == 0 {
			continue
		}

		// Read name RVA table
		nameSection := getSectionByRVA(p, addressOfNamesRVA)
		funcSection := getSectionByRVA(p, addressOfFunctionsRVA)
		if nameSection == nil || funcSection == nil {
			continue
		}

		nameFileOff := addressOfNamesRVA - nameSection.VirtualAddress + nameSection.Offset
		funcFileOff := addressOfFunctionsRVA - funcSection.VirtualAddress + funcSection.Offset

		nameBuf := make([]byte, numberOfNames*4)
		f.ReadAt(nameBuf, int64(nameFileOff))

		funcBuf := make([]byte, numberOfNames*4)
		f.ReadAt(funcBuf, int64(funcFileOff))

		for i := uint32(0); i < numberOfNames; i++ {
			nameRVA := binary.LittleEndian.Uint32(nameBuf[i*4:])
			funcRVA := binary.LittleEndian.Uint32(funcBuf[i*4:])

			// Read the name string
			nameSection2 := getSectionByRVA(p, nameRVA)
			if nameSection2 == nil {
				continue
			}
			nameFileOff2 := nameRVA - nameSection2.VirtualAddress + nameSection2.Offset

			nameData := make([]byte, 128)
			f.ReadAt(nameData, int64(nameFileOff2))
			nameEnd := 0
			for nameEnd < len(nameData) && nameData[nameEnd] != 0 {
				nameEnd++
			}

			if string(nameData[:nameEnd]) == funcName {
				rva = funcRVA
				found = true
				fmt.Printf("    [debug] found %s in %s at RVA 0x%x\n", funcName, dllPath, rva)
				break
			}
		}

		if found {
			break
		}
	}

	if !found {
		fmt.Printf("    [debug] %s not found in DLL exports\n", funcName)
		return 0
	}

	return targetBase + uintptr(rva)
}

func getSectionByRVA(f *pe.File, rva uint32) *pe.Section {
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.Size {
			return s
		}
	}
	return nil
}

func findExportInProcess(handle uintptr, moduleBase uintptr, funcName string) uintptr {
	// Read DOS header
	dosHeader := readMemory(handle, moduleBase, 64)
	if dosHeader == nil || len(dosHeader) < 64 || dosHeader[0] != 'M' || dosHeader[1] != 'Z' {
		return 0
	}

	e_lfanew := binary.LittleEndian.Uint32(dosHeader[0x3C:])
	// Read PE header + optional header + data directories
	peHeader := readMemory(handle, moduleBase+uintptr(e_lfanew), 300)
	if peHeader == nil || len(peHeader) < 140 {
		return 0
	}

	// Optional header starts at offset 24 from PE header
	magic := binary.LittleEndian.Uint16(peHeader[24:])

	var dataDirStart int
	if magic == 0x10B {
		// PE32 (32-bit): data directory at offset 96 from optional header start
		dataDirStart = 24 + 96
	} else if magic == 0x20B {
		// PE32+ (64-bit): data directory at offset 112 from optional header start
		dataDirStart = 24 + 112
	} else {
		return 0
	}

	// Check number of data directory entries
	numEntries := binary.LittleEndian.Uint32(peHeader[dataDirStart+152:])
	if numEntries < 1 {
		return 0
	}

	// Export directory is entry 0: RVA at dataDirStart, Size at dataDirStart+4
	expRVA := binary.LittleEndian.Uint32(peHeader[dataDirStart:])
	expSize := binary.LittleEndian.Uint32(peHeader[dataDirStart+4:])
	if expRVA == 0 || expSize == 0 {
		return 0
	}

	expAddr := moduleBase + uintptr(expRVA)
	expData := readMemory(handle, expAddr, 40)
	if expData == nil || len(expData) < 40 {
		return 0
	}

	numberOfNames := binary.LittleEndian.Uint32(expData[24:])
	addressOfNames := binary.LittleEndian.Uint32(expData[32:])
	addressOfFunctions := binary.LittleEndian.Uint32(expData[28:])

	if numberOfNames == 0 {
		return 0
	}

	// Read name RVA table
	namesRVA := moduleBase + uintptr(addressOfNames)
	funcsRVA := moduleBase + uintptr(addressOfFunctions)

	nameBuf := make([]byte, numberOfNames*4)
	ret, _, _ := procReadProcessMemory.Call(
		handle, namesRVA,
		uintptr(unsafe.Pointer(&nameBuf[0])),
		uintptr(numberOfNames*4),
		0,
	)
	if ret == 0 {
		return 0
	}

	funcBuf := make([]byte, numberOfNames*4)
	procReadProcessMemory.Call(
		handle, funcsRVA,
		uintptr(unsafe.Pointer(&funcBuf[0])),
		uintptr(numberOfNames*4),
		0,
	)

	for i := uint32(0); i < numberOfNames; i++ {
		nameRVA := binary.LittleEndian.Uint32(nameBuf[i*4:])
		funcRVA := binary.LittleEndian.Uint32(funcBuf[i*4:])

		nameAddr := moduleBase + uintptr(nameRVA)
		nameData := readMemory(handle, nameAddr, 128)
		if nameData == nil {
			continue
		}
		nameEnd := 0
		for nameEnd < len(nameData) && nameData[nameEnd] != 0 {
			nameEnd++
		}
		if string(nameData[:nameEnd]) == funcName {
			return moduleBase + uintptr(funcRVA)
		}
	}

	return 0
}

// findExportByName: keep for compatibility
func findExportByName(handle uintptr, moduleBase uintptr, name string) uintptr {
	return findExportInProcess(handle, moduleBase, name)
}

// processBreakpoint handles a breakpoint hit
func processBreakpoint(handle uintptr, event *DEBUG_EVENT, bp *Breakpoint, totalHits *int) {
	bp.HitCount++
	*totalHits++

	fmt.Printf("\n=== #%d %s at 0x%x ===\n", bp.HitCount, bp.Function, bp.Address)

	// Open thread to get context
	threadHandle, _, _ := procOpenThread.Call(
		uintptr(THREAD_GET_CONTEXT|THREAD_SET_CONTEXT),
		0,
		uintptr(event.ThreadId),
	)
	if threadHandle == 0 {
		fmt.Println("  Failed to open thread")
		return
	}
	defer procCloseHandle.Call(threadHandle)

	var ctx CONTEXT32
	ctx.ContextFlags = CONTEXT_CONTROL
	ret, _, _ := procGetThreadContext.Call(
		threadHandle,
		uintptr(unsafe.Pointer(&ctx)),
	)
	if ret == 0 {
		fmt.Println("  Failed to get thread context")
		return
	}

	fmt.Printf("  EIP: 0x%08x\n", ctx.Eip)
	fmt.Printf("  ESP: 0x%08x\n", ctx.Esp)
	fmt.Printf("  EAX: 0x%08x\n", ctx.Eax)

	// Read stack parameters
	// For __stdcall: ESP points to return address, params at ESP+4, ESP+8, ...
	if bp.ParamCount > 0 {
		stackData := readMemory(handle, uintptr(ctx.Esp)+4, bp.ParamCount*4)
		if stackData != nil && len(stackData) >= bp.ParamCount*4 {
			params := make([]uint32, bp.ParamCount)
			for j := 0; j < bp.ParamCount; j++ {
				params[j] = binary.LittleEndian.Uint32(stackData[j*4:])
				fmt.Printf("  Param[%d]: 0x%08x", j, params[j])

				// Try to read as string
				if params[j] > 0x10000 && params[j] < 0x7FFFFFFF {
					strData := readMemory(handle, uintptr(params[j]), 64)
					if strData != nil && isPrintableString(strData) {
						fmt.Printf(" -> %q", strData[:min(64, len(strData))])
					}
				}
				fmt.Println()
			}

			// Special handling per function
			switch bp.Function {
			case "CryptDeriveKey":
				fmt.Println("  >> KEY DERIVATION <<")
				fmt.Printf("  hProv:     0x%08x\n", params[0])
				fmt.Printf("  Algid:     0x%08x (0x6601=DES, 0x660E=AES-128, 0x660F=AES-256)\n", params[1])
				fmt.Printf("  hBaseData: 0x%08x\n", params[2])
				fmt.Printf("  dwFlags:   0x%08x\n", params[3])

			case "CryptEncrypt":
				fmt.Println("  >> ENCRYPTION <<")
				fmt.Printf("  hKey:     0x%08x\n", params[0])
				fmt.Printf("  hHash:    0x%08x\n", params[1])
				fmt.Printf("  Final:    %v\n", params[2] != 0)
				fmt.Printf("  dwFlags:  0x%08x\n", params[3])
				fmt.Printf("  pbData:   0x%08x\n", params[4])
				fmt.Printf("  pdwDataLen: 0x%08x\n", params[5])
				fmt.Printf("  dwBufLen:   0x%08x\n", params[6])
				// Try to read plaintext
				if params[4] > 0x10000 && params[5] > 0 && params[5] < 65536 {
					data := readMemory(handle, uintptr(params[4]), int(params[5]))
					if data != nil {
						fmt.Printf("  Plaintext (hex): %s\n", hex.EncodeToString(data[:min(256, len(data))]))
					}
				}

			case "CryptDecrypt":
				fmt.Println("  >> DECRYPTION <<")
				fmt.Printf("  hKey:     0x%08x\n", params[0])
				fmt.Printf("  hHash:    0x%08x\n", params[1])
				fmt.Printf("  Final:    %v\n", params[2] != 0)
				fmt.Printf("  dwFlags:  0x%08x\n", params[3])
				fmt.Printf("  pbData:   0x%08x\n", params[4])
				fmt.Printf("  pdwDataLen: 0x%08x\n", params[5])
				// Try to read ciphertext
				if params[4] > 0x10000 && params[5] > 0 && params[5] < 65536 {
					data := readMemory(handle, uintptr(params[4]), int(params[5]))
					if data != nil {
						fmt.Printf("  Ciphertext (hex): %s\n", hex.EncodeToString(data[:min(256, len(data))]))
					}
				}

			case "CryptHashData":
				fmt.Println("  >> HASH DATA (key material?) <<")
				fmt.Printf("  hHash:    0x%08x\n", params[0])
				fmt.Printf("  pbData:   0x%08x\n", params[1])
				fmt.Printf("  dwDataLen: %d\n", params[2])
				fmt.Printf("  dwFlags:  0x%08x\n", params[3])
				if params[1] > 0x10000 && params[2] > 0 && params[2] < 65536 {
					data := readMemory(handle, uintptr(params[1]), int(params[2]))
					if data != nil {
						fmt.Printf("  Data (hex): %s\n", hex.EncodeToString(data[:min(256, len(data))]))
						if isPrintableString(data) {
							fmt.Printf("  Data (ascii): %q\n", data[:min(256, len(data))])
						}
					}
				}

			case "send":
				buf := params[1]
				length := params[2]
				fmt.Printf("  send: socket=0x%x, buf=0x%x, len=%d\n", params[0], buf, length)
				if length > 0 && length < 4096 && buf > 0x10000 && buf < 0x7FFFFFFF {
					data := readMemory(handle, uintptr(buf), int(length))
					if data != nil {
						fmt.Printf("  Data (hex): %s\n", hex.EncodeToString(data[:min(256, len(data))]))
					}
				}

			case "recv":
				buf := params[1]
				length := params[2]
				fmt.Printf("  recv: socket=0x%x, buf=0x%x, len=%d\n", params[0], buf, length)
			}
		}
	}

	// Restore original byte, single-step, re-set breakpoint
	writeByte(handle, bp.Address, bp.OriginalByte)

	// Set EIP back to re-execute the original first byte
	ctx.Eip--
	procSetThreadContext.Call(threadHandle, uintptr(unsafe.Pointer(&ctx)))

	procContinueDebugEvent.Call(
		uintptr(event.ProcessId),
		uintptr(event.ThreadId),
		uintptr(DBG_CONTINUE),
	)

	// Re-set breakpoint immediately
	writeByte(handle, bp.Address, 0xCC)
}

func isPrintableString(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	count := 0
	for i := 0; i < len(data) && i < 32; i++ {
		c := data[i]
		if (c >= 0x20 && c < 0x7F) || c == 0x00 {
			count++
		} else {
			break
		}
	}
	return count >= 3
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
