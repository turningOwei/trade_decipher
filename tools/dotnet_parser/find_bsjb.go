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

	target := []byte{0x42, 0x4A, 0x53, 0x42}
	for i := 0; i < len(data)-4; i++ {
		if bytes.Equal(data[i:i+4], target) {
			fmt.Printf("Found BSJB at 0x%08x\n", i)
			if i+20 < len(data) {
				fmt.Printf("  Bytes[0..20]: % x\n", data[i:i+20])
				majorV := binary.LittleEndian.Uint16(data[i+4:])
				minorV := binary.LittleEndian.Uint16(data[i+6:])
				extraData := binary.LittleEndian.Uint32(data[i+8:])
				verLen := binary.LittleEndian.Uint32(data[i+12:])
				fmt.Printf("  majorV=%d, minorV=%d, extraData=%d, verLen=%d\n", majorV, minorV, extraData, verLen)
				if verLen > 0 && verLen < 200 && i+16+int(verLen) <= len(data) {
					ver := string(data[i+16 : i+16+int(verLen)])
					fmt.Printf("  version: %q\n", ver)
				}
			}
		}
	}
}
