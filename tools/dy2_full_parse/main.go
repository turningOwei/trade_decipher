package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"time"
)

func main() {
	data, err := os.ReadFile("E:/trade/DATA/DriverRTA/MIN.DY2")
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println("=== MIN.DY2 数据结构解析 ===\n")

	// Field index (8-byte entries from 0x20)
	fmt.Println("=== 字段列表 ===")
	type Field struct {
		Offset   uint32
		RecCount uint32
		DataSize uint32
		Name     string
	}

	var fields []Field
	for i := 0; i < 20; i++ {
		off := uint32(0x20 + i*8)
		recCount := binary.LittleEndian.Uint32(data[off : off+4])
		nameBytes := data[off+4 : off+8]

		if nameBytes[0] == 0 {
			continue
		}

		name := gbkDecode(nameBytes)
		// recCount here might actually be dataSize (bytes per record)
		fields = append(fields, Field{
			Offset:   off,
			RecCount: recCount,
			DataSize: recCount,
			Name:     name,
		})
		fmt.Printf("  字段 %2d @0x%03x: 数据大小=%2d bytes, 名称=%s\n",
			len(fields)-1, off, recCount, name)
	}

	// Calculate data offsets
	// After field index (ends at ~0x110), data starts
	// The structure is column-oriented:
	// For each field: [data for all stocks]
	// Or the time field stores timestamps, price fields store price values

	fmt.Println("\n=== 计算数据区偏移 ===")

	// The field index area seems to end around 0x110
	// After that, each field's data is stored sequentially
	dataOffset := uint32(0x110) // Start of field data

	for i, f := range fields {
		fmt.Printf("  字段 %d (%s): data starts at 0x%06x, size per record = %d bytes\n",
			i, f.Name, dataOffset, f.DataSize)
		dataOffset += f.DataSize
	}

	// Actually, let's reconsider: the "count" might be the number of data records
	// and each field stores its own array of values
	// For time: 10 records * 8 bytes = 80 bytes
	// For price: 8 records * 4 bytes = 32 bytes each
	// etc.

	// But this is for a single stock. With 41 stocks, the data would be:
	// stock0.field0, stock0.field1, ..., stock0.fieldN,
	// stock1.field0, stock1.field1, ..., stock1.fieldN, ...

	// Let's try another interpretation:
	// The header says 41 "stocks" but these might be 41 different instruments
	// And the field index describes the columns
	// The actual data for all stocks is stored after the field index

	// Let's try: data starts at some aligned offset (like 0x200 or 0x1000)
	// and is organized as: for each stock, for each time period, a 16-byte record

	// The 16-byte record structure:
	// [date:4][time:4][price:4][volume:4] or similar

	// Actually the field index says:
	// 时间 = 8 bytes (could be Unix timestamp 64-bit)
	// 开盘/最高/最低/收盘 = 4 bytes each (float32 or int32)
	// 总量/总额 = 4 bytes each

	// 8 + 4*7 = 36 bytes per record (not 16)
	// So maybe some fields are combined

	// Let's try: the data area uses the field sizes to determine layout
	// But the header says recSize = 16, so each record IS 16 bytes

	// Maybe the 16-byte record is:
	// [time:4][open:4][high:4][low:4] = 16 bytes
	// And [close:4][volume:4][amount:4][oi:4] = another 16 bytes
	// Or time is separate and OHLCV are in separate arrays

	// Let's look at actual data
	fmt.Println("\n=== 实际数据解析 ===")

	// The first data record for time field
	// Let's scan for timestamps

	// Method 1: Look for Unix timestamps (around 1.7 billion for 2024)
	fmt.Println("\n搜索 Unix 时间戳 (int32):")
	for offset := uint32(0x200); offset < 0x1000; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		if val > 1600000000 && val < 1800000000 {
			t := time.Unix(int64(val), 0)
			fmt.Printf("  @0x%06x: %d -> %s\n", offset, val,
				t.Format("2006-01-02 15:04:05"))
		}
	}

	// Method 2: Look for int64 Unix timestamps
	fmt.Println("\n搜索 int64 Unix 时间戳:")
	for offset := uint32(0x200); offset < 0x1000; offset += 8 {
		val := int64(binary.LittleEndian.Uint64(data[offset : offset+8]))
		if val > 1600000000 && val < 1800000000 {
			t := time.Unix(val, 0)
			fmt.Printf("  @0x%06x: %d -> %s\n", offset, val,
				t.Format("2006-01-02 15:04:05"))
		}
	}

	// Method 3: Look for date format YYYYMMDD
	fmt.Println("\n搜索 YYYYMMDD 日期格式:")
	for offset := uint32(0x200); offset < 0x1000; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		year := int(val) / 10000
		month := (int(val) % 10000) / 100
		day := int(val) % 100
		if year >= 2020 && year <= 2026 && month >= 1 && month <= 12 && day >= 1 && day <= 31 {
			fmt.Printf("  @0x%06x: %d -> %d-%02d-%02d\n", offset, val, year, month, day)
		}
	}

	// Method 4: Try float32 values (prices)
	fmt.Println("\n搜索 float32 价格:")
	for offset := uint32(0x200); offset < 0x600; offset += 4 {
		val := binary.LittleEndian.Uint32(data[offset : offset+4])
		f := float32FromBits(val)
		if f > 100.0 && f < 100000.0 {
			fmt.Printf("  @0x%06x: %.2f (0x%08x)\n", offset, f, val)
		}
	}
}

func gbkDecode(bytes []byte) string {
	result := ""
	for _, b := range bytes {
		if b == 0 {
			break
		}
		if b >= 0x20 && b < 0x7F {
			result += string(rune(b))
		} else {
			result += fmt.Sprintf("\\x%02x", b)
		}
	}
	return result
}

func float32FromBits(bits uint32) float32 {
	// IEEE 754 single precision
	sign := int32(bits >> 31)
	exp := int32((bits >> 23) & 0xFF) - 127
	mantissa := bits & 0x7FFFFF
	if exp == -127 {
		return 0
	}
	mantissa |= 0x800000
	var f float32 = float32(mantissa)
	for i := 0; i < 23; i++ {
		f /= 2.0
	}
	for i := 0; i < int(exp); i++ {
		f *= 2.0
	}
	if sign != 0 {
		f = -f
	}
	return f
}
