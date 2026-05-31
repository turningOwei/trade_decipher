import struct

data = open('f:/code/trade_decipher/data/isky_full_dump.bin', 'rb').read()
base = 0x00400000
pe_data = open('E:/trade/isky.exe', 'rb').read()

# Parse PE headers
e_lfanew = struct.unpack('<I', pe_data[0x3c:0x40])[0]
num_sections = struct.unpack('<H', pe_data[e_lfanew+6:e_lfanew+8])[0]
opt_size = struct.unpack('<H', pe_data[e_lfanew+20:e_lfanew+22])[0]
sec_start = e_lfanew + 24 + opt_size
dd_base = e_lfanew + 24 + 96
import_rva = struct.unpack('<I', pe_data[dd_base+8:dd_base+12])[0]
import_size = struct.unpack('<I', pe_data[dd_base+12:dd_base+16])[0]

def rva_to_file_offset(rva):
    for i in range(num_sections):
        sec_off = sec_start + i * 40
        sec_va = struct.unpack('<I', pe_data[sec_off+12:sec_off+16])[0]
        sec_raw = struct.unpack('<I', pe_data[sec_off+20:sec_off+24])[0]
        sec_vsize = struct.unpack('<I', pe_data[sec_off+8:sec_off+12])[0]
        if sec_va <= rva < sec_va + sec_vsize:
            return sec_raw + (rva - sec_va)
    return None

# Parse ADVAPI32 imports for crypto-related functions
off = rva_to_file_offset(import_rva)
for j in range(import_size // 20):
    name_rva = struct.unpack('<I', pe_data[off+12:off+16])[0]
    thunk_rva = struct.unpack('<I', pe_data[off+16:off+20])[0]
    if thunk_rva == 0:
        break
    if name_rva > 0:
        name_off = rva_to_file_offset(name_rva)
        if name_off:
            dll_name = b''
            i = name_off
            while i < len(pe_data) and pe_data[i] != 0:
                dll_name += bytes([pe_data[i]])
                i += 1
            if b'ADVAPI32' in dll_name.upper():
                oft_rva = struct.unpack('<I', pe_data[off:off+4])[0]
                if oft_rva > 0:
                    print('ADVAPI32.dll imports (crypto-related):')
                    oft_off = rva_to_file_offset(oft_rva)
                    k = 0
                    while oft_off and k < 100:
                        name_off2 = oft_off + 2
                        func_name = b''
                        ni = name_off2
                        while ni < len(pe_data) and pe_data[ni] != 0:
                            func_name += bytes([pe_data[ni]])
                            ni += 1
                        if len(func_name) == 0:
                            break
                        try:
                            fn = func_name.decode()
                        except:
                            oft_off += 8
                            k += 1
                            continue
                        if any(x in fn.lower() for x in ['crypt', 'hash', 'key', 'encrypt', 'decrypt', 'logon', 'secret', 'acquire', 'context', 'derive', 'session']):
                            print(f'  {fn}')
                        oft_off += 8
                        k += 1
            elif b'WSOCK32' in dll_name.upper() or b'WS2_32' in dll_name.upper():
                oft_rva = struct.unpack('<I', pe_data[off:off+4])[0]
                if oft_rva > 0:
                    print(f'{dll_name.decode()} imports (network):')
                    oft_off = rva_to_file_offset(oft_rva)
                    k = 0
                    while oft_off and k < 50:
                        name_off2 = oft_off + 2
                        func_name = b''
                        ni = name_off2
                        while ni < len(pe_data) and pe_data[ni] != 0:
                            func_name += bytes([pe_data[ni]])
                            ni += 1
                        if len(func_name) == 0:
                            break
                        try:
                            fn = func_name.decode()
                        except:
                            oft_off += 8
                            k += 1
                            continue
                        if any(x in fn.lower() for x in ['send', 'recv', 'connect', 'socket', 'accept', 'bind', 'listen', 'select', 'ioctl', 'getsock', 'setsock', 'wsa']):
                            print(f'  {fn}')
                        oft_off += 8
                        k += 1
    off += 20

print()

# Search for DES weak key table references
wk_va = 0x00b51b88
wk_bytes = struct.pack('<I', wk_va & 0xFFFFFFFF)
print(f'Searching for references to weak key table VA 0x{wk_va:08x}...')
idx = 0
count = 0
while count < 10:
    pos = data.find(wk_bytes, idx)
    if pos < 0:
        break
    ref_va = base + pos
    before = data[max(0,pos-4):pos]
    after = data[pos:pos+8]
    print(f'  VA 0x{ref_va:08x}: before={before.hex(" ")} after={after.hex(" ")}')
    idx = pos + 4
    count += 1

# The most important function to find is the one that:
# 1. Takes the user password
# 2. Derives a DES key from it
# 3. Sets up the encryption

# Let's look for the actual DES_set_key function
# In SSLeay, this function:
# - Takes an 8-byte key and a key_schedule (128 bytes)
# - Checks for weak keys
# - Does the key schedule expansion

# The key schedule expansion uses specific tables (PC1, PC2)
# PC1 is the Permuted Choice 1 table (64 -> 56 bits)
# PC2 is the Permuted Choice 2 table (56 -> 48 bits per round)

# SSLeay PC1 table:
pc1_bytes = bytes([
    0x38, 0x30, 0x28, 0x20, 0x18, 0x10, 0x08,
    0x00, 0x39, 0x31, 0x29, 0x21, 0x19, 0x11,
    0x09, 0x01, 0x3a, 0x32, 0x2a, 0x22, 0x1a,
    0x12, 0x0a, 0x02, 0x3b, 0x33, 0x2b,
])
idx = data.find(pc1_bytes)
if idx >= 0:
    print(f'\nDES PC1 table found at VA 0x{base+idx:08x}')
    print(f'  Full table: {data[idx:idx+56].hex(" ")}')
else:
    print('\nDES PC1 table not found (may use different representation)')

# SSLeay often uses permuted/expanded tables instead of the raw DES tables
# Let's search for the PC-2 table
pc2_bytes = bytes([
    0x0e, 0x11, 0x11, 0x0b, 0x18, 0x03, 0x15, 0x16,
    0x25, 0x1f, 0x1b, 0x1c, 0x07, 0x0e, 0x05, 0x1e,
])
idx = data.find(pc2_bytes)
if idx >= 0:
    print(f'DES PC-2 table found at VA 0x{base+idx:08x}')

# Let's look at the code that does the key derivation
# The function at VA 0x008970cf references the 'code4setEncryptFileLow' string
# Let's trace through it to understand the encryption setup

print('\n=== Tracing encryption setup function ===')
# Function at VA 0x008970cf
# We saw it pushes strings like 'code4setEncryptFileLow' and calls another function

# The call at 0x008970ff + 5 + rel = call to 0x008a35db
# Let's see what that function does

call_target_1 = 0x008a35db
call_off_1 = call_target_1 - base
code = data[call_off_1:call_off_1+200]
print(f'Function at VA 0x{call_target_1:08x}:')
print(f'  First 80 bytes: {code[:80].hex(" ")}')
# Check if this is code or data
if code[0] == 0x55:
    print('  -> Standard prologue (push ebp)')

# The function registration calls another function at 0x008a0677
call_target_2 = 0x008a0677
call_off_2 = call_target_2 - base
code2 = data[call_off_2:call_off_2+200]
print(f'\nFunction at VA 0x{call_target_2:08x}:')
print(f'  First 80 bytes: {code2[:80].hex(" ")}')

# Look for the actual send/recv encryption hooks
# There should be functions named code4send and code4recv or similar
for s in [b'code4send', b'code4recv', b'sendOpen', b'recvOpen', b'sendMessage', b'recvMessage',
           b'sendClose', b'recvClose', b'sendmsghandle', b'sendmsg', b'SendPrice']:
    idx = data.find(s)
    if idx >= 0:
        va = base + idx
        # Find the function that uses this string
        # Scan backward for function prologue
        for back in range(500):
            if idx - back > 0 and data[idx - back] == 0x55:
                if idx - back - 1 < 0 or data[idx - back - 1] in (0xC3, 0xC2, 0x90):
                    func_va = base + idx - back
                    dist = idx - (idx - back)
                    if dist < 200:
                        print(f'\n  "{s.decode()}" at VA 0x{va:08x}, function at VA 0x{func_va:08x}')
                    break
