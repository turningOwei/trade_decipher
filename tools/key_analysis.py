import struct
import hashlib
from Crypto.Cipher import DES, DES3
from Crypto.Util.Padding import unpad

# Key material found in PRIVATE memory at VA 0x0019ed41
key_material = bytes([
    0xc9, 0xf1, 0xc5, 0xa9, 0xd5, 0xe9, 0xc6, 0xb7,
    0xd0, 0xd0, 0xc7, 0xe9, 0xb7, 0xd6, 0xce, 0xf6,
    0xcf, 0xb5, 0xcd, 0xb3, 0x2e, 0x31, 0x33, 0x32,
    0x2d, 0xc9, 0xf1, 0xc5, 0xa9, 0xd3, 0xf9, 0xc6,
    0xb7, 0x2d, 0xcc, 0xec, 0xcd, 0xf5, 0xb2, 0xce,
    0x20, 0x31, 0xb7, 0xd6, 0x20, 0xcf, 0xc2, 0x20,
])

# A-P decoded key from 'GEDEBDDEJDGDCECEAAPL'
ap_key = bytes([0x64, 0x34, 0x13, 0x34, 0x93, 0x63, 0x24, 0x24])

print("=== Key Material Analysis ===")
print(f"Runtime key (first 8):  {key_material[:8].hex()}")
print(f"A-P decoded key (8):    {ap_key.hex()}")
print()

# Adjust DES parity for the first 8 bytes
def des_adjust_parity(key):
    result = bytearray(key)
    for i in range(len(result)):
        ones = bin(result[i]).count('1')
        if ones % 2 == 0:
            result[i] ^= 1  # Flip LSB to make odd parity
    return bytes(result)

adjusted = des_adjust_parity(key_material[:8])
print(f"First 8 adjusted:       {adjusted.hex()}")

adjusted_ap = des_adjust_parity(ap_key)
print(f"A-P key adjusted:       {adjusted_ap.hex()}")
print()

# The 8-byte key material might be DES key
# Let's try to decrypt with it
# We don't have ciphertext, but we can check if the key is valid
try:
    cipher = DES.new(key_material[:8], DES.MODE_ECB)
    test = cipher.encrypt(b'\x00' * 8)
    print(f"DES test encrypt with first 8: {test.hex()}")
except Exception as e:
    print(f"DES error: {e}")

# Try with adjusted key
try:
    cipher = DES.new(adjusted, DES.MODE_ECB)
    test = cipher.encrypt(b'\x00' * 8)
    print(f"DES test encrypt (adjusted):  {test.hex()}")
except Exception as e:
    print(f"DES error: {e}")

# Try with A-P adjusted key
try:
    cipher = DES.new(adjusted_ap, DES.MODE_ECB)
    test = cipher.encrypt(b'\x00' * 8)
    print(f"DES test encrypt (A-P adj):   {test.hex()}")
except Exception as e:
    print(f"DES error: {e}")

print()

# Now let's also check if the key material is a Windows CryptoAPI key blob
# The pattern we saw was:
# 40 83 b4 00 34 00 00 00 34 00 00 00 00 00 00 00
# followed by 48 bytes of encoded data

# The 0x34 = 52 could be the size of a SIMPLEBLOB
# SIMPLEBLOB structure:
# BLOBHEADER (8 bytes): bType, bVersion, reserved, aiKeyAlg
# Then key-specific data

# Let's try to interpret the 48 bytes as a SIMPLEBLOB
blob = key_material
if len(blob) >= 8:
    bType = blob[0]
    bVersion = blob[1]
    reserved = struct.unpack('<H', blob[2:4])[0]
    aiKeyAlg = struct.unpack('<I', blob[4:8])[0]
    print(f"BLOBHEADER at start:")
    print(f"  bType: 0x{bType:02x} ({bType})")
    print(f"  bVersion: 0x{bVersion:02x}")
    print(f"  reserved: 0x{reserved:04x}")
    print(f"  aiKeyAlg: 0x{aiKeyAlg:08x}")

    # aiKeyAlg values:
    # 0x00006801 = CALG_DES
    # 0x00006603 = CALG_RC4
    # 0x0000660e = CALG_AES_128
    # 0x00006610 = CALG_AES_256
    # 0x00006609 = CALG_3DES
    alg_names = {
        0x00006801: "CALG_DES",
        0x00006601: "CALG_RC2",
        0x00006603: "CALG_RC4",
        0x0000660e: "CALG_AES_128",
        0x0000660f: "CALG_AES_192",
        0x00006610: "CALG_AES_256",
        0x00006609: "CALG_3DES",
        0x00006602: "CALG_3DES_112",
    }
    if aiKeyAlg in alg_names:
        print(f"  -> Algorithm: {alg_names[aiKeyAlg]}")

    # SIMPLEBLOB after BLOBHEADER:
    # If aiKeyAlg indicates DES, the encrypted key follows
    # The encrypted key is in the format:
    # IV (8 bytes) + DES-encrypted key (8 bytes)
    # Or for stream ciphers: encrypted key only

    if len(blob) > 8:
        remaining = blob[8:]
        print(f"\n  Remaining {len(remaining)} bytes: {remaining.hex()}")

# Let's also try a different offset for the BLOBHEADER
# Maybe the BLOBHEADER is at a different position
for offset in [0, 4, 8, 12, 16]:
    if offset + 8 <= len(blob):
        bType = blob[offset]
        bVersion = blob[offset+1]
        aiKeyAlg = struct.unpack('<I', blob[offset+4:offset+8])[0]
        if bType in (0x06, 0x07, 0x08) and bVersion == 0x02:
            print(f"\nPotential BLOBHEADER at offset {offset}:")
            print(f"  bType: 0x{bType:02x} ({'PUBLICKEYBLOB' if bType==6 else 'PRIVATEKEYBLOB' if bType==7 else 'SIMPLEBLOB'})")
            print(f"  bVersion: 0x{bVersion:02x}")
            print(f"  aiKeyAlg: 0x{aiKeyAlg:08x}")
            if aiKeyAlg in alg_names:
                print(f"  -> Algorithm: {alg_names[aiKeyAlg]}")
