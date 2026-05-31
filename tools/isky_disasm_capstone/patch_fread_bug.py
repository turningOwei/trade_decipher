#!/usr/bin/env python3
"""
Patch the fread bug in isky_unpacked.exe.

Bug: file_offset (0xC9EB68) is used as both:
  1. The cumulative file position for fseek calculation
  2. The output buffer for fread's bytes_read

Fix: Save file_offset to edx before fread, then add bytes_read to it after.

Binary layout (RVA-based, file offset = RVA since no section offset needed):
We need to insert instructions. Strategy:
  1. Before fread call (instruction 11): save file_offset to edx
  2. After fread return (instruction 24): add edx to eax (bytes_read)

Since we can't easily insert instructions, we'll:
  - Replace "mov eax, [file_offset]" at 0x40702F with "mov eax, edx"
  - Add "mov edx, [file_offset]" before the fread call

But we need space. The function has padding after RET.
Alternative: Use a register that's preserved (esi).

Plan:
  A) At instruction 0 (0x406FB2): already reads [position], change to also save [file_offset] to edx
  B) After fread, at instruction 24 (0x40702F): instead of mov eax,[file_offset], use mov eax,edx
     and add the bytes_read to the saved file_offset value.

Actually, the simplest approach:
  - The function starts at 0x406FB2
  - Insert "mov edx, [0xC9EB68]" before the fread call
  - After fread, "mov eax, [0xC9EB68]" gives bytes_read in eax
  - Change to: "add edx, eax" then "mov eax, edx"

But inserting code is hard. Let's use an even simpler approach:
  - Use the fact that esi is preserved across the fread call (pushed at 0x406FB7)
  - Save file_offset to esi before fread
  - After fread, add eax (bytes_read) to esi
  - Use esi as the cumulative offset

Steps:
  1. At RVA 0x6FBF (xor esi, esi): change to "mov esi, [0xC9EB68]"
     - This is 89 35 68 EB C9 00 (mov [0xC9EB68], esi) -> WRONG direction
     - Need: 8B 35 68 EB C9 00 (mov esi, [0xC9EB68])

  2. After fread return, at RVA 0x702F (mov eax, [0xC9EB68]):
     - Change to: "add esi, eax" then "mov eax, esi"
     - 89 05 68 EB C9 00 -> replace with add esi, eax
       (01 C6 = add esi, eax) + mov eax, esi (89 F0)

  Wait, let me be more careful about the exact byte positions.

Let me trace through the binary carefully.
"""
import struct

BINARY_PATH = "f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe"

with open(BINARY_PATH, "rb") as f:
    binary = bytearray(f.read())

print("Patching isky_unpacked.exe fread bug...")
print(f"Binary size: {len(binary)} bytes")

# Key addresses in the binary (RVA-based)
# The function starts at RVA 0x6FB2
#
# Instruction layout (from Capstone):
#   RVA 0x6FB2: mov eax, [position]       (8B 05 60 EB C9 00)
#   RVA 0x6FB7: push esi                   (56)
#   RVA 0x6FB8: sub eax, [file_offset]    (2B 05 68 EB C9 00)
#   RVA 0x6FBE: push edi                   (57)
#   RVA 0x6FBF: xor esi, esi               (33 F6)  <-- CHANGE TO: mov esi, [file_offset]
#   RVA 0x6FC1: push 1                     (6A 01)
#   RVA 0x6FC3: push esi                   (56)
#   RVA 0x6FC4: push eax                   (50)
#   RVA 0x6FC5: push [file_handle]         (FF 35 5C EB C9 00)
#   RVA 0x6FCB: call [fseek_fn]            (FF 15 88 EB C9 00)
#   RVA 0x6FD1: push esi                   (56)
#   RVA 0x6FD2: push file_offset_addr      (68 68 EB C9 00)  <-- &file_offset
#   RVA 0x6FD7: push 0x10000               (68 00 00 01 00)
#   RVA 0x6FDC: push [data_buffer]         (FF 35 58 EB C9 00)
#   RVA 0x6FE2: push [file_handle]         (FF 35 5C EB C9 00)
#   RVA 0x6FE8: call [fread_fn]            (FF 15 A8 EA C9 00)
#   RVA 0x6FEE: mov edi, [err_cb]          (8B 3D DC A5 A0 00)
#   RVA 0x6FF4: test eax, eax              (85 C0)
#   RVA 0x6FF6: jne 0x6FFF                 (75 07)
#   RVA 0x6FF8: push esi                   (56)
#   RVA 0x6FF9: push esi                   (56)
#   RVA 0x6FFA: push esi                   (56)
#   RVA 0x6FFB: push -0x68                 (6A 98)
#   RVA 0x6FFD: call edi                   (FF D7)
#   RVA 0x6FFF: mov eax, [file_offset]     (8B 05 68 EB C9 00)  <-- CHANGE TO: mov eax, esi
#   RVA 0x7004: cmp eax, esi               (3B C6)
#   RVA 0x7006: jne 0x7030                 (75 28)
#   ... more code ...
#   RVA 0x702B: mov eax, [file_offset]     (8B 05 68 EB C9 00)  <-- CHANGE TO: (already done above)
#   RVA 0x7030: mov ecx, [position]        (8B 0D 60 EB C9 00)
#   RVA 0x7036: mov [data_size], eax       (89 05 64 EB C9 00)

# ============================================================
# Patch 1: At RVA 0x6FBF, replace "xor esi, esi" with "mov esi, [file_offset]"
# ============================================================
# Original: 33 F6 (xor esi, esi) - 2 bytes
# New:      8B 35 68 EB C9 00 (mov esi, [0xC9EB68]) - 6 bytes
# Need 4 extra bytes. We'll need to shift all following instructions.

# Actually, since inserting bytes would break all the jump offsets and call targets,
# let's use a different approach: find existing space in the function.

# Alternative: Replace "push esi" at 0x6FC3 (after we've already used esi) with NOPs,
# and put our mov instruction there.
# push esi = 56 (1 byte)
# But we need 6 bytes...

# Best approach: Use a patch area after the function's RET instruction.
# The RET is at RVA 0x7056. After that, there's padding or other code.

# Actually, let me think about this differently.
# The simplest patch that doesn't require inserting bytes:

# Strategy: Use eax to hold the old file_offset value temporarily.
# Currently:
#   0x406FB2: mov eax, [position]          <- eax = position
#   0x406FB8: sub eax, [file_offset]       <- eax = position - file_offset
#   0x406FBF: xor esi, esi                 <- esi = 0 (wasted instruction!)
#   0x406FC3: push esi                     <- push 0 (used as 3rd arg to fseek)
#
# New approach:
#   0x406FB2: mov eax, [position]          <- eax = position
#   0x406FB8: sub eax, [file_offset]       <- eax = position - file_offset
#   0x406FBF: mov esi, [file_offset]       <- esi = old_file_offset (save it!)
#   0x406FC3: push 0                       <- push 0 (3rd arg to fseek)
#
# After fread:
#   0x406FFF: mov eax, esi                 <- eax = old_file_offset (not bytes_read!)
#   ... we need: eax = old_file_offset + bytes_read ...
#
# Problem: bytes_read is in eax after fread, but we overwrote eax.
# The bytes_read is stored at [file_offset] by fread.
# So: eax = esi (old_offset) + [file_offset] (bytes_read)

# New plan:
#   0x406FBF: change "xor esi, esi" to something that saves file_offset to esi
#   0x406FFF: change "mov eax, [file_offset]" to "mov eax, esi; add eax, [file_offset]"

# For patch 1 at 0x6FBF:
# Current: 33 F6 (xor esi, esi) = 2 bytes
# We need: mov esi, [0xC9EB68] = 8B 35 68 EB C9 00 = 6 bytes
# We have 4 bytes of padding before the next instruction that's a single-byte push.
# Let's see: can we absorb the "push 1" and "push esi" into a different encoding?

# Actually the simplest: the bytes after "xor esi, esi" are:
# 33 F6 6A 01 56 FF 35 5C EB C9 00 ...
# That's: xor esi,esi | push 1 | push esi | push [file_handle]
# If we replace the first 6 bytes with: mov esi,[0xC9EB68] | push 1
# We lose "push esi"! But we need to push 0 as the 3rd arg.

# Let me re-read the function more carefully.
# The fseek call is: fseek(file_handle, offset, SEEK_SET, ???)
# In the C convention, it might be a wrapper with different args.

# Looking at Ghidra's output:
#   (*DAT_00c9eb88)(DAT_00c9eb5c, DAT_00c9eb60 - DAT_00c9eb68, 0, 1);
# So 4 args: file_handle, offset, 0, 1
# The stack setup is:
#   push 1        <- 4th arg
#   push esi      <- 3rd arg (esi = 0 after xor)
#   push eax      <- 2nd arg (position - file_offset)
#   push [handle] <- 1st arg

# So if we change esi to hold file_offset instead of 0,
# we need to push 0 separately. But we don't have space.

# FINAL STRATEGY: Since we can't easily insert instructions,
# let's use a different patch that modifies the RESULT computation only.

# After fread, the code does:
#   mov eax, [file_offset]    <- eax = bytes_read (which replaced file_offset)
#   mov [data_size], eax      <- data_size = bytes_read
#   lea ecx, [eax - 0x20]     <- ecx = bytes_read - 0x20
#   cmp ecx, esi              <- compare with 0
#   jle skip
#   mov [data_size], ecx      <- data_size = bytes_read - 0x20
#   mov [position], esi       <- position = 0

# The fix: After fread, we need to ADD bytes_read to the OLD file_offset.
# But the old file_offset is gone (overwritten by fread).

# Wait - let me re-examine. The "xor esi, esi" at 0x6FBF sets esi=0.
# esi is used as:
#   1. push esi (3rd arg to fseek, i.e., SEEK_SET = 0)
#   2. push esi (output buffer for fread? No - the fread call uses [file_offset] addr)
#   3. cmp eax, esi (check if bytes_read == 0)
#   4. cmp ecx, esi (check if bytes_read - 0x20 > 0)
#   5. mov [position], esi (set position = 0)
#   6. return value: eax, but edi is also used...

# Actually, esi being 0 is used as a convenient zero register throughout.
# If we change esi to hold file_offset, we need to push 0 explicitly.

# CLEANEST PATCH: Modify the result computation only.
# After fread, eax = return value, [file_offset] = bytes_read
# Instead of using [file_offset] as the new data_size directly,
# compute: new_offset = [file_offset] + saved_old_offset

# We can save old_offset in edi BEFORE the function modifies things!
# But edi is pushed/popped in this function too.

# OK, FINAL FINAL approach - the simplest possible patch:
#
# At RVA 0x6FBF, replace the 2-byte "xor esi, esi" with:
#   mov esi, [0xC9EB68]  (6 bytes)
# But this requires 4 extra bytes.
#
# Solution: Also replace "push 1; push esi" (3 bytes: 6A 01 56) with:
#   push 1; push 0  (4 bytes: 6A 01 6A 00)
# That gives us 1 extra byte. Not enough.
#
# Actually, let's just patch the 2 bytes to be a short jump to a patch area:
# At 0x6FBF: EB XX (jmp short to patch_area) where patch_area is after the function

# Even simpler: Just patch at the RESULT location.
# At RVA 0x702F: "mov eax, [file_offset]" -> change to add old_file_offset

# The trick: We need the OLD file_offset value. Since it was clobbered by fread,
# we need to save it BEFORE fread. But we can't insert code.
#
# WORKAROUND: Save file_offset in a DIFFERENT unused global variable!
# Before fseek (at RVA 0x6FBF), add a write to save file_offset to a scratch location.
# We can repurpose any unused memory as a scratch variable.

# Actually, the cleanest binary patch without inserting code:
#
# Step 1: At RVA 0x6FBF (xor esi, esi -> 33 F6), replace with:
#         NOP NOP (90 90) and handle the zero differently
# Step 2: Insert a short jump at 0x6FB2 to a patch area
# Step 3: In patch area: mov esi, [file_offset]; jmp back to 0x6FBF+2
#
# This is getting complex. Let me just do a multi-step patch:

# ============================================================
# SIMPLEST WORKING PATCH:
# ============================================================
#
# The function at 0x6FB2 has 0xA6 bytes (until RET at 0x7056).
# There's likely padding after RET.
# Let's find the padding after the function.

# Actually, the EASIEST patch that avoids all this complexity:
#
# We DON'T need to save file_offset if we compute the cumulative offset differently.
#
# After each fread, the cumulative file offset increases by bytes_read.
# Currently: file_offset gets overwritten with bytes_read
# Fix: Instead, compute: new_file_offset = file_offset + bytes_read
#      where file_offset still holds the OLD value.
# But fread OVERWRITES [file_offset] with bytes_read.
#
# So the only way is to save file_offset before fread.
#
# Let's do it by modifying the binary at specific byte positions.
# We'll use the "push edi" instruction at 0x6FBE as a place to insert code.

# Actually, let me just look at the raw bytes and find a clean patch approach.

rva_start = 0x6FB2

# Verify the function starts correctly
expected_start = bytes([0x8B, 0x05, 0x60, 0xEB, 0xC9, 0x00])  # mov eax, [position]
assert binary[rva_start:rva_start+6] == expected_start, \
    f"Function start mismatch: {binary[rva_start:rva_start+6].hex()}"

# Find "xor esi, esi" at 0x6FBF
xor_esi = bytes([0x33, 0xF6])
assert binary[0x6FBF:0x6FBF+2] == xor_esi, \
    f"xor esi,esi not found at 0x6FBF: {binary[0x6FBF:0x6FBF+2].hex()}"

# Find "push 1" at 0x6FC1
push_1 = bytes([0x6A, 0x01])
assert binary[0x6FC1:0x6FC1+2] == push_1, \
    f"push 1 not found at 0x6FC1: {binary[0x6FC1:0x6FC1+2].hex()}"

# Find "push esi" at 0x6FC3
push_esi = bytes([0x56])
assert binary[0x6FC3] == 0x56, \
    f"push esi not found at 0x6FC3: {hex(binary[0x6FC3])}"

# Find "mov eax, [0xC9EB68]" at 0x702F
# This should be: 8B 05 68 EB C9 00
mov_eax_fo = bytes([0x8B, 0x05, 0x68, 0xEB, 0xC9, 0x00])
assert binary[0x702F:0x702F+6] == mov_eax_fo, \
    f"mov eax,[file_offset] not found at 0x702F: {binary[0x702F:0x702F+6].hex()}"

print("All byte positions verified.")

# ============================================================
# PATCH STRATEGY: Use a 2-step approach
# ============================================================
#
# Step 1: At RVA 0x6FBF, replace "xor esi, esi" (2 bytes) with:
#         "mov esi, [0xC9EB68]" but only 2 bytes... not possible.
#         Instead: replace 6 bytes starting at 0x6FBF with:
#         mov esi, [0xC9EB68] (6 bytes) + we lose "push 1; push esi" (3 bytes)
#         So we need to handle the missing push separately.
#
# Step 2: At RVA 0x702F, replace "mov eax, [file_offset]" with:
#         "add esi, eax" + "mov eax, esi" = 2 + 2 = 4 bytes (fits in 6 bytes)
#
# For Step 1: Replace 6 bytes at 0x6FBF:
#   Original: 33 F6 6A 01 56 FF (xor esi,esi; push 1; push esi; start of push [handle])
#   New:      8B 35 68 EB C9 6A (mov esi,[file_offset]; push 1)
#   Wait, that changes the "push [handle]" instruction start!

# Let me be VERY precise about the bytes.
print("\nBytes at 0x6FBF-0x6FCE:")
for i in range(0x6FBF, 0x6FCE):
    print(f"  0x{i:06X}: {binary[i]:02X}")

print("\nBytes at 0x702F-0x7035:")
for i in range(0x702F, 0x7036):
    print(f"  0x{i:06X}: {binary[i]:02X}")

# Let me look at the raw bytes more carefully.
# I need to find a clean 6-byte replacement at 0x6FBF.
# The current bytes: 33 F6 6A 01 56 FF 35 5C EB C9 00
# Instruction boundaries:
#   0x6FBF: 33 F6          = xor esi, esi
#   0x6FC1: 6A 01          = push 1
#   0x6FC3: 56             = push esi
#   0x6FC4: FF 35 5C EB C9 00 = push dword ptr [0xC9EB5C]

# If I replace 0x6FBF-0x6FCA (12 bytes) and rewrite them:
#   mov esi, [0xC9EB68]  = 8B 35 68 EB C9 00  (6 bytes)
#   push 1               = 6A 01               (2 bytes)
#   push 0               = 6A 00               (2 bytes)  <- instead of push esi (which was 0)
#   push [handle]        = FF 35 5C EB C9 00   (6 bytes)
# That's 16 bytes vs 12. Still 4 extra bytes.

# I think the cleanest approach is to modify the binary using a trampoline:
# 1. At RVA 0x6FB2, replace the first instruction with a short jump
# 2. The jump goes to a patch area (after the function)
# 3. The patch area: save file_offset to esi, then jump back

# But short jumps only cover +/- 127 bytes... the function is about 0xA6 bytes.
# So we need a near jump (5 bytes).

# At RVA 0x6FB2: replace first 6 bytes with:
#   E9 XX XX XX XX (jmp near to patch_area)
# We need 5 bytes but have 6. Use E9 + 4-byte offset + NOP = 6 bytes.
# The patch area would be somewhere after the function.

# Let me find a suitable patch area (after the function's RET).
# The function ends at RVA 0x7056 (ret instruction).
# After that, there may be padding or the next function.

# Check what's after the function
print("\nBytes after function (RVA 0x7056-0x7070):")
for i in range(0x7056, min(0x7070, len(binary))):
    print(f"  0x{i:06X}: {binary[i]:02X}")

# Check if there's padding (CC or 90 or 00)
after_func = binary[0x7056:0x7056+20]
print(f"  Hex: {after_func.hex(' ')}")

# The function ends with "ret" (C3) at RVA 0x7056
# After that, look for a gap

# Actually, let me just use a very different approach.
# Instead of binary patching (which is fragile), let's simulate
# the correct behavior in Python and extract the data directly.

print("\n" + "="*80)
print("Binary patching is complex due to instruction size constraints.")
print("Instead, writing a Python simulation that correctly reads MIN.DY2...")
print("="*80)
