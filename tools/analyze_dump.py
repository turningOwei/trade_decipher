import struct

data = open('f:/code/trade_decipher/data/isky_full_dump.bin', 'rb').read()
base = 0x00400000

def disasm_x86(code_bytes, base_addr, max_bytes=300):
    offset = 0
    lines = []
    while offset < min(len(code_bytes), max_bytes):
        addr = base_addr + offset
        b = code_bytes[offset]
        op = None
        op_len = 1

        if b == 0x55:
            op = 'push ebp'
        elif b == 0x56:
            op = 'push esi'
        elif b == 0x57:
            op = 'push edi'
        elif b == 0x53:
            op = 'push ebx'
        elif b == 0x51:
            op = 'push ecx'
        elif b == 0x52:
            op = 'push edx'
        elif b == 0x50:
            op = 'push eax'
        elif b == 0x5D:
            op = 'pop ebp'
        elif b == 0x5E:
            op = 'pop esi'
        elif b == 0x5F:
            op = 'pop edi'
        elif b == 0x5B:
            op = 'pop ebx'
        elif b == 0x58:
            op = 'pop eax'
        elif b == 0x59:
            op = 'pop ecx'
        elif b == 0x5A:
            op = 'pop edx'
        elif b == 0x83 and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0xEC:
            op = f'sub esp, 0x{code_bytes[offset+2]:02x}'
            op_len = 3
        elif b == 0x83 and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0xC4:
            op = f'add esp, 0x{code_bytes[offset+2]:02x}'
            op_len = 3
        elif b == 0x8B and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xEC:
            op = 'mov ebp, esp'
            op_len = 2
        elif b == 0x8B and offset+1 < len(code_bytes):
            modrm = code_bytes[offset+1]
            if modrm == 0x45 and offset+2 < len(code_bytes):
                op = f'mov eax, [ebp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x4D and offset+2 < len(code_bytes):
                op = f'mov ecx, [ebp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x55 and offset+2 < len(code_bytes):
                op = f'mov edx, [ebp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x5D and offset+2 < len(code_bytes):
                op = f'mov ebx, [ebp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x75 and offset+2 < len(code_bytes):
                op = f'mov esi, [ebp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x7D and offset+2 < len(code_bytes):
                op = f'mov edi, [ebp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x4C and offset+2 < len(code_bytes):
                op = f'mov ecx, [ebp-0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x5C and offset+2 < len(code_bytes):
                op = f'mov ebx, [esp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x7C and offset+2 < len(code_bytes):
                op = f'mov edi, [esp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            elif modrm == 0x07:
                op = 'mov eax, [edi]'
                op_len = 2
            elif modrm == 0x06:
                op = 'mov eax, [esi]'
                op_len = 2
            else:
                op = f'mov modrm={modrm:02x}'
                op_len = 2
        elif b == 0x68 and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'push 0x{val:08x}'
            op_len = 5
        elif b == 0x6A and offset+1 < len(code_bytes):
            op = f'push {code_bytes[offset+1]:d}'
            op_len = 2
        elif b == 0xE8 and offset+4 < len(code_bytes):
            rel = struct.unpack('<i', code_bytes[offset+1:offset+5])[0]
            target = base_addr + offset + 5 + rel
            op = f'call 0x{target:08x}'
            op_len = 5
        elif b == 0xE9 and offset+4 < len(code_bytes):
            rel = struct.unpack('<i', code_bytes[offset+1:offset+5])[0]
            target = base_addr + offset + 5 + rel
            op = f'jmp 0x{target:08x}'
            op_len = 5
        elif b == 0xEB and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jmp short 0x{target:08x}'
            op_len = 2
        elif b == 0x74 and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'je short 0x{target:08x}'
            op_len = 2
        elif b == 0x75 and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jne short 0x{target:08x}'
            op_len = 2
        elif b == 0x7C and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jl short 0x{target:08x}'
            op_len = 2
        elif b == 0x7F and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jg short 0x{target:08x}'
            op_len = 2
        elif b == 0x0F and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x84 and offset+5 < len(code_bytes):
            rel = struct.unpack('<i', code_bytes[offset+2:offset+6])[0]
            target = base_addr + offset + 6 + rel
            op = f'je 0x{target:08x}'
            op_len = 6
        elif b == 0x0F and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x85 and offset+5 < len(code_bytes):
            rel = struct.unpack('<i', code_bytes[offset+2:offset+6])[0]
            target = base_addr + offset + 6 + rel
            op = f'jne 0x{target:08x}'
            op_len = 6
        elif b == 0x39 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x5C and offset+2 < len(code_bytes):
            op = f'cmp [esp+0x{code_bytes[offset+2]:02x}], ebx'
            op_len = 3
        elif b == 0x39 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x5F:
            op = 'cmp [edi], ebx'
            op_len = 2
        elif b == 0x39 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC3:
            op = 'cmp ebx, eax'
            op_len = 2
        elif b == 0x33 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC0:
            op = 'xor eax, eax'
            op_len = 2
        elif b == 0x33 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xDB:
            op = 'xor ebx, ebx'
            op_len = 2
        elif b == 0x33 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC9:
            op = 'xor ecx, ecx'
            op_len = 2
        elif b == 0x33 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD2:
            op = 'xor edx, edx'
            op_len = 2
        elif b == 0x85 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC0:
            op = 'test eax, eax'
            op_len = 2
        elif b == 0x85 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xDB:
            op = 'test ebx, ebx'
            op_len = 2
        elif b == 0x85 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC9:
            op = 'test ecx, ecx'
            op_len = 2
        elif b == 0xB8 and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'mov eax, 0x{val:08x}'
            op_len = 5
        elif b == 0xB9 and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'mov ecx, 0x{val:08x}'
            op_len = 5
        elif b == 0xBA and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'mov edx, 0x{val:08x}'
            op_len = 5
        elif b == 0xBF and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'mov edi, 0x{val:08x}'
            op_len = 5
        elif b == 0xBE and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'mov esi, 0x{val:08x}'
            op_len = 5
        elif b == 0xBB and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'mov ebx, 0x{val:08x}'
            op_len = 5
        elif b == 0x8D and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0x4C and code_bytes[offset+2] == 0x24:
            if offset+3 < len(code_bytes):
                op = f'lea ecx, [esp+0x{code_bytes[offset+3]:02x}]'
                op_len = 4
            else:
                op = 'lea ecx, [esp+?]'
                op_len = 3
        elif b == 0x8D and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0x44 and code_bytes[offset+2] == 0x24:
            if offset+3 < len(code_bytes):
                op = f'lea eax, [esp+0x{code_bytes[offset+3]:02x}]'
                op_len = 4
            else:
                op = 'lea eax, [esp+?]'
                op_len = 3
        elif b == 0x8D and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0x47:
            op = f'lea eax, [edi+0x{code_bytes[offset+2]:02x}]'
            op_len = 3
        elif b == 0x8D and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0x45:
            op = f'lea eax, [ebp+0x{code_bytes[offset+2]:02x}]'
            op_len = 3
        elif b == 0x8D and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0x4E:
            op = f'lea ecx, [esi+0x{code_bytes[offset+2]:02x}]'
            op_len = 3
        elif b == 0xFF and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x77 and offset+2 < len(code_bytes):
            op = f'push dword [edi+0x{code_bytes[offset+2]:02x}]'
            op_len = 3
        elif b == 0xFF and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x75 and offset+2 < len(code_bytes):
            op = f'push dword [ebp+0x{code_bytes[offset+2]:02x}]'
            op_len = 3
        elif b == 0xFF and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x57 and offset+2 < len(code_bytes):
            op = f'call dword [edi+0x{code_bytes[offset+2]:02x}]'
            op_len = 3
        elif b == 0xFF and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x55 and offset+2 < len(code_bytes):
            op = f'call dword [ebp+0x{code_bytes[offset+2]:02x}]'
            op_len = 3
        elif b == 0xFF and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD0:
            op = 'call eax'
            op_len = 2
        elif b == 0xFF and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD1:
            op = 'call ecx'
            op_len = 2
        elif b == 0xFF and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x50:
            op = f'call dword [eax+0x{code_bytes[offset+2]:02x}]' if offset+2 < len(code_bytes) else 'call [eax+?]'
            op_len = 3
        elif b == 0xC3:
            lines.append(f'    0x{addr:08x}: ret')
            break
        elif b == 0xC2 and offset+2 < len(code_bytes):
            n = struct.unpack('<H', code_bytes[offset+1:offset+3])[0]
            lines.append(f'    0x{addr:08x}: ret 0x{n:04x}')
            break
        elif b == 0x84 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC0:
            op = 'test al, al'
            op_len = 2
        elif b == 0x80 and offset+3 < len(code_bytes) and code_bytes[offset+1] == 0x7D:
            op = f'cmp byte [ebp-0x{code_bytes[offset+2]:02x}], 0x{code_bytes[offset+3]:02x}'
            op_len = 4
        elif b == 0xC7 and offset+6 < len(code_bytes) and code_bytes[offset+1] == 0x45:
            off_byte = code_bytes[offset+2]
            val = struct.unpack('<I', code_bytes[offset+3:offset+7])[0]
            op = f'mov dword [ebp+0x{off_byte:02x}], 0x{val:08x}'
            op_len = 7
        elif b == 0xC6 and offset+3 < len(code_bytes) and code_bytes[offset+1] == 0x45:
            op = f'mov byte [ebp+0x{code_bytes[offset+2]:02x}], 0x{code_bytes[offset+3]:02x}'
            op_len = 4
        elif b == 0x3C and offset+1 < len(code_bytes):
            op = f'cmp al, 0x{code_bytes[offset+1]:02x}'
            op_len = 2
        elif b == 0x47:
            op = 'inc edi'
        elif b == 0x4F:
            op = 'dec edi'
        elif b == 0x41:
            op = 'inc ecx'
        elif b == 0x48:
            op = 'dec eax'
        elif b == 0x43:
            op = 'inc ebx'
        elif b == 0x90:
            op = 'nop'
        elif b == 0x01 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x3C and offset+2 < len(code_bytes) and code_bytes[offset+2] == 0x24:
            op = 'add [esp], edi'
            op_len = 3
        elif b == 0x2B and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC7:
            op = 'sub eax, edi'
            op_len = 2
        elif b == 0x03 and offset+1 < len(code_bytes):
            modrm = code_bytes[offset+1]
            if modrm == 0xC7:
                op = 'add eax, edi'
                op_len = 2
            else:
                op = f'add modrm={modrm:02x}'
                op_len = 2
        elif b == 0x88 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x07:
            op = 'mov [edi], al'
            op_len = 2
        elif b == 0x88 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x45:
            if offset+3 < len(code_bytes):
                op = f'mov byte [ebp+0x{code_bytes[offset+2]:02x}], al'
                op_len = 3
            else:
                op = 'mov byte [ebp+?], al'
                op_len = 2
        elif b == 0x66 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x89:
            op = 'mov word [...], reg'
            op_len = 2
        elif b == 0x0F and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xB6:
            if offset+2 < len(code_bytes):
                modrm2 = code_bytes[offset+2]
                if modrm2 == 0x44 and offset+3 < len(code_bytes):
                    op = f'movzx eax, byte [esp+0x{code_bytes[offset+3]:02x}]'
                    op_len = 4
                elif modrm2 == 0x47:
                    op = f'movzx eax, byte [edi+0x{code_bytes[offset+3]:02x}]' if offset+3 < len(code_bytes) else 'movzx eax, [edi+?]'
                    op_len = 4
                elif modrm2 == 0x45 and offset+3 < len(code_bytes):
                    op = f'movzx eax, byte [ebp+0x{code_bytes[offset+3]:02x}]'
                    op_len = 4
                else:
                    op = f'movzx modrm={modrm2:02x}'
                    op_len = 3
            else:
                op = 'movzx ?'
                op_len = 2
        elif b == 0x0F and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xB7:
            op = 'movzx reg, word [...]'
            op_len = 2
        elif b == 0x0F and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xBE:
            op = f'movsx modrm={code_bytes[offset+2]:02x}' if offset+2 < len(code_bytes) else 'movsx ?'
            op_len = 3
        elif b == 0x25 and offset+4 < len(code_bytes):
            val = struct.unpack('<I', code_bytes[offset+1:offset+5])[0]
            op = f'and eax, 0x{val:08x}'
            op_len = 5
        elif b == 0x81 and offset+5 < len(code_bytes) and code_bytes[offset+1] == 0xE0:
            val = struct.unpack('<I', code_bytes[offset+2:offset+6])[0]
            op = f'and eax, 0x{val:08x}'
            op_len = 6
        elif b == 0x81 and offset+5 < len(code_bytes) and code_bytes[offset+1] == 0xE1:
            val = struct.unpack('<I', code_bytes[offset+2:offset+6])[0]
            op = f'and ecx, 0x{val:08x}'
            op_len = 6
        elif b == 0xC1 and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0xE0:
            op = f'shl eax, {code_bytes[offset+2]}'
            op_len = 3
        elif b == 0xC1 and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0xE8:
            op = f'shr eax, {code_bytes[offset+2]}'
            op_len = 3
        elif b == 0xC1 and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0xE9:
            op = f'shr ecx, {code_bytes[offset+2]}'
            op_len = 3
        elif b == 0xC1 and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0xEB:
            op = f'shr ebx, {code_bytes[offset+2]}'
            op_len = 3
        elif b == 0xC1 and offset+2 < len(code_bytes) and code_bytes[offset+1] == 0xE1:
            op = f'shl ecx, {code_bytes[offset+2]}'
            op_len = 3
        elif b == 0xD1 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xE8:
            op = 'shr eax, 1'
            op_len = 2
        elif b == 0xD1 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xE0:
            op = 'shl eax, 1'
            op_len = 2
        elif b == 0x02 and offset+1 < len(code_bytes):
            op = f'add al, ...[{code_bytes[offset+1]:02x}]'
            op_len = 2
        elif b == 0x0A and offset+1 < len(code_bytes):
            op = f'or al, ...[{code_bytes[offset+1]:02x}]'
            op_len = 2
        elif b == 0x08 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x07:
            op = 'or [edi], al'
            op_len = 2
        elif b == 0x0B and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC7:
            op = 'or eax, edi'
            op_len = 2
        elif b == 0x0B and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC0:
            op = 'or eax, eax'
            op_len = 2
        elif b == 0x22 and offset+1 < len(code_bytes):
            op = f'and al, ...[{code_bytes[offset+1]:02x}]'
            op_len = 2
        elif b == 0x23 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xF8:
            op = 'and edi, eax'
            op_len = 2
        elif b == 0x21 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x07:
            op = 'and [edi], eax'
            op_len = 2
        elif b == 0x09 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x07:
            op = 'or [edi], eax'
            op_len = 2
        elif b == 0x09 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD0:
            op = 'or eax, edx'
            op_len = 2
        elif b == 0x31 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD0:
            op = 'xor eax, edx'
            op_len = 2
        elif b == 0x31 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC9:
            op = 'xor ecx, ecx'
            op_len = 2
        elif b == 0x31 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xDB:
            op = 'xor ebx, ebx'
            op_len = 2
        elif b == 0xF7 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD8:
            op = 'neg eax'
            op_len = 2
        elif b == 0xF7 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD9:
            op = 'neg ecx'
            op_len = 2
        elif b == 0xF7 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xDF:
            op = 'neg edi'
            op_len = 2
        elif b == 0x73 and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jnc short 0x{target:08x}'
            op_len = 2
        elif b == 0x72 and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jc short 0x{target:08x}'
            op_len = 2
        elif b == 0x76 and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jbe short 0x{target:08x}'
            op_len = 2
        elif b == 0x77 and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'ja short 0x{target:08x}'
            op_len = 2
        elif b == 0x7A and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jpe short 0x{target:08x}'
            op_len = 2
        elif b == 0x7B and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'jnp short 0x{target:08x}'
            op_len = 2
        elif b == 0x78 and offset+1 < len(code_bytes):
            rel = struct.unpack('b', code_bytes[offset+1:offset+2])[0]
            target = base_addr + offset + 2 + rel
            op = f'js short 0x{target:08x}'
            op_len = 2
        elif b == 0x89 and offset+1 < len(code_bytes):
            modrm = code_bytes[offset+1]
            if modrm == 0x07:
                op = 'mov [edi], eax'
                op_len = 2
            elif modrm == 0x06:
                op = 'mov [esi], eax'
                op_len = 2
            elif modrm == 0x45 and offset+2 < len(code_bytes):
                op = f'mov [ebp+0x{code_bytes[offset+2]:02x}], eax'
                op_len = 3
            elif modrm == 0x4D and offset+2 < len(code_bytes):
                op = f'mov [ebp+0x{code_bytes[offset+2]:02x}], ecx'
                op_len = 3
            elif modrm == 0x55 and offset+2 < len(code_bytes):
                op = f'mov [ebp+0x{code_bytes[offset+2]:02x}], edx'
                op_len = 3
            elif modrm == 0x5D and offset+2 < len(code_bytes):
                op = f'mov [ebp+0x{code_bytes[offset+2]:02x}], ebx'
                op_len = 3
            elif modrm == 0x75 and offset+2 < len(code_bytes):
                op = f'mov [ebp+0x{code_bytes[offset+2]:02x}], esi'
                op_len = 3
            elif modrm == 0x7D and offset+2 < len(code_bytes):
                op = f'mov [ebp+0x{code_bytes[offset+2]:02x}], edi'
                op_len = 3
            elif modrm == 0x47 and offset+2 < len(code_bytes):
                op = f'mov [edi+0x{code_bytes[offset+2]:02x}], eax'
                op_len = 3
            elif modrm == 0x4F and offset+2 < len(code_bytes):
                op = f'mov [edi+0x{code_bytes[offset+2]:02x}], ecx'
                op_len = 3
            elif modrm == 0x57 and offset+2 < len(code_bytes):
                op = f'mov [edi+0x{code_bytes[offset+2]:02x}], edx'
                op_len = 3
            else:
                op = f'mov modrm={modrm:02x}'
                op_len = 2
        elif b == 0x8A and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x07:
            op = 'mov al, [edi]'
            op_len = 2
        elif b == 0x8A and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x06:
            op = 'mov al, [esi]'
            op_len = 2
        elif b == 0x8A and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0x44 and offset+3 < len(code_bytes):
            op = f'mov al, [esp+0x{code_bytes[offset+2]:02x}]'
            op_len = 4
        elif b == 0x8A and offset+1 < len(code_bytes):
            modrm = code_bytes[offset+1]
            if modrm == 0x45 and offset+2 < len(code_bytes):
                op = f'mov al, [ebp+0x{code_bytes[offset+2]:02x}]'
                op_len = 3
            else:
                op = f'mov al, ...[{modrm:02x}]'
                op_len = 2
        elif b == 0x46:
            op = 'inc esi'
        elif b == 0x4E:
            op = 'dec esi'
        elif b == 0x99:
            op = 'cdq'
        elif b == 0x9B:
            op = 'fwait'
        elif b == 0xD9 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xD0:
            op = 'fld1'
            op_len = 2
        elif b == 0xD9 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xE8:
            op = 'fldpi'
            op_len = 2
        elif b == 0xD9 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xC0:
            op = 'fld st(0)'
            op_len = 2
        elif b == 0xD9 and offset+1 < len(code_bytes) and (code_bytes[offset+1] & 0xC0) == 0x00:
            op = f'fld dword [edi]'
            op_len = 2
        elif b == 0xDD and offset+1 < len(code_bytes) and (code_bytes[offset+1] & 0xC0) == 0x00:
            op = f'fld qword [edi]'
            op_len = 2
        elif b == 0xDE:
            op = 'faddp'
        elif b == 0xD8 and offset+1 < len(code_bytes):
            op = f'fadd dword [...]'
            op_len = 2
        elif b == 0xD2:
            op = f'shr/rol modrm={code_bytes[offset+1]:02x}' if offset+1 < len(code_bytes) else 'shr/rol'
            op_len = 2
        elif b == 0xF3 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xA4:
            op = 'rep movsb'
            op_len = 2
        elif b == 0xF3 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xA5:
            op = 'rep movsd'
            op_len = 2
        elif b == 0xF3 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xAB:
            op = 'rep stosd'
            op_len = 2
        elif b == 0xF3 and offset+1 < len(code_bytes) and code_bytes[offset+1] == 0xA6:
            op = 'repe cmpsb'
            op_len = 2
        elif b == 0xF2:
            op = 'repne prefix'
        elif b == 0xF0:
            op = 'lock prefix'
        elif b == 0xA4:
            op = 'movsb'
        elif b == 0xA5:
            op = 'movsd'
        elif b == 0xAA:
            op = 'stosb'
        elif b == 0xAB:
            op = 'stosd'
        elif b == 0xA6:
            op = 'cmpsb'
        elif b == 0xAC:
            op = 'lodsb'
        elif b == 0xAD:
            op = 'lodsd'
        elif b == 0xAE:
            op = 'scasb'
        elif b == 0x24:
            op = f'and al, {code_bytes[offset+1]:02x}' if offset+1 < len(code_bytes) else 'and al, ?'
            op_len = 2
        elif b == 0x34 and offset+1 < len(code_bytes):
            op = f'xor al, 0x{code_bytes[offset+1]:02x}'
            op_len = 2
        elif b == 0x04 and offset+1 < len(code_bytes):
            op = f'add al, 0x{code_bytes[offset+1]:02x}'
            op_len = 2
        elif b == 0x2C and offset+1 < len(code_bytes):
            op = f'sub al, 0x{code_bytes[offset+1]:02x}'
            op_len = 2
        elif b == 0x3C and offset+1 < len(code_bytes):
            op = f'cmp al, 0x{code_bytes[offset+1]:02x}'
            op_len = 2
        elif b == 0x4C:
            op = 'dec esp'
        elif b == 0x26:
            op = 'es segment override'
        else:
            op = f'db 0x{b:02x}'

        lines.append(f'    0x{addr:08x}: {op}')
        offset += op_len

    return lines

# Find the function that references code4setEncryptFileLow
str_addr = 0x00a9aac8
addr_bytes = struct.pack('<I', str_addr)

# Find push instructions pointing to this string
pos = 0
push_locs = []
while True:
    idx = data.find(addr_bytes, pos)
    if idx < 0:
        break
    if idx > 0 and data[idx-1] == 0x68:
        push_locs.append(idx - 1)
    pos = idx + 4

for push_off in push_locs[:3]:
    # Scan backward for function start (push ebp = 0x55 after ret/nop)
    func_start = push_off
    for back in range(min(500, push_off)):
        if data[push_off - back] == 0x55:
            if back == 0 or push_off - back - 1 < 0:
                func_start = push_off - back
                break
            prev = data[push_off - back - 1]
            if prev in (0xC3, 0xC2, 0x90, 0xCC):
                func_start = push_off - back
                break
            # Also accept if previous instruction was a register push
            if prev in (0x56, 0x57, 0x53, 0x51, 0x52):
                continue
            func_start = push_off - back
            break

    va = 0x00400000 + func_start
    code = data[func_start:func_start+300]

    print(f'=== Function at VA 0x{va:08x} (dump offset 0x{func_start:06x}) ===')
    print(f'  Distance to string push: {push_off - func_start} bytes')
    lines = disasm_x86(code, va, 300)
    for line in lines[:60]:
        print(line)
    print()
