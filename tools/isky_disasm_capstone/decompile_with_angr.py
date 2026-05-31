#!/usr/bin/env python3
"""
Use angr's decompiler to decompile all file loading related functions
from isky_unpacked.exe.

Key functions:
- 0x406339: entry point
- 0x406FB2: file read function
- 0x4058AD: main processing loop
- 0x409CE1: file loader
- 0x409E66: MIN.DY2 parser (header + field index)
- 0x409D30: file read loop
- 0x4060CF: record parser
- 0x40A4EE: magic check (byte-swap detection)
"""
import angr
import logging

# Only show critical errors
logging.getLogger('angr').setLevel(logging.CRITICAL)
logging.getLogger('claripy').setLevel(logging.CRITICAL)
logging.getLogger('pyvex').setLevel(logging.CRITICAL)
logging.getLogger('cle').setLevel(logging.CRITICAL)

BINARY = "f:/code/trade_decipher/tools/dotnet_dumper/isky_base_0x400000_dump.exe"

print("Loading binary with angr...")
proj = angr.Project(BINARY, auto_load_libs=False)
print(f"Binary loaded. Architecture: {proj.arch.name}")

# Key functions to decompile
functions = {
    0x406339: "entry_point",
    0x406FB2: "file_read",
    0x4058AD: "main_loop",
    0x409CE1: "file_loader",
    0x409E66: "parser",
    0x409D30: "file_read_loop",
    0x4060CF: "record_parser",
    0x40A4EE: "magic_check",
    0x405F34: "daff_processor",
    0x4059B9: "metadata_parser",
    0x4066E6: "init_globals",
}

# Analyze and decompile
print("Building CFG...")
cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
print(f"CFG computed. Found {len(cfg.functions)} functions.\n")

output_file = "f:/code/trade_decipher/tools/isky_disasm_capstone/decompiled_file_loading.c"

with open(output_file, 'w') as out:
    for addr, name in functions.items():
        print(f"[{list(functions.keys()).index(addr)+1}/{len(functions)}] Decompiling {name} at 0x{addr:06X}...", end=" ")
        try:
            func = cfg.functions.get(addr)
            if func is None:
                print(f"NOT FOUND")
                out.write(f"{'='*80}\n// Function: {name} at 0x{addr:06X} - NOT FOUND\n{'='*80}\n\n")
                continue

            decompiled = proj.analyses.Decompiler(func, cfg=cfg)
            text = decompiled.codegen.text

            out.write(f"{'='*80}\n")
            out.write(f"// Function: {name}\n")
            out.write(f"// Address: 0x{addr:06X}\n")
            out.write(f"{'='*80}\n\n")
            out.write(text)
            out.write(f"\n\n")
            print(f"OK ({len(text)} chars)")
        except Exception as e:
            print(f"ERROR: {e}")
            out.write(f"{'='*80}\n")
            out.write(f"// Function: {name}\n")
            out.write(f"// Address: 0x{addr:06X}\n")
            out.write(f"// ERROR: {e}\n")
            out.write(f"{'='*80}\n\n")

print(f"\nDecompiled output written to: {output_file}")
