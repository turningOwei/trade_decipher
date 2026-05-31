#!/usr/bin/env python3
"""
Use angr to discover functions in isky_unpacked.exe that Ghidra missed.
Strategy:
1. Build CFGFast (fast, broad function discovery)
2. Compare with Ghidra's 23622 identified functions
3. Find functions Ghidra didn't identify
4. Decompile the newly discovered functions
"""
import angr
import os
import struct
import sys
import json
import time

BINARY = "data/isky_unpacked.exe"
GHIDRA_FILE = "tools/ghidra/scripts/decompiled_all.c"
OUTPUT_DIR = "tools/ghidra/scripts/angr_new"

def main():
    # Step 1: Load Ghidra function addresses
    print("[1/5] Loading Ghidra function addresses...")
    ghidra_addrs = set()
    with open(GHIDRA_FILE, 'r', encoding='utf-8') as f:
        for line in f:
            if line.startswith('// Address: VA 0x'):
                try:
                    addr = int(line.split('0x')[1].strip(), 16)
                    ghidra_addrs.add(addr)
                except:
                    pass
    print(f"  Ghidra functions: {len(ghidra_addrs)}")

    # Step 2: Load binary with angr
    print(f"\n[2/5] Loading {BINARY} with angr...")
    proj = angr.Project(BINARY, auto_load_libs=False, load_debug_info=False)
    print(f"  Arch: {proj.arch}")
    print(f"  Entry: 0x{proj.entry:x}")
    print(f"  Image base: 0x{proj.loader.main_object.mapped_base:x}")

    # Step 3: Build CFGFast
    print(f"\n[3/5] Building CFGFast (this may take a few minutes)...")
    start_time = time.time()

    cfg = proj.analyses.CFGFast(
        resolve_indirect_jumps=True,
        data_references=True,
    )

    elapsed = time.time() - start_time
    print(f"  CFG built in {elapsed:.1f}s")
    print(f"  Total nodes: {cfg.graph.number_of_nodes()}")
    print(f"  Total edges: {cfg.graph.number_of_edges()}")

    # Extract all function addresses from angr CFG
    angr_funcs = set()
    for func_addr in cfg.kb.functions.keys():
        if func_addr >= 0x00400000 and func_addr < 0x00A00000:
            angr_funcs.add(func_addr)

    print(f"\n  angr functions in range: {len(angr_funcs)}")

    # Step 4: Compare
    print(f"\n[4/5] Comparing function lists...")
    both = ghidra_addrs & angr_funcs
    only_ghidra = ghidra_addrs - angr_funcs
    only_angr = angr_funcs - ghidra_addrs

    print(f"  Both:          {len(both)}")
    print(f"  Ghidra only:   {len(only_ghidra)}")
    print(f"  angr only:     {len(only_angr)}")

    # Step 5: Decompile angr-only functions and search for candle-related code
    print(f"\n[5/5] Analyzing {len(only_angr)} new functions...")

    # Filter to code region only
    code_only_angr = sorted(a for a in only_angr if 0x00400000 <= a <= 0x009FFFFF)
    print(f"  In code region: {len(code_only_angr)}")

    # Show first 50 new functions
    if code_only_angr:
        print(f"\n  First 50 new functions:")
        for addr in code_only_angr[:50]:
            func = cfg.kb.functions[addr]
            size = func.size if hasattr(func, 'size') else 0
            print(f"    0x{addr:08X}  size~{size}")

    if not code_only_angr:
        print("\n  No new functions found outside Ghidra's list")

    # Save full comparison
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(os.path.join(OUTPUT_DIR, "function_diff.json"), 'w') as f:
        json.dump({
            'ghidra_count': len(ghidra_addrs),
            'angr_count': len(angr_funcs),
            'both': len(both),
            'only_ghidra': len(only_ghidra),
            'only_angr': len(only_angr),
            'angr_only_addresses': [f"0x{a:08X}" for a in code_only_angr],
            'ghidra_only_addresses': [f"0x{a:08X}" for a in sorted(only_ghidra)[:100]],
        }, f, indent=2)

    print(f"\n  Diff saved to {OUTPUT_DIR}/function_diff.json")

    # Now search the new functions for candle/time-related patterns
    if code_only_angr:
        print(f"\n  Searching for candle-related patterns in {len(code_only_angr)} new functions...")
        search_patterns = [
            b'\x7b\xe6\x40',  # AC/AD marker constant
            b'0x29',         # stride (maybe in text)
        ]

        # For each new function, disassemble and look for interesting patterns
        related_funcs = []
        for addr in code_only_angr:
            func = cfg.kb.functions[addr]
            # Check blocks for interesting constants
            for block in func.blocks:
                block_bytes = block.bytes
                if b'\x7b\xe6\x40' in block_bytes:
                    related_funcs.append(addr)
                    break

        if related_funcs:
            print(f"\n  Found {len(related_funcs)} functions with AC/AD marker:")
            for addr in related_funcs:
                print(f"    0x{addr:08X}")
        else:
            print("  No direct marker matches in new functions")

if __name__ == '__main__':
    main()
