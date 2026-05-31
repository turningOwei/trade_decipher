// Ghidra Script: Deep Analysis of isky_unpacked.exe
// Analyze key functions for candle processing and encryption

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.util.task.*;

public class AnalyzeIskyUnpacked extends GhidraScript {

    // Key function addresses from memory analysis
    long[] KEY_FUNCTIONS = {
        0x005A9EB0,  // ProcessCandleData (Slot 0xB8) - Main candle pipeline
        0x005AA360,  // FetchCandleRecords (Slot 0x88)
        0x005AA130,  // LoadRawCandleData (Slot 0xA8)
        0x00591DF0,  // CopyRawRecords (Slot 0xB0)
        0x005A89E0,  // WriteCandleRecords (Slot 0x98)
        0x0041C290,  // Time conversion function
        0x005AF160,  // MergeCandleRecords
        0x005B2200,  // Buffer allocation
        0x005B2B00,  // Hash lookup
        0x005B34E0,  // Fetch record helper
    };

    String[] FUNCTION_NAMES = {
        "ProcessCandleData",
        "FetchCandleRecords",
        "LoadRawCandleData",
        "CopyRawRecords",
        "WriteCandleRecords",
        "ConvertCandleTime",
        "MergeCandleRecords",
        "AllocBuffer",
        "HashLookup",
        "FetchRecordHelper",
    };

    // Encryption-related addresses
    long[] ENCRYPT_ADDRS = {
        0x00A9AAC8,  // code4setEncryptFileLow string
        0x00A9AAE0,  // encrypt4encryptFileHook string
        0x00A9AAF8,  // encrypt4decryptHook string
        0x0063CB65,  // DES S-box
        0x006B24A4,  // "DES part of SSLeay" string
    };

    // Global data addresses
    long[] GLOBAL_ADDRS = {
        0x00A0D328,  // VTable
        0x00C90B34,  // Container pointer
        0x00C90C3C,  // Config pointer
        0x00B63140,  // Base counter
    };

    @Override
    public void run() throws Exception {
        println("=== isky_unpacked.exe Deep Analysis ===");
        println("Program: " + currentProgram.getName());
        println("Language: " + currentProgram.getLanguage());
        println();

        // 1. Analyze key functions
        println("\n=== Key Functions Analysis ===");
        for (int i = 0; i < KEY_FUNCTIONS.length; i++) {
            analyzeFunction(KEY_FUNCTIONS[i], FUNCTION_NAMES[i]);
        }

        // 2. Analyze encryption-related areas
        println("\n=== Encryption Analysis ===");
        analyzeEncryption();

        // 3. Analyze global data structures
        println("\n=== Global Data Structures ===");
        analyzeGlobals();

        // 4. Find vtable cross-references
        println("\n=== VTable Cross-References ===");
        findVTableRefs();

        // 5. Extract decompiled code for key functions
        println("\n=== Decompilation Output ===");
        decompileKeyFunctions();

        println("\n=== Analysis Complete ===");
    }

    void analyzeFunction(long addr, String name) throws Exception {
        println("\n--- " + name + " @ 0x" + Long.toHexString(addr) + " ---");

        Address funcAddr = toAddr(addr);

        // Check if address is in program
        if (!currentProgram.getMemory().contains(funcAddr)) {
            println("  Address not in program memory");
            return;
        }

        // Get or create function
        Function func = getFunctionAt(funcAddr);
        if (func == null) {
            // Try to disassemble and create
            disassemble(funcAddr);
            createFunction(funcAddr, name);
            func = getFunctionAt(funcAddr);
        }

        if (func != null) {
            // Rename if needed
            if (!func.getName().equals(name)) {
                func.setName(name, SourceType.USER_DEFINED);
            }

            println("  Function: " + func.getName());
            println("  Size: " + func.getBody().getNumAddresses() + " bytes");
            println("  Signature: " + func.getSignature().getPrototypeString());

            // Get callers
            ReferenceManager refMgr = currentProgram.getReferenceManager();
            Reference[] refsTo = refMgr.getReferencesTo(funcAddr);
            int callerCount = 0;
            for (Reference ref : refsTo) {
                if (ref.getReferenceType().isCall()) {
                    callerCount++;
                }
            }
            println("  Callers: " + callerCount);

            // Get called functions
            AddressSetView body = func.getBody();
            InstructionIterator iter = currentProgram.getListing().getInstructions(body, true);
            int callCount = 0;
            while (iter.hasNext()) {
                Instruction instr = iter.next();
                if (instr.getFlowType().isCall()) {
                    callCount++;
                }
            }
            println("  Calls: " + callCount);

            // Analyze parameters (for __thiscall, ecx is this pointer)
            Parameter[] params = func.getParameters();
            println("  Parameters: " + params.length);
            for (Parameter p : params) {
                println("    " + p.getName() + ": " + p.getDataType());
            }

        } else {
            println("  Function not created (may be data or invalid code)");
            // Check what's at this address
            Data data = currentProgram.getListing().getDataAt(funcAddr);
            if (data != null) {
                println("  Data type: " + data.getDataType());
            }
        }
    }

    void analyzeEncryption() throws Exception {
        // Find encryption-related strings
        println("\n--- Searching for encryption strings ---");

        String[] cryptoTerms = {
            "encrypt", "decrypt", "DES", "key", "password",
            "CryptDeriveKey", "CryptEncrypt", "CryptDecrypt",
            "SSLeay", "SAVEKEY", "code4set", "encrypt4"
        };

        for (String term : cryptoTerms) {
            findStringAndRefs(term);
        }

        // Analyze DES S-box region
        println("\n--- DES S-box region @ 0x0063CB65 ---");
        Address sboxAddr = toAddr(0x0063CB65);
        if (currentProgram.getMemory().contains(sboxAddr)) {
            Data sboxData = currentProgram.getListing().getDataAt(sboxAddr);
            if (sboxData != null) {
                println("  Data: " + sboxData.getDataType());
                println("  Length: " + sboxData.getLength());
            }
        }
    }

    void findStringAndRefs(String searchTerm) throws Exception {
        // Search in defined data
        DataIterator dataIter = currentProgram.getListing().getDefinedData(true);
        int count = 0;
        while (dataIter.hasNext() && count < 5) {
            Data data = dataIter.next();
            if (data.hasStringValue()) {
                String value = data.getStringValue();
                if (value != null && value.toLowerCase().contains(searchTerm.toLowerCase())) {
                    println("  Found \"" + searchTerm + "\" in: \"" + value + "\"");
                    println("    Address: " + data.getAddress());

                    // Find references
                    Reference[] refs = currentProgram.getReferenceManager().getReferencesTo(data.getAddress());
                    for (Reference ref : refs) {
                        Function caller = getFunctionContaining(ref.getFromAddress());
                        if (caller != null) {
                            println("    Referenced by: " + caller.getName() + " @ " + ref.getFromAddress());
                        }
                    }
                    count++;
                }
            }
        }
    }

    void analyzeGlobals() throws Exception {
        for (long addr : GLOBAL_ADDRS) {
            Address gAddr = toAddr(addr);
            if (!currentProgram.getMemory().contains(gAddr)) {
                continue;
            }

            println("\n--- Global @ 0x" + Long.toHexString(addr) + " ---");

            // Check if it's a pointer
            Data data = currentProgram.getListing().getDataAt(gAddr);
            if (data != null) {
                println("  Type: " + data.getDataType());
                println("  Value: " + data.getValue());
            } else {
                // Try to read as pointer
                try {
                    int ptrVal = currentProgram.getMemory().getInt(gAddr);
                    println("  Raw value: 0x" + Integer.toHexString(ptrVal));
                } catch (Exception e) {
                    println("  Unable to read");
                }
            }

            // Find references
            Reference[] refs = currentProgram.getReferenceManager().getReferencesTo(gAddr);
            println("  References: " + refs.length);
            for (Reference ref : refs) {
                Function func = getFunctionContaining(ref.getFromAddress());
                println("    From: " + ref.getFromAddress() +
                       (func != null ? " in " + func.getName() : ""));
            }
        }
    }

    void findVTableRefs() throws Exception {
        Address vtableAddr = toAddr(0x00A0D328);
        if (!currentProgram.getMemory().contains(vtableAddr)) {
            println("  VTable address not in program");
            return;
        }

        println("  VTable @ 0x" + Long.toHexString(0x00A0D328));

        // Find references to vtable (objects that use it)
        Reference[] refs = currentProgram.getReferenceManager().getReferencesTo(vtableAddr);
        println("  Direct references: " + refs.length);
        for (Reference ref : refs) {
            println("    " + ref.getFromAddress() + " (" + ref.getReferenceType() + ")");
        }

        // Search for the vtable address as a value in memory
        int vtableVal = 0x00A0D328;
        byte[] searchBytes = new byte[4];
        searchBytes[0] = (byte)(vtableVal & 0xFF);
        searchBytes[1] = (byte)((vtableVal >> 8) & 0xFF);
        searchBytes[2] = (byte)((vtableVal >> 16) & 0xFF);
        searchBytes[3] = (byte)((vtableVal >> 24) & 0xFF);

        // This would need a memory search - simplified here
        println("  (VTable value search requires memory scan)");
    }

    void decompileKeyFunctions() throws Exception {
        // Get decompiler
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        // Decompile first few key functions
        int maxDecompile = 3;
        for (int i = 0; i < maxDecompile && i < KEY_FUNCTIONS.length; i++) {
            Address funcAddr = toAddr(KEY_FUNCTIONS[i]);
            Function func = getFunctionAt(funcAddr);

            if (func != null) {
                println("\n=== Decompiling: " + FUNCTION_NAMES[i] + " ===");

                DecompileResults results = decomp.decompileFunction(func, 120, monitor);
                if (results.decompileCompleted()) {
                    String code = results.getDecompiledFunction().getC();
                    if (code != null) {
                        // Print first 50 lines
                        String[] lines = code.split("\n");
                        int lineCount = Math.min(lines.length, 50);
                        for (int j = 0; j < lineCount; j++) {
                            println(lines[j]);
                        }
                        if (lines.length > 50) {
                            println("... (" + (lines.length - 50) + " more lines)");
                        }
                    }
                } else {
                    println("  Decompilation failed: " + results.getErrorMessage());
                }
            }
        }

        decomp.dispose();
    }
}