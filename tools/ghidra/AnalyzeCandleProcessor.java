// Ghidra Script: Analyze CandleProcessor VTable and Key Functions
// Run with: analyzeHeadless.bat <project> <program> -postScript <this_script>
// Or run in Ghidra Script Manager

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.*;
import ghidra.util.task.*;

public class AnalyzeCandleProcessor extends GhidraScript {

    // VTable address from memory analysis
    long VTABLE_ADDR = 0x00A0D328;

    // Key function addresses
    long[] KEY_FUNCTIONS = {
        0x005A9EB0,  // ProcessCandleData (Slot 0xB8)
        0x005AA360,  // FetchCandleRecords (Slot 0x88)
        0x005AA130,  // LoadRawCandleData (Slot 0xA8)
        0x00591DF0,  // CopyRawRecords (Slot 0xB0)
        0x005A89E0,  // WriteCandleRecords (Slot 0x98)
        0x0041C290,  // Time conversion function
    };

    String[] FUNCTION_NAMES = {
        "ProcessCandleData",
        "FetchCandleRecords",
        "LoadRawCandleData",
        "CopyRawRecords",
        "WriteCandleRecords",
        "ConvertCandleTime",
    };

    @Override
    public void run() throws Exception {
        println("=== CandleProcessor VTable Analysis ===");

        // Analyze VTable
        analyzeVTable();

        // Analyze key functions
        for (int i = 0; i < KEY_FUNCTIONS.length; i++) {
            analyzeFunction(KEY_FUNCTIONS[i], FUNCTION_NAMES[i]);
        }

        // Find encryption-related strings
        findEncryptionStrings();

        // Find cross-references to key addresses
        findCrossReferences();

        println("\n=== Analysis Complete ===");
    }

    void analyzeVTable() throws Exception {
        println("\n--- VTable Analysis ---");
        println("VTable Address: 0x" + Long.toHexString(VTABLE_ADDR));

        Address vtableBase = toAddr(VTABLE_ADDR);

        // Read vtable entries (64 slots)
        for (int slot = 0; slot < 64; slot++) {
            Address slotAddr = vtableBase.add(slot * 4);

            // Try to read the pointer
            try {
                long funcPtr = getInt(slotAddr);
                println("  Slot " + slot + " (+0x" + Integer.toHexString(slot * 4) +
                        "): 0x" + Long.toHexString(funcPtr));

                // Check if valid code address
                if (funcPtr >= 0x00400000 && funcPtr <= 0x00600000) {
                    // Create function if not exists
                    Address funcAddr = toAddr(funcPtr);
                    Function func = getFunctionAt(funcAddr);
                    if (func == null) {
                        // Try to create function
                        disassemble(funcAddr);
                        createFunction(funcAddr, null);
                        func = getFunctionAt(funcAddr);
                    }
                    if (func != null) {
                        println("    -> Function: " + func.getName());
                    }
                }
            } catch (Exception e) {
                println("  Slot " + slot + ": Error reading");
            }
        }
    }

    void analyzeFunction(long addr, String name) throws Exception {
        println("\n--- Analyzing " + name + " at 0x" + Long.toHexString(addr) + " ---");

        Address funcAddr = toAddr(addr);
        Function func = getFunctionAt(funcAddr);

        if (func == null) {
            // Try to create function
            disassemble(funcAddr);
            createFunction(funcAddr, name);
            func = getFunctionAt(funcAddr);
        }

        if (func != null) {
            // Rename function
            if (!func.getName().equals(name)) {
                func.setName(name, SourceType.USER_DEFINED);
            }

            println("Function: " + func.getName());
            println("Entry points: " + func.getEntryPoint());

            // Get calling functions
            Reference[] callers = getReferencesTo(funcAddr);
            println("Callers: " + callers.length);
            for (Reference ref : callers) {
                if (ref.getReferenceType().isCall()) {
                    Function caller = getFunctionContaining(ref.getFromAddress());
                    if (caller != null) {
                        println("  Called from: " + caller.getName() + " at " + ref.getFromAddress());
                    }
                }
            }

            // Get called functions
            Reference[] calls = getReferencesFrom(funcAddr);
            println("Calls: " + calls.length);
            for (Reference ref : calls) {
                if (ref.getReferenceType().isCall()) {
                    Function called = getFunctionAt(ref.getToAddress());
                    if (called != null) {
                        println("  Calls: " + called.getName() + " at " + ref.getToAddress());
                    } else {
                        println("  Calls: 0x" + ref.getToAddress() + " (unknown)");
                    }
                }
            }

            // Print function signature
            println("Signature: " + func.getSignature().getPrototypeString());
        } else {
            println("Function not found/created");
        }
    }

    void findEncryptionStrings() throws Exception {
        println("\n--- Encryption-Related Strings ---");

        String[] searchTerms = {
            "encrypt",
            "decrypt",
            "DES",
            "key",
            "password",
            "SAVEKEY",
            "CryptDeriveKey",
            "CryptEncrypt",
            "CryptDecrypt",
            "SSLeay",
        };

        for (String term : searchTerms) {
            findStrings(term);
        }
    }

    void findStrings(String searchTerm) throws Exception {
        // Search for string in defined strings
        Listing listing = currentProgram.getListing();
        DataIterator dataIter = listing.getDefinedData(true);

        int count = 0;
        while (dataIter.hasNext() && count < 10) {
            Data data = dataIter.next();
            if (data.hasStringValue()) {
                String value = data.getStringValue();
                if (value != null && value.toLowerCase().contains(searchTerm.toLowerCase())) {
                    println("  Found '" + searchTerm + "': \"" + value +
                            "\" at 0x" + data.getAddress());
                    count++;

                    // Find references
                    Reference[] refs = getReferencesTo(data.getAddress());
                    for (Reference ref : refs) {
                        Function caller = getFunctionContaining(ref.getFromAddress());
                        if (caller != null) {
                            println("    Referenced by: " + caller.getName());
                        }
                    }
                }
            }
        }
    }

    void findCrossReferences() throws Exception {
        println("\n--- Cross References to Key Addresses ---");

        long[] keyAddresses = {
            0x00C90B34,  // DAT_00C90B34 (container)
            0x00C90C3C,  // DAT_00C90C3C (config)
            0x00B63140,  // Base counter
            VTABLE_ADDR,  // VTable
        };

        String[] addressNames = {
            "ContainerPtr",
            "ConfigPtr",
            "BaseCounter",
            "VTable",
        };

        for (int i = 0; i < keyAddresses.length; i++) {
            Address addr = toAddr(keyAddresses[i]);
            println("\nReferences to " + addressNames[i] + " (0x" +
                    Long.toHexString(keyAddresses[i]) + "):");

            Reference[] refs = getReferencesTo(addr);
            for (Reference ref : refs) {
                Function func = getFunctionContaining(ref.getFromAddress());
                println("  From: " + ref.getFromAddress() +
                        (func != null ? " in " + func.getName() : ""));
            }
        }
    }
}