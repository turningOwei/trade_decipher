//Export Decompiled C Code
//@category Export

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.IOException;

public class ExportDecompiled extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outputFile = "F:\\vscodeWorkspace\\trade_decipher\\tools\\ghidra\\scripts\\SkyCHT_decompiled.c";

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();
        FunctionManager funcManager = currentProgram.getFunctionManager();

        BufferedWriter writer = new BufferedWriter(new FileWriter(outputFile));

        int count = 0;
        for (Function func : funcManager.getFunctions(true)) {
            DecompileResults results = decompiler.decompileFunction(func, 60, monitor);
            if (results.decompileCompleted()) {
                String cCode = results.getDecompiledFunction().getC();
                if (cCode != null) {
                    writer.write("// Function: " + func.getName());
                    writer.newLine();
                    writer.write("// Address: VA 0x" + func.getEntryPoint().toString());
                    writer.newLine();
                    writer.newLine();
                    writer.write(cCode);
                    writer.newLine();
                    writer.newLine();
                    count++;
                }
            }
        }

        writer.close();
        println("Exported " + count + " functions to: " + outputFile);
    }
}