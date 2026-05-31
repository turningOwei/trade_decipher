# Export all decompiled functions to a C file
# Ghidra script (Python)

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

output_file = "/f/vscodeWorkspace/trade_decipher/tools/ghidra/scripts/SkyEng_decompiled.c"

decompiler = DecompInterface()
decompiler.openProgram(currentProgram)

monitor = ConsoleTaskMonitor()

functions = currentProgram.getFunctionManager().getFunctions(True)

with open(output_file, 'w') as f:
    for func in functions:
        results = decompiler.decompileFunction(func, 60, monitor)
        if results.decompileCompleted():
            code = results.getDecompiledFunction()
            if code:
                f.write("// Function: {}\n".format(func.getName()))
                f.write("// Address: VA 0x{}\n\n".format(func.getEntryPoint()))
                f.write(code.getC() + "\n\n")

print("Exported to: " + output_file)