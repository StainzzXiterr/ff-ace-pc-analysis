// Ghidra headless post-script: targeted libanort decompilation
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class AnortKey extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outFile = args[0];
        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        PrintWriter dw = new PrintWriter(new File(outFile), "UTF-8");
        try {
            long[] gaddrs = {
                0x1fb48, 0xc29be, 0xc0732, 0xa8fb4, 0x11a7c4, 0x11a870,
                0x12e2a2, 0x10a186, 0x1293cc, 0x138ca4, 0x1172d0, 0x11f6dc,
                0x3e484, 0x124ed2, 0x1256a8, 0xa9282, 0x1f7b8, 0xe237c, 0x113ef4
            };
            LinkedHashSet<Address> seen = new LinkedHashSet<>();
            List<Address> order = new ArrayList<>();
            for (long ga : gaddrs) {
                Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(ga);
                Function f = getFunctionContaining(a);
                if (f == null) {
                    dw.printf("// NO FUNCTION at Ghidra 0x%x%n", ga);
                    continue;
                }
                if (seen.add(f.getEntryPoint())) order.add(f.getEntryPoint());
            }
            for (Address a : order) {
                Function f = getFunctionAt(a);
                if (f == null) continue;
                dw.println("\n==============================================================================");
                dw.printf("FUNCTION %s  %s%n", f.getEntryPoint(), f.getName());
                dw.println("==============================================================================");
                DecompileResults res = dec.decompileFunction(f, 120, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    dw.println(res.getDecompiledFunction().getC());
                } else {
                    dw.println("  (decompiler failed)");
                }
            }
        } finally {
            dw.close();
        }
        dec.dispose();
        println("anort_key written");
    }
}
