// Ghidra headless post-script: targeted libanort analysis (calls, SVC density, key decompiles)
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class AnortDeep extends GhidraScript {

    private static final String[] CALLS = {
        "kill", "ptrace", "getpid", "gettid", "prctl", "fopen", "open", "openat", "fread",
        "mmap", "mprotect", "munmap", "dlopen", "dlsym", "dladdr", "syscall", "svc",
        "pthread_create", "fork", "execv", "access", "readlink", "stat", "fstat", "lseek",
        "memcmp", "strcmp", "strstr", "sprintf", "snprintf", "__system_property_get",
        "cacheflush", "waitpid", "sigaction", "raise", "abort", "exit", "_exit", "sleep",
        "usleep", "socket", "connect", "send", "sendto", "recv", "select", "setsockopt"
    };

    private boolean interesting(String n) {
        if (n == null) return false;
        String s = n.toLowerCase();
        for (String c : CALLS) if (s.equals(c) || s.endsWith("::" + c) || s.endsWith(c)) return true;
        return false;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = (args != null && args.length > 0) ? args[0] : ".";
        StringBuilder out = new StringBuilder();

        // 1. calls to interesting imports, attributed to calling function
        Map<String, List<String>> callers = new TreeMap<>();
        Map<Address, Integer> svcCount = new TreeMap<>();
        List<String> callLines = new ArrayList<>();
        InstructionIterator ii = currentProgram.getListing().getInstructions(true);
        while (ii.hasNext() && !monitor.isCancelled()) {
            Instruction ins = ii.next();
            Function f = getFunctionContaining(ins.getAddress());
            if (ins.getMnemonicString().equalsIgnoreCase("svc")) {
                if (f != null) svcCount.merge(f.getEntryPoint(), 1, Integer::sum);
            }
            if (ins.getFlowType().isCall()) {
                Address[] flows = ins.getFlows();
                String tgt = null;
                if (flows != null && flows.length > 0) {
                    Function tf = getFunctionAt(flows[0]);
                    Symbol s = getSymbolAt(flows[0]);
                    tgt = tf != null ? tf.getName() : (s != null ? s.getName() : "sub_" + flows[0]);
                } else {
                    // indirect call: try scalar operand
                    if (ins.getNumOperands() > 0 && ins.getOpObjects(0).length > 0) {
                        Object o = ins.getOpObjects(0)[0];
                        tgt = "IND:" + o.toString();
                    }
                }
                if (interesting(tgt)) {
                    String fn = f != null ? f.getName() + "@" + f.getEntryPoint() : "?";
                    callers.computeIfAbsent(tgt, k -> new ArrayList<>()).add(fn + " from " + ins.getAddress());
                    callLines.add(String.format("%-12s %-40s -> %s  [in %s]", ins.getAddress(), ins, tgt, fn));
                }
            }
        }
        out.append("CALL LINES (").append(callLines.size()).append("):\n");
        for (String l : callLines) out.append("  ").append(l).append("\n");

        out.append("\nCALL TARGET SUMMARY:\n");
        for (Map.Entry<String, List<String>> e : callers.entrySet()) {
            out.append("  ").append(e.getKey()).append(" (").append(e.getValue().size()).append(")\n");
            for (String c : e.getValue()) out.append("      ").append(c).append("\n");
        }

        out.append("\nSVC BY FUNCTION (total=").append(svcCount.values().stream().mapToInt(Integer::intValue).sum()).append("):\n");
        List<Map.Entry<Address, Integer>> sc = new ArrayList<>(svcCount.entrySet());
        sc.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        for (Map.Entry<Address, Integer> e : sc) {
            Function f = getFunctionAt(e.getKey());
            out.append(String.format("  %-12s %-28s svc=%d\n", e.getKey(), f != null ? f.getName() : "?", e.getValue()));
        }

        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);

        // 2. decompile exported / interesting entry points by Ghidra address
        long[] targets = {
            0x1fb49, 0x1ffb0, 0x2027a, 0x85f61, 0x85f81, 0x862bd, 0x8add1, 0x8bc35, 0x8ca99,
            0xb0733, 0xb09bf, 0x138ec0, 0x10000, 0x100000
        };
        PrintWriter w = new PrintWriter(new File(outDir, "anort_deep_decomp.txt"), "UTF-8");
        try {
            w.println("anort_deep_decomp " + currentProgram.getName());
            List<Address> ordered = new ArrayList<>(svcCount.keySet());
            // also add top svc funcs
            List<Address> extra = new ArrayList<>();
            for (int i = 0; i < Math.min(8, sc.size()); i++) extra.add(sc.get(i).getKey());
            for (long t : targets) {
                Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(t);
                Function f = getFunctionContaining(a);
                if (f != null && !ordered.contains(f.getEntryPoint())) ordered.add(f.getEntryPoint());
            }
            for (Address a : extra) if (!ordered.contains(a)) ordered.add(a);
            // limit
            int shown = 0;
            for (Address a : ordered) {
                if (shown >= 22) break;
                Function f = getFunctionAt(a);
                if (f == null) continue;
                shown++;
                w.println("\n==============================================================================");
                w.println("FUNCTION " + f.getEntryPoint() + "  " + f.getName() + "  (rva 0x" + Long.toHexString(f.getEntryPoint().getOffset() - 0x10000) + ")");
                w.println("==============================================================================");
                DecompileResults res = dec.decompileFunction(f, 90, monitor);
                String c = (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null)
                        ? res.getDecompiledFunction().getC() : "  (decompiler failed)\n";
                w.println(c);
            }
            w.println("\n// TARGET LIST:");
            for (long t : targets) w.println("// " + Long.toHexString(t));
        } finally {
            w.close();
        }
        dec.dispose();

        PrintWriter ow = new PrintWriter(new File(outDir, "anort_deep.txt"), "UTF-8");
        try { ow.print(out.toString()); } finally { ow.close(); }
        println("anort_deep written");
    }
}
