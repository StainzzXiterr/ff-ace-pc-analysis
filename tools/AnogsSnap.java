// Ghidra headless post-script: libanogs statistics + targeted decompilation
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class AnogsSnap extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = (args != null && args.length > 0) ? args[0] : ".";
        StringBuilder out = new StringBuilder();

        out.append("PROGRAM ").append(currentProgram.getName()).append("\n");
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            out.append(String.format("BLOCK %-12s start=%s end=%s size=0x%x %s %s\n",
                    b.getName(), b.getStart(), b.getEnd(), b.getSize(),
                    b.isExecute() ? "X" : "-", b.isWrite() ? "W" : "-"));
        }

        out.append("\nEXPORT SYMBOLS:\n");
        SymbolIterator si = currentProgram.getSymbolTable().getAllSymbols(true);
        List<String> syms = new ArrayList<>();
        while (si.hasNext()) {
            Symbol s = si.next();
            if (s.isExternal() || !s.isGlobal()) continue;
            String n = s.getName();
            if (n.startsWith("AnoSDK") || n.equals("JNI_OnLoad") || n.startsWith("FUN_") && false) {
                syms.add(String.format("  %-28s %s", n, s.getAddress()));
            }
        }
        syms.sort(String::compareTo);
        for (String l : syms) out.append(l).append("\n");

        // SVC count
        Map<Address, Integer> svcByFunc = new TreeMap<>();
        int svcTotal = 0;
        Map<String, Integer> callTargets = new TreeMap<>();
        Map<String, List<String>> callLines = new TreeMap<>();
        InstructionIterator ii = currentProgram.getListing().getInstructions(true);
        while (ii.hasNext() && !monitor.isCancelled()) {
            Instruction ins = ii.next();
            Function f = getFunctionContaining(ins.getAddress());
            if (ins.getMnemonicString().equalsIgnoreCase("svc")) {
                svcTotal++;
                if (f != null) svcByFunc.merge(f.getEntryPoint(), 1, Integer::sum);
                if (callLines.size() >= 0) {
                    String fn = f != null ? f.getName() + "@" + f.getEntryPoint() : "?";
                    callLines.computeIfAbsent("SVC", k -> new ArrayList<>())
                            .add(String.format("%-10s %-28s svc  [in %s]", ins.getAddress(), ins, fn));
                }
            }
            if (ins.getFlowType().isCall()) {
                Address[] flows = ins.getFlows();
                String tgt = null;
                if (flows != null && flows.length > 0) {
                    Function tf = getFunctionAt(flows[0]);
                    Symbol s = getSymbolAt(flows[0]);
                    tgt = tf != null ? tf.getName() : (s != null ? s.getName() : flows[0].toString());
                } else {
                    String str = ins.toString();
                    if (str.contains("r12") || str.contains("blx")) tgt = "INDIRECT:" + str;
                }
                if (tgt != null && interesting(tgt)) {
                    String fn = f != null ? f.getName() + "@" + f.getEntryPoint() : "?";
                    callTargets.merge(tgt, 1, Integer::sum);
                    callLines.computeIfAbsent(tgt, k -> new ArrayList<>())
                            .add(String.format("%-10s %-36s -> %-30s [in %s]", ins.getAddress(), ins, tgt, fn));
                }
            }
        }
        out.append(String.format("\nSVC TOTAL: %d\n", svcTotal));
        for (Map.Entry<Address, Integer> e : svcByFunc.entrySet()) {
            Function f = getFunctionAt(e.getKey());
            out.append(String.format("  svc %-10s %-24s n=%d\n", e.getKey(), f != null ? f.getName() : "?", e.getValue()));
        }
        out.append("\nCALL TARGETS:\n");
        for (Map.Entry<String, Integer> e : callTargets.entrySet()) {
            out.append("  ").append(e.getKey()).append(" x").append(e.getValue()).append("\n");
        }
        out.append("\nCALL LINES:\n");
        for (Map.Entry<String, List<String>> e : callLines.entrySet()) {
            if (e.getKey().equals("SVC")) continue;
            for (String l : e.getValue()) out.append("  ").append(l).append("\n");
        }
        int svcLines = callLines.getOrDefault("SVC", new ArrayList<>()).size();
        out.append("\nSVC LINES (first 30 of ").append(svcLines).append("):\n");
        List<String> sl = callLines.getOrDefault("SVC", new ArrayList<>());
        for (int i = 0; i < Math.min(30, sl.size()); i++) out.append("  ").append(sl.get(i)).append("\n");

        // indirect call sites to reported VM / dispatcher etc - count calls between functions
        Map<String, Integer> inEdges = new TreeMap<>();
        Map<Address, Integer> callCountPerTarget = new TreeMap<>();
        Map<Address, Integer> callCountPerCaller = new TreeMap<>();
        // top callers by number of call instructions
        // (second pass)
        ii = currentProgram.getListing().getInstructions(true);
        while (ii.hasNext() && !monitor.isCancelled()) {
            Instruction ins = ii.next();
            if (!ins.getFlowType().isCall()) continue;
            Function f = getFunctionContaining(ins.getAddress());
            if (f != null) callCountPerCaller.merge(f.getEntryPoint(), 1, Integer::sum);
            Address[] flows = ins.getFlows();
            if (flows != null && flows.length > 0) {
                Function tf = getFunctionContaining(flows[0]);
                if (tf != null) callCountPerTarget.merge(tf.getEntryPoint(), 1, Integer::sum);
            }
        }
        out.append("\nTOP CALL TARGETS (by inbound call instructions):\n");
        List<Map.Entry<Address, Integer>> tgtList = new ArrayList<>(callCountPerTarget.entrySet());
        tgtList.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        for (int i = 0; i < Math.min(25, tgtList.size()); i++) {
            Map.Entry<Address, Integer> e = tgtList.get(i);
            Function f = getFunctionAt(e.getKey());
            out.append(String.format("  %-10s %-24s calls=%d\n", e.getKey(), f != null ? f.getName() : "?", e.getValue()));
        }

        PrintWriter w = new PrintWriter(new File(outDir, "anogs_snap.txt"), "UTF-8");
        try { w.print(out.toString()); } finally { w.close(); }

        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        PrintWriter dw = new PrintWriter(new File(outDir, "anogs_exports_decomp.txt"), "UTF-8");
        try {
            // Ghidra addresses: dynsym RVA + 0x10000
            long[] gaddrs = {
                0x10000 + 0xe6e04, 0x10000 + 0xe70b8, 0x10000 + 0xe78ac, 0x10000 + 0xe7bd8,
                0x10000 + 0xe833c, 0x10000 + 0xe85f4, 0x10000 + 0xe8b4a, 0x10000 + 0xe9420,
                0x10000 + 0xe9c42, 0x10000 + 0xe9f5e, 0x10000 + 0xea944, 0x10000 + 0xeb11e,
                0x10000 + 0xeb844, 0x10000 + 0xeb88a, 0x10000 + 0xeb8d0, 0x10000 + 0xebfe4,
                0x10000 + 0xec282, 0x10000 + 0xec996, 0x10000 + 0xecc40, 0x10000 + 0xecf4c,
                0x10000 + 0xeee94,
                0x10000 + 0x0dbc9c, 0x10000 + 0x0dd960, 0x10000 + 0x0dd960, 0x10000 + 0x0e0d0c,
                0x10000 + 0x36570c, 0x10000 + 0x231b44, 0x10000 + 0x23267c, 0x10000 + 0x24b8fc,
                0x10000 + 0x17a590, 0x10000 + 0x2e7df0, 0x10000 + 0x34ee46, 0x10000 + 0x35cf60,
                0x10000 + 0x30f820, 0x10000 + 0x378e6c, 0x10000 + 0x1561f8, 0x10000 + 0x19fcac
            };
            dw.println("anogs_exports_decomp " + currentProgram.getName());
            java.util.LinkedHashSet<Address> seen = new java.util.LinkedHashSet<>();
            List<Address> order = new ArrayList<>();
            for (long ga : gaddrs) {
                Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(ga);
                Function f = getFunctionContaining(a);
                if (f == null) {
                    dw.println("\n// NO FUNCTION at Ghidra " + String.format("%x", ga) + " (RVA " + String.format("%x", ga - 0x10000) + ")");
                    continue;
                }
                if (seen.add(f.getEntryPoint())) order.add(f.getEntryPoint());
            }
            for (Address a : order) {
                Function f = getFunctionAt(a);
                if (f == null) continue;
                dw.println("\n==============================================================================");
                dw.printf("FUNCTION G=%s RVA=%s %s%n", f.getEntryPoint(),
                        String.format("0x%x", f.getEntryPoint().getOffset() - 0x10000), f.getName());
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
        println("anogs_snap written");
    }

    private static boolean interesting(String n) {
        String s = n.toLowerCase();
        String[] keys = {"kill", "ptrace", "getpid", "gettid", "prctl", "fopen", "open", "read", "write",
                "mmap", "mprotect", "dlopen", "dlsym", "dladdr", "syscall", "socket", "connect",
                "fork", "exec", "memcmp", "strcmp", "strstr", "__system_property", "cacheflush", "abort", "exit"};
        for (String k : keys) if (s.contains(k)) return true;
        return false;
    }
}
