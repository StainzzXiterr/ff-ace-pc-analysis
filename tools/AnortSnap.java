// Ghidra headless post-script: exports, SVC sites, string xrefs, decompiles for libanort.so
//   analyzeHeadless <projdir> <proj> -process libanort.so -postScript AnortSnap.java <outdir>

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class AnortSnap extends GhidraScript {

    private static final String[] KEYWORDS = {
        "ptrace", "kill", "getpid", "checksum", "crc", "md5", "sha", "fopen", "open",
        "mmap", "maps", "status", "TracerPid", "su", "magisk", "frida", "xposed", "qemu",
        "goldfish", "emulator", "ro.kernel", "ro.build", "debugger", "signature",
        "cert", "apk", "dex", "oat", "hook", "ELF", "APK Sig", "libanogs", "libanort",
        "anogs", "anort", "sdk", "report", "tss", "jni", "JNI", "init", "array",
        "g_acf", "g_aco", "telemetry", "antidebug", "root", "selinux", "seccomp",
        "xign", "tp", "tsssdk", "Tencent", "Garena", "FreeFire", "freefire", "com.dts",
        "detect", "scan", "trace", "inject", "load", "vmap", "inode", "fd", "linker",
    };

    private boolean hit(String s) {
        String l = s.toLowerCase();
        for (String k : KEYWORDS) if (l.contains(k.toLowerCase())) return true;
        return false;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = (args != null && args.length > 0) ? args[0] : ".";

        StringBuilder out = new StringBuilder();
        out.append("==============================================================================\n");
        out.append("anort_snap   ").append(currentProgram.getName()).append("\n");
        out.append("==============================================================================\n");

        // exports / function symbols
        out.append("\nFUNCTION SYMBOLS:\n");
        SymbolTable st = currentProgram.getSymbolTable();
        SymbolIterator si = st.getSymbolIterator(true);
        List<String> syms = new ArrayList<>();
        while (si.hasNext() && !monitor.isCancelled()) {
            Symbol s = si.next();
            if (s.getSymbolType() == ghidra.program.model.symbol.SymbolType.FUNCTION) {
                syms.add(String.format("  %-12s %s", s.getAddress().toString(), s.getName()));
            }
        }
        syms.sort(String::compareTo);
        for (String x : syms) out.append(x).append("\n");
        out.append("  total function symbols: ").append(syms.size()).append("\n");

        // SVC sites from analyzed instruction stream
        out.append("\nSVC SITES:\n");
        List<String> svcs = new ArrayList<>();
        InstructionIterator ii = currentProgram.getListing().getInstructions(true);
        while (ii.hasNext() && !monitor.isCancelled()) {
            Instruction ins = ii.next();
            if (ins.getMnemonicString().equalsIgnoreCase("svc")) {
                svcs.add(String.format("  %-12s %-8s %s", ins.getAddress().toString(), ins.getMnemonicString(), ins.getOpObjects(0).length > 0 ? ins.getOpObjects(0)[0] : ""));
            }
        }
        for (String x : svcs) out.append(x).append("\n");
        out.append("  total svc instructions: ").append(svcs.size()).append("\n");

        // string references
        out.append("\nSTRINGS HIT:\n");
        List<Address> hitAddrs = new ArrayList<>();
        List<String> hitText = new ArrayList<>();
        DataIterator it = currentProgram.getListing().getDefinedData(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Data d = it.next();
            Object v = d.getValue();
            if (v == null) continue;
            if (!(v instanceof String)) continue;
            String s = (String) v;
            if (s.length() < 4) continue;
            if (!hit(s)) continue;
            hitAddrs.add(d.getAddress());
            hitText.add(s);
            out.append(String.format("  %-12s \"%s\"\n", d.getAddress().toString(), clip(s, 160)));
        }
        out.append("  strings hit: ").append(hitAddrs.size()).append("\n");

        Map<Address, Set<String>> funcs = new LinkedHashMap<>();
        for (int i = 0; i < hitAddrs.size(); i++) {
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(hitAddrs.get(i));
            while (refs.hasNext()) {
                Reference r = refs.next();
                Function f = getFunctionContaining(r.getFromAddress());
                if (f == null) continue;
                Address e = f.getEntryPoint();
                Set<String> why = funcs.get(e);
                if (why == null) { why = new TreeSet<>(); funcs.put(e, why); }
                why.add(clip(hitText.get(i), 60) + " @ " + r.getFromAddress());
            }
        }
        out.append("\nFUNCTIONS CONSUMING STRINGS: ").append(funcs.size()).append("\n");

        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);

        int maxFuncs = 45;
        int shown = 0;
        PrintWriter w = new PrintWriter(new File(outDir, "anort_decomp.txt"), "UTF-8");
        try {
            w.println("anort_decomp " + currentProgram.getName());
            w.println("functions consuming strings: " + funcs.size());
            for (Map.Entry<Address, Set<String>> e : funcs.entrySet()) {
                Function f = getFunctionAt(e.getKey());
                if (f == null) continue;
                if (shown >= maxFuncs) break;
                if (monitor.isCancelled()) break;
                shown++;
                StringBuilder hdr = new StringBuilder();
                hdr.append("------------------------------------------------------------------------------\n");
                hdr.append("FUNCTION ").append(f.getEntryPoint().toString()).append("  ").append(f.getName()).append("\n");
                hdr.append("  reasons: ");
                int j = 0;
                for (String x : e.getValue()) { if (j++ > 0) hdr.append("; "); hdr.append(x); }
                hdr.append("\n\n");
                w.print(hdr.toString());
                out.append(hdr.toString());
                DecompileResults res = dec.decompileFunction(f, 90, monitor);
                String c = (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null)
                        ? res.getDecompiledFunction().getC()
                        : "  (decompiler failed for this function)\n";
                w.println(c);
                if (shown <= 12) out.append(c).append("\n");
            }
        } finally {
            w.close();
        }
        dec.dispose();

        PrintWriter ow = new PrintWriter(new File(outDir, "anort_snap.txt"), "UTF-8");
        try { ow.print(out.toString()); } finally { ow.close(); }
        println("written snap to " + outDir);
    }

    private static String clip(String s, int n) {
        String t = s.replace("\r", "\\r").replace("\n", "\\n");
        return t.length() <= n ? t : t.substring(0, n) + "...";
    }
}
