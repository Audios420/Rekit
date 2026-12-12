// Decompiles functions for rekit. rekit writes this file into its cache and runs it
// through Ghidra's analyzeHeadless; it is not meant to be run by hand.
//
// Arguments: <request.tsv> <response.json>
//
// Request lines (tab-separated, written by rekit):
//   base    <hex>                 rekit's image base
//   probe   <hex addr> <hex bytes> known bytes at an address, to find the address offset
//   timeout <seconds>             per-function decompile timeout
//   limit   <n>                   max functions for "all"
//   all                           decompile every function Ghidra knows
//   func    <hex addr> <name|->   a function to decompile (and its rekit name)
//   name    <hex addr> <name>     a name to apply without decompiling
//
// All addresses in the request and response are in rekit's address space.
//@category rekit
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class RekitDecompile extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("RekitDecompile: expected <request> <response>");
            return;
        }
        long base = 0;
        long probeAddr = -1;
        byte[] probeBytes = null;
        int timeout = 60;
        int limit = 100000;
        boolean all = false;
        List<Long> targets = new ArrayList<>();
        Map<Long, String> names = new LinkedHashMap<>();

        for (String line : Files.readAllLines(Paths.get(args[0]), StandardCharsets.UTF_8)) {
            String[] p = line.split("\t", 3);
            switch (p[0]) {
                case "base":
                    base = parseHex(p[1]);
                    break;
                case "probe":
                    probeAddr = parseHex(p[1]);
                    probeBytes = parseBytes(p[2]);
                    break;
                case "timeout":
                    timeout = Integer.parseInt(p[1]);
                    break;
                case "limit":
                    limit = Integer.parseInt(p[1]);
                    break;
                case "all":
                    all = true;
                    break;
                case "func":
                    targets.add(parseHex(p[1]));
                    if (p.length > 2 && !p[2].equals("-")) {
                        names.put(parseHex(p[1]), p[2]);
                    }
                    break;
                case "name":
                    names.put(parseHex(p[1]), p[2]);
                    break;
                default:
                    break;
            }
        }

        long delta = findDelta(base, probeAddr, probeBytes);

        // Apply rekit's names (its own discoveries and the user's renames).
        for (Map.Entry<Long, String> e : names.entrySet()) {
            Address a = toAddr(e.getKey() + delta);
            Function f = getFunctionAt(a);
            if (f == null) {
                f = createFunction(a, null);
            }
            if (f != null) {
                try {
                    f.setName(e.getValue(), SourceType.USER_DEFINED);
                } catch (Exception ex) {
                    // duplicate or invalid name: keep Ghidra's
                }
            }
        }

        List<Function> work = new ArrayList<>();
        java.util.Set<Long> seen = new java.util.HashSet<>();
        if (all) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (!f.isExternal() && seen.add(f.getEntryPoint().getOffset())) {
                    work.add(f);
                }
                if (work.size() >= limit) {
                    break;
                }
            }
        }
        StringBuilder out = new StringBuilder();
        out.append("{\n  \"delta\": \"0x").append(Long.toHexString(delta)).append("\",\n");
        out.append("  \"program_base\": \"0x").append(Long.toHexString(currentProgram.getImageBase().getOffset())).append("\",\n");
        out.append("  \"functions\": [");
        boolean first = true;

        DecompInterface ifc = new DecompInterface();
        try {
            if (!ifc.openProgram(currentProgram)) {
                throw new RuntimeException("decompiler failed to start: " + ifc.getLastMessage());
            }
            // Requested addresses that Ghidra has no function for are reported as errors.
            for (Long t : targets) {
                Address a = toAddr(t + delta);
                Function f = getFunctionAt(a);
                if (f == null) {
                    f = getFunctionContaining(a);
                }
                if (f == null) {
                    f = createFunction(a, null);
                }
                if (f == null) {
                    first = entry(out, first, t, null, null, "no function at this address");
                } else if (seen.add(f.getEntryPoint().getOffset())) {
                    work.add(f);
                }
            }
            for (Function f : work) {
                if (monitor.isCancelled()) {
                    break;
                }
                long rekitAddr = f.getEntryPoint().getOffset() - delta;
                DecompileResults res = ifc.decompileFunction(f, timeout, monitor);
                if (res != null && res.decompileCompleted()) {
                    first = entry(out, first, rekitAddr, f.getName(), res.getDecompiledFunction().getC(), null);
                } else {
                    String err = res == null ? "no result" : res.getErrorMessage();
                    first = entry(out, first, rekitAddr, f.getName(), null, err == null || err.isEmpty() ? "decompile failed" : err);
                }
            }
        } finally {
            ifc.dispose();
        }
        out.append("\n  ]\n}\n");
        Files.write(Paths.get(args[1]), out.toString().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Ghidra may load the program at a different base than rekit uses (e.g.
     * 0x100000 for PIE ELF files). Try the likely offsets and keep the one where
     * the probe bytes match.
     */
    private long findDelta(long base, long probeAddr, byte[] want) {
        long ghidraBase = currentProgram.getImageBase().getOffset();
        long[] candidates = {0, ghidraBase - base, ghidraBase};
        if (probeAddr < 0 || want == null || want.length == 0) {
            return candidates[1];
        }
        for (long d : candidates) {
            try {
                byte[] got = getBytes(toAddr(probeAddr + d), want.length);
                if (java.util.Arrays.equals(got, want)) {
                    return d;
                }
            } catch (Exception e) {
                // address not mapped with this offset
            }
        }
        printerr("RekitDecompile: probe bytes did not match; assuming offset 0x" + Long.toHexString(candidates[1]));
        return candidates[1];
    }

    private static boolean entry(StringBuilder out, boolean first, long addr, String name, String c, String error) {
        out.append(first ? "\n" : ",\n");
        out.append("    {\"addr\": \"0x").append(Long.toHexString(addr)).append("\"");
        out.append(", \"name\": ").append(json(name));
        out.append(", \"c\": ").append(json(c));
        out.append(", \"error\": ").append(json(error)).append("}");
        return false;
    }

    static String json(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (ch < 0x20) {
                        b.append(String.format("\\u%04x", (int) ch));
                    } else {
                        b.append(ch);
                    }
            }
        }
        return b.append('"').toString();
    }

    static long parseHex(String s) {
        String t = s.trim();
        if (t.startsWith("0x") || t.startsWith("0X")) {
            t = t.substring(2);
        }
        return Long.parseUnsignedLong(t, 16);
    }

    static byte[] parseBytes(String hex) {
        String h = hex.trim();
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }
}
