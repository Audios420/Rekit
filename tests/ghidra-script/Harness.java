import ghidra.program.model.address.Address; import ghidra.program.model.listing.*; import ghidra.program.model.symbol.SourceType; import ghidra.app.decompiler.*;
import java.util.*;
public class Harness {
  static class F implements Function { Address a; String n; boolean ext; F(long a,String n){this.a=new Address(a);this.n=n;}
    public Address getEntryPoint(){return a;} public String getName(){return n;} public boolean isExternal(){return ext;}
    public void setName(String name, SourceType s) throws Exception { if(name.equals("dup")) throw new Exception("duplicate"); n=name; } }
  public static void main(String[] args) throws Exception {
    RekitDecompile s = new RekitDecompile();
    long gbase = 0x100000; // Ghidra's PIE base; rekit uses 0
    s.funcs.put(gbase+0x1149, new F(gbase+0x1149, "FUN_00101149"));
    s.funcs.put(gbase+0x1168, new F(gbase+0x1168, "main"));
    F ext = new F(0x200000, "printf"); ext.ext = true; s.funcs.put(0x200000L, ext);
    byte[] entry = {(byte)0xf3,0x0f,0x1e,(byte)0xfa}; for(int i=0;i<4;i++) s.mem.put(gbase+0x1060+i, entry[i]);
    s.creator = o -> o == gbase+0x1190 ? new F(o, "FUN_new") : null;
    DecompInterface.impl = f -> f.getName().equals("main") ? new DecompileResults(null, "timeout") :
        new DecompileResults("void "+f.getName()+"(int p) {\n\tif (p) { puts(\"a \\\"quote\\\"\\tand tab\"); }\n}\n", null);
    s.setProgram(new Program(){ public Address getImageBase(){return new Address(gbase);}
      public FunctionManager getFunctionManager(){ return fwd -> new ArrayList<>(s.funcs.values()); } });
    s.scriptArgs = args; s.run();
  }
}
