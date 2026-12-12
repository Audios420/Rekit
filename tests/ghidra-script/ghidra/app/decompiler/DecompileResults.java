package ghidra.app.decompiler;
public class DecompileResults { final String c, err; public DecompileResults(String c, String err){this.c=c;this.err=err;}
  public boolean decompileCompleted(){return c!=null;} public DecompiledFunction getDecompiledFunction(){return new DecompiledFunction(c);} public String getErrorMessage(){return err;} }
