package ghidra.app.script;
import ghidra.program.model.address.Address; import ghidra.program.model.listing.*; import ghidra.util.task.TaskMonitor;
public abstract class GhidraScript {
  protected Program currentProgram; protected TaskMonitor monitor = () -> false; public String[] scriptArgs;
  public java.util.Map<Long, Function> funcs = new java.util.TreeMap<>(); public java.util.Map<Long, Byte> mem = new java.util.HashMap<>();
  public java.util.function.LongFunction<Function> creator;
  protected abstract void run() throws Exception;
  public void setProgram(Program p){currentProgram=p;}
  public String[] getScriptArgs(){return scriptArgs;} public void printerr(String s){System.err.println("printerr: "+s);}
  public Address toAddr(long o){return new Address(o);}
  public Function getFunctionAt(Address a){return funcs.get(a.getOffset());}
  public Function getFunctionContaining(Address a){ java.util.Map.Entry<Long,Function> e=((java.util.TreeMap<Long,Function>)funcs).floorEntry(a.getOffset()); return (e!=null && a.getOffset()-e.getKey()<0x40)?e.getValue():null; }
  public Function createFunction(Address a, String name){ Function f=creator.apply(a.getOffset()); if(f!=null) funcs.put(a.getOffset(), f); return f; }
  public byte[] getBytes(Address a, int n) throws Exception { byte[] b=new byte[n]; for(int i=0;i<n;i++){Byte v=mem.get(a.getOffset()+i); if(v==null) throw new Exception("unmapped"); b[i]=v;} return b; }
}
