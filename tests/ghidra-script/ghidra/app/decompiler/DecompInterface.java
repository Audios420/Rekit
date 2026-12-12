package ghidra.app.decompiler;
import ghidra.program.model.listing.*; import ghidra.util.task.TaskMonitor;
public class DecompInterface { public static java.util.function.Function<Function,DecompileResults> impl;
  public boolean openProgram(Program p){return true;} public String getLastMessage(){return "";}
  public DecompileResults decompileFunction(Function f, int timeoutSecs, TaskMonitor m){return impl.apply(f);} public void dispose(){} }
