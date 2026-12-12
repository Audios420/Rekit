package ghidra.program.model.listing;
import ghidra.program.model.address.Address; import ghidra.program.model.symbol.SourceType;
public interface Function { Address getEntryPoint(); String getName(); boolean isExternal();
  void setName(String name, SourceType source) throws Exception; }
