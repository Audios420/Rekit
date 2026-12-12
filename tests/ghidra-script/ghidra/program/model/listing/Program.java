package ghidra.program.model.listing; import ghidra.program.model.address.Address;
public interface Program { Address getImageBase(); FunctionManager getFunctionManager(); }
