package ghidra.program.model.address;
public class Address { final long o; public Address(long o){this.o=o;} public long getOffset(){return o;}
  public boolean equals(Object x){return x instanceof Address && ((Address)x).o==o;} public int hashCode(){return Long.hashCode(o);} }
