// rekit_decomp: rekit's built-in decompiler engine.
//
// Ghidra's C++ decompiler (Apache 2.0, ../ghidra/) driven without Java or a
// Ghidra install. rekit already knows the file's sections, functions, imports
// and names; it writes them to a small request file, and this program
// decompiles the requested functions with Ghidra's own analysis and C printer.
//
//   rekit_decomp <specs-root> <request-file>
//
// <specs-root> holds Ghidra/Processors/x86/data/languages (x86.ldefs, *.sla ...).
// Request lines (addresses hex, names without spaces):
//   file <path>                                   the program
//   target x86:LE:64:default:windows              Ghidra language + compiler id
//   seg <vaddr> <vsize> <fileoff> <filesize> <ro> a mapped section (ro 1 = read-only)
//   func <addr> <name>                            a known function
//   import <slot> <name>                          an import's pointer slot (IAT/GOT)
//   data <addr> <size> <name>                     a named global
//   string <addr> <bytes> <name>                  a string in the data (char array)
//   type <C typedef>                              a type the prototypes use (typedef ...;)
//   struct <name> <size> <off>:<type>:<field>...  a structure with fields at fixed offsets
//                                                 (<type> may use '~' for spaces: char~*)
//   proto <addr> <C declaration>                  the prototype of the function at addr
//   importproto <slot> <C declaration>            the prototype of the import called through slot
//   noreturn <addr> / noreturnimport <slot>       a function / import that never returns
//   decompile <addr>                              decompile this function
//   patch <addr> <value>                          a 16-bit word the loader writes there
//                                                 (DOS relocations, NE fixups)
//   model <addr> <name>                           the calling convention of the function at addr
//                                                 (16-bit: __stdcall16far for code reached by far calls)
//   track <start> <end> <reg> <value>             a register that holds a known value in
//                                                 this address range (16-bit: CS, DS)
// Output on stdout, per function:
//   @@BEGIN <addr>\n<C code>\n@@END     or     @@ERROR <addr> <message>
// then one line per global the C refers to (named or found while decompiling):
//   @@GLOBAL <addr> <size> <name>|<type>|<array suffix>
// and, on stderr, a @@WARN line for each type/proto/struct line that didn't parse.
//
// Imports: each import slot gets a made-up address past the end of the program
// (the "external" area, as Ghidra itself does), the slot reads as a pointer to
// it, and a function with the import's name and prototype sits there. Calls
// through the slot then print as direct calls with typed arguments.

#include "libdecomp.hh"
#include "loadimage.hh"
#include "sleigh_arch.hh"
#include "grammar.hh"

#include <fstream>
#include <iostream>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <map>
#include <set>

using namespace ghidra;
using std::cout;
using std::cerr;
using std::ws;
using std::istreambuf_iterator;
using std::make_pair;

struct Seg {
  uintb vaddr, vsize, fileoff, filesize;
  bool ro;
};

// The program's bytes, laid out at their virtual addresses like the loader does.
struct Slot {
  uintb addr, fake;
};

class SegImage : public LoadImage {
  vector<uint1> file;
  vector<Seg> segs;
  vector<Slot> slots;
  map<uintb, uint1> patches;  // bytes the loader changes (relocations)
  int4 ptrsize;
  uintb extLo, extHi;  // the made-up area holding the imports
  AddrSpace *space;
public:
  SegImage(const string &path, const vector<Seg> &s) : LoadImage(path), segs(s), ptrsize(8), extLo(0), extHi(0), space((AddrSpace *)0) {
    ifstream in(path.c_str(), ios::binary);
    if (!in) throw LowlevelError("cannot open " + path);
    file.assign(istreambuf_iterator<char>(in), istreambuf_iterator<char>());
  }
  void attach(AddrSpace *s) { space = s; }
  // The first address past every section: the import area starts after it.
  uintb end(void) const {
    uintb e = 0;
    for (size_t i = 0; i < segs.size(); ++i)
      if (segs[i].vaddr + segs[i].vsize > e) e = segs[i].vaddr + segs[i].vsize;
    return e;
  }
  void setSlots(const vector<Slot> &s, int4 psize, uintb lo, uintb hi) { slots = s; ptrsize = psize; extLo = lo; extHi = hi; }
  void patchWord(uintb addr, uintb value) { patches[addr] = (uint1)value; patches[addr + 1] = (uint1)(value >> 8); }
  virtual void loadFill(uint1 *ptr, int4 size, const Address &addr) {
    uintb start = addr.getOffset();
    memset(ptr, 0, size);
    bool any = false;
    for (size_t i = 0; i < segs.size(); ++i) {
      const Seg &s = segs[i];
      uintb lo = start > s.vaddr ? start : s.vaddr;
      uintb hi1 = start + size, hi2 = s.vaddr + s.vsize;
      uintb hi = hi1 < hi2 ? hi1 : hi2;
      if (lo >= hi) continue;
      any = true;
      for (uintb a = lo; a < hi; ++a) {
        uintb rel = a - s.vaddr;
        if (rel < s.filesize && s.fileoff + rel < file.size())
          ptr[a - start] = file[s.fileoff + rel];
      }
    }
    // Relocated words read as the loader leaves them.
    if (any) {
      map<uintb, uint1>::const_iterator it = patches.lower_bound(start);
      for (; it != patches.end() && it->first < start + size; ++it) ptr[it->first - start] = it->second;
    }
    // Import slots read as pointers to their made-up addresses.
    for (size_t i = 0; i < slots.size(); ++i) {
      for (int4 b = 0; b < ptrsize; ++b) {
        uintb a = slots[i].addr + b;
        if (a >= start && a < start + size) {
          ptr[a - start] = (uint1)(slots[i].fake >> (8 * b));
          any = true;
        }
      }
    }
    // The import area: 'ret' instructions, should anything look inside an import.
    if (!any && start >= extLo && start < extHi) {
      memset(ptr, 0xc3, size);
      any = true;
    }
    if (!any) {
      ostringstream m;
      m << "no bytes at 0x" << hex << start;
      throw DataUnavailError(m.str());
    }
  }
  virtual void getReadonly(RangeList &list) const {
    for (size_t i = 0; i < segs.size(); ++i)
      if (segs[i].ro && segs[i].vsize > 0)
        list.insertRange(space, segs[i].vaddr, segs[i].vaddr + segs[i].vsize - 1);
    // Slots are read-only too (the loader fills them before the program runs),
    // so reads of them fold to the import's address.
    for (size_t i = 0; i < slots.size(); ++i)
      list.insertRange(space, slots[i].addr, slots[i].addr + ptrsize - 1);
  }
  virtual string getArchType(void) const { return "rekit"; }
  virtual void adjustVma(long adjust) {}
};

// The global scope: names data the code reaches but nobody named DAT_<addr>
// (PTR_<addr> for pointers), like Ghidra's Java side does, instead of the
// engine's own uRam00401000-style names.
class RekitScope : public ScopeInternal {
public:
  RekitScope(Architecture *g) : ScopeInternal(0, "", g) {}
  virtual string buildVariableName(const Address &addr, const Address &pc, Datatype *ct, int4 &index, uint4 flags) const {
    if ((flags & Varnode::persist) != 0 && (flags & Varnode::unaffected) == 0 &&
        addr.getSpace() == glb->getDefaultDataSpace()) {
      int4 sz = (ct == (Datatype *)0) ? 1 : ct->getSize();
      if (glb->translate->getRegisterName(addr.getSpace(), addr.getOffset(), sz).empty()) {
        ostringstream s;
        bool ptr = ct != (Datatype *)0 && ct->getMetatype() == TYPE_PTR;
        s << (ptr ? "PTR_" : "DAT_") << hex << setfill('0') << setw(8) << addr.getOffset();
        return s.str();
      }
    }
    return ScopeInternal::buildVariableName(addr, pc, ct, index, flags);
  }
};

class RekitArchitecture : public SleighArchitecture {
  SegImage *image;
  virtual Scope *buildDatabase(DocumentStorage &store) {
    symboltab = new Database(this, true);
    Scope *globscope = new RekitScope(this);
    symboltab->attachScope(globscope, (Scope *)0);
    return globscope;
  }
  virtual void buildLoader(DocumentStorage &store) {
    collectSpecFiles(*errorstream);
    loader = image;  // the Architecture owns and deletes it
  }
  virtual void resolveArchitecture(void) {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }
  // Ghidra's own type names (undefined4, uint, longlong...), as its Java side
  // sets them up, so the C reads like Ghidra's and fits rekit export's ghidra.h.
  virtual void buildCoreTypes(DocumentStorage &store) {
    types->setCoreType("void", 1, TYPE_VOID, false);
    types->setCoreType("bool", 1, TYPE_BOOL, false);
    types->setCoreType("byte", 1, TYPE_UINT, false);
    types->setCoreType("ushort", 2, TYPE_UINT, false);
    types->setCoreType("uint", 4, TYPE_UINT, false);
    types->setCoreType("ulonglong", 8, TYPE_UINT, false);
    types->setCoreType("sbyte", 1, TYPE_INT, false);
    types->setCoreType("short", 2, TYPE_INT, false);
    types->setCoreType("int", 4, TYPE_INT, false);
    types->setCoreType("longlong", 8, TYPE_INT, false);
    types->setCoreType("float", 4, TYPE_FLOAT, false);
    types->setCoreType("double", 8, TYPE_FLOAT, false);
    types->setCoreType("float10", 10, TYPE_FLOAT, false);
    types->setCoreType("float16", 16, TYPE_FLOAT, false);
    types->setCoreType("undefined", 1, TYPE_UNKNOWN, false);
    types->setCoreType("undefined2", 2, TYPE_UNKNOWN, false);
    types->setCoreType("undefined4", 4, TYPE_UNKNOWN, false);
    types->setCoreType("undefined8", 8, TYPE_UNKNOWN, false);
    types->setCoreType("code", 1, TYPE_CODE, false);
    types->setCoreType("char", 1, TYPE_INT, true);
    types->setCoreType("wchar16", 2, TYPE_INT, true);
    types->setCoreType("wchar32", 4, TYPE_INT, true);
    types->cacheCoreTypes();
  }
  virtual void postSpecFile(void) {
    Architecture::postSpecFile();
    image->attach(getDefaultCodeSpace());
  }
public:
  SegImage *getImage(void) { return image; }
  RekitArchitecture(SegImage *img, const string &target, ostream *err)
    : SleighArchitecture(img->getFileName(), target, err), image(img) {}
};

static uintb hexnum(const string &s) {
  uintb v = 0;
  istringstream in(s);
  in >> hex >> v;
  return v;
}

// "char~*" -> "char *": struct field types are written without spaces.
static string tildes(string s) {
  for (size_t i = 0; i < s.size(); ++i)
    if (s[i] == '~') s[i] = ' ';
  return s;
}

// Calling-convention words this target doesn't have (__stdcall on x64) are
// dropped, so one prototype list serves 32- and 64-bit programs.
static string fitModels(Architecture *arch, const string &decl) {
  static const char *words[] = { "__stdcall", "__cdecl", "__fastcall", "__thiscall", "__vectorcall", 0 };
  string out = decl;
  for (int i = 0; words[i] != 0; ++i) {
    if (arch->hasModel(words[i])) continue;
    string w = words[i];
    size_t pos;
    while ((pos = out.find(w)) != string::npos) out.erase(pos, w.size());
  }
  return out;
}

static bool parseProto(Architecture *arch, const string &decl, PrototypePieces &pieces, string &err) {
  try {
    istringstream in(fitModels(arch, decl));
    parse_protopieces(pieces, in, arch);
    return true;
  } catch (LowlevelError &e) { err = e.explain; }
  catch (ParseError &e) { err = e.explain; }
  return false;
}

// A data-type as C text: base name, and the array suffix that follows the variable name.
static void typeText(Datatype *ct, string &base, string &suffix) {
  if (ct->getMetatype() == TYPE_ARRAY) {
    TypeArray *at = (TypeArray *)ct;
    typeText(at->getBase(), base, suffix);
    ostringstream s;
    s << "[" << dec << at->numElements() << "]" << suffix;
    suffix = s.str();
    return;
  }
  if (ct->getMetatype() == TYPE_PTR) {
    string inner, isuf;
    typeText(((TypePointer *)ct)->getPtrTo(), inner, isuf);
    base = isuf.empty() ? inner + " *" : "void *";
    return;
  }
  base = ct->getDisplayName();
  if (base.empty()) base = ct->getName();
  if (base.empty()) {
    ostringstream s;
    s << "undefined" << ct->getSize();
    base = s.str();
  }
}

static string oneLine(string s) {
  for (size_t i = 0; i < s.size(); ++i)
    if (s[i] == '\n' || s[i] == '\r') s[i] = ' ';
  return s;
}

extern "C" int rekit_decomp_main(int argc, char **argv) {
  if (argc != 3) {
    cerr << "usage: rekit_decomp <specs-root> <request-file>" << endl;
    return 2;
  }
  string file, target;
  vector<Seg> segs;
  vector<pair<uintb, string> > funcs, imports;
  vector<pair<pair<uintb, int4>, string> > datas, strings;
  vector<uintb> todo;
  vector<string> typedecls, structdecls;
  vector<pair<uintb, string> > protos, importprotos;
  set<uintb> noreturnAt, noreturnSlot;
  vector<pair<uintb, uintb> > patchlist;
  vector<pair<uintb, string> > models;
  // Tracked registers: (start, end) -> (register, value)
  map<pair<uintb, uintb>, vector<pair<string, uintb> > > tracked;
  {
    ifstream req(argv[2]);
    if (!req) { cerr << "cannot read " << argv[2] << endl; return 2; }
    string line;
    while (getline(req, line)) {
      if (!line.empty() && line[line.size() - 1] == '\r') line.erase(line.size() - 1);
      istringstream in(line);
      string kw;
      in >> kw;
      if (kw == "file") { getline(in >> ws, file); }
      else if (kw == "target") getline(in >> ws, target);  // ids can hold spaces ("Protected Mode")
      else if (kw == "seg") {
        string a, b, c, d; int ro = 0;
        in >> a >> b >> c >> d >> ro;
        Seg s = { hexnum(a), hexnum(b), hexnum(c), hexnum(d), ro != 0 };
        segs.push_back(s);
      }
      else if (kw == "func" || kw == "import") {
        string a, n;
        in >> a >> n;
        (kw == "func" ? funcs : imports).push_back(make_pair(hexnum(a), n));
      }
      else if (kw == "data" || kw == "string") {
        string a, n; int4 sz = 0;
        in >> a >> sz >> n;
        (kw == "data" ? datas : strings).push_back(make_pair(make_pair(hexnum(a), sz), n));
      }
      else if (kw == "decompile") { string a; in >> a; todo.push_back(hexnum(a)); }
      else if (kw == "model") { string a, m; in >> a >> m; models.push_back(make_pair(hexnum(a), m)); }
      else if (kw == "patch") { string a, v; in >> a >> v; patchlist.push_back(make_pair(hexnum(a), hexnum(v))); }
      else if (kw == "track") {
        string a, b, reg, v;
        in >> a >> b >> reg >> v;
        tracked[make_pair(hexnum(a), hexnum(b))].push_back(make_pair(reg, hexnum(v)));
      }
      else if (kw == "noreturn" || kw == "noreturnimport") {
        string a;
        in >> a;
        (kw == "noreturn" ? noreturnAt : noreturnSlot).insert(hexnum(a));
      }
      else if (kw == "type") { string d; getline(in >> ws, d); typedecls.push_back(d); }
      else if (kw == "struct") { string d; getline(in >> ws, d); structdecls.push_back(d); }
      else if (kw == "proto" || kw == "importproto") {
        string a, d;
        in >> a;
        getline(in >> ws, d);
        (kw == "proto" ? protos : importprotos).push_back(make_pair(hexnum(a), d));
      }
    }
  }
  if (file.empty() || target.empty() || segs.empty()) {
    cerr << "request needs file, target and seg lines" << endl;
    return 2;
  }

  ostringstream log;  // the library's own warnings; shown only on failure
  RekitArchitecture *arch = (RekitArchitecture *)0;
  try {
    startDecompilerLibrary(argv[1]);
    arch = new RekitArchitecture(new SegImage(file, segs), target, &log);
    DocumentStorage store;
    arch->init(store);
  } catch (LowlevelError &e) {
    cerr << "engine could not start: " << e.explain << "\n" << log.str() << endl;
    return 1;
  } catch (DecoderError &e) {
    cerr << "engine could not read its specs: " << e.explain << endl;
    return 1;
  }

  AddrSpace *spc = arch->getDefaultCodeSpace();
  Scope *glb = arch->symboltab->getGlobalScope();
  for (size_t i = 0; i < patchlist.size(); ++i) arch->getImage()->patchWord(patchlist[i].first, patchlist[i].second);
  for (map<pair<uintb, uintb>, vector<pair<string, uintb> > >::const_iterator it = tracked.begin(); it != tracked.end(); ++it) {
    try {
      // createSet replaces the range's set, so the spec's defaults (DF = 0) go back in too.
      TrackedSet defaults = arch->context->getTrackedSet(Address(spc, it->first.first));
      TrackedSet &ts = arch->context->createSet(Address(spc, it->first.first), Address(spc, it->first.second));
      ts = defaults;
      for (size_t k = 0; k < it->second.size(); ++k) {
        TrackedContext tc;
        tc.loc = arch->translate->getRegister(it->second[k].first);
        tc.val = it->second[k].second;
        ts.push_back(tc);
      }
    } catch (LowlevelError &e) { cerr << "@@WARN track " << it->second[0].first << ": " << oneLine(e.explain) << endl; }
  }
  int4 ptrsize = spc->getAddrSize();
  // Values in read-only data (constants, string tables, import slots) are
  // folded into the C, as Ghidra does with "respect read-only flags".
  arch->readonlypropagate = true;

  // Types the prototypes and structures use.
  for (size_t i = 0; i < typedecls.size(); ++i) {
    try {
      istringstream in(typedecls[i]);
      parse_C(arch, in);
    } catch (LowlevelError &e) { cerr << "@@WARN type " << oneLine(typedecls[i]) << ": " << oneLine(e.explain) << endl; }
    catch (ParseError &e) { cerr << "@@WARN type " << oneLine(typedecls[i]) << ": " << oneLine(e.explain) << endl; }
  }
  // Structures recovered by rekit: fixed offsets, so the layout is exactly the program's.
  // First every name (fields may point to each other), then the fields.
  vector<pair<TypeStruct *, string> > pendingStructs;
  for (size_t i = 0; i < structdecls.size(); ++i) {
    istringstream in(structdecls[i]);
    string name;
    in >> name;
    if (name.empty() || arch->types->findByName(name) != (Datatype *)0) continue;
    pendingStructs.push_back(make_pair(arch->types->getTypeStruct(name), structdecls[i]));
  }
  for (size_t i = 0; i < pendingStructs.size(); ++i) {
    TypeStruct *st = pendingStructs[i].first;
    try {
      istringstream in(pendingStructs[i].second);
      string name, item;
      int4 size = 0;
      in >> name >> dec >> size;
      // Fields in order, gaps filled with undefined bytes. Only naturally
      // aligned fields are taken, so Ghidra's own layout lands each one at
      // its offset; the final pad brings the size up to the real one.
      vector<TypeField> fields;
      Datatype *undef1 = arch->types->getBase(1, TYPE_UNKNOWN);
      int4 at = 0;
      while (in >> item) {
        size_t c1 = item.find(':'), c2 = item.rfind(':');
        if (c1 == string::npos || c2 == c1) continue;
        int4 off = (int4)strtol(item.substr(0, c1).c_str(), 0, 0);
        string tyname = tildes(item.substr(c1 + 1, c2 - c1 - 1)), fname = item.substr(c2 + 1), dummy;
        int4 count = 0;  // "undefined[18]": an array of the type before '['
        size_t br = tyname.find('[');
        if (br != string::npos) {
          count = (int4)strtol(tyname.c_str() + br + 1, 0, 10);
          tyname = tyname.substr(0, br);
        }
        istringstream tin(tyname);
        Datatype *ft = parse_type(tin, dummy, arch);
        if (count > 0) ft = arch->types->getTypeArray(count, ft);
        int4 al = ft->getAlignment();
        if (off < at || off + ft->getSize() > size || (al > 1 && off % al != 0)) continue;
        if (off > at) {
          ostringstream pn;
          pn << "_pad_0x" << hex << at;
          fields.push_back(TypeField(-1, -1, pn.str(), arch->types->getTypeArray(off - at, undef1)));
        }
        fields.push_back(TypeField(-1, -1, fname, ft));
        at = off + ft->getSize();
      }
      if (size > at) {
        ostringstream pn;
        pn << "_pad_0x" << hex << at;
        fields.push_back(TypeField(-1, -1, pn.str(), arch->types->getTypeArray(size - at, undef1)));
      }
      vector<TypeBitField> bits;
      arch->types->assignRawFields(st, fields, bits);
    } catch (LowlevelError &e) { cerr << "@@WARN struct " << oneLine(pendingStructs[i].second) << ": " << oneLine(e.explain) << endl; }
    catch (ParseError &e) { cerr << "@@WARN struct " << oneLine(pendingStructs[i].second) << ": " << oneLine(e.explain) << endl; }
  }

  // Imports: a made-up address for each slot, past the end of the program.
  SegImage *img = arch->getImage();
  uintb extBase = (img->end() + 0xffff) & ~(uintb)0xffff;
  extBase += 0x10000;
  vector<Slot> slots;
  for (size_t i = 0; i < imports.size(); ++i) {
    Slot sl = { imports[i].first, extBase + 0x10 * (uintb)i };
    slots.push_back(sl);
  }
  uintb extEnd = extBase + 0x10 * (uintb)imports.size() + 0x1000;  // room for reads past the last one
  if (ptrsize == 4 && extEnd > 0xffffffffULL) slots.clear();  // no room: leave imports as slots
  img->setSlots(slots, ptrsize, extBase, extEnd);
  // The read-only ranges were read before the slots were known: add them now.
  for (size_t i = 0; i < slots.size(); ++i)
    arch->symboltab->setPropertyRange(Varnode::readonly, Range(spc, slots[i].addr, slots[i].addr + ptrsize - 1));
  map<uintb, string> importProtoAt;
  for (size_t i = 0; i < importprotos.size(); ++i) importProtoAt[importprotos[i].first] = importprotos[i].second;

  // Names first, so calls and references print as names.
  for (size_t i = 0; i < imports.size(); ++i) {
    try {
      if (i < slots.size()) {
        Funcdata *fd = glb->addFunction(Address(spc, slots[i].fake), imports[i].second)->getFunction();
        map<uintb, string>::const_iterator it = importProtoAt.find(imports[i].first);
        if (it != importProtoAt.end()) {
          PrototypePieces pieces;
          string err;
          if (parseProto(arch, it->second, pieces, err)) fd->getFuncProto().setPieces(pieces);
          else cerr << "@@WARN importproto " << imports[i].second << ": " << oneLine(err) << endl;
        }
        if (noreturnSlot.count(imports[i].first)) fd->getFuncProto().setNoReturn(true);
        Datatype *pt = arch->types->getTypePointer(ptrsize, arch->types->getTypeCode(), spc->getWordSize());
        glb->addSymbol("PTR_" + imports[i].second, pt, Address(spc, imports[i].first), Address());
      }
      else {
        Datatype *pt = arch->types->getTypePointer(ptrsize, arch->types->getTypeCode(), spc->getWordSize());
        glb->addSymbol(imports[i].second, pt, Address(spc, imports[i].first), Address());
      }
    } catch (LowlevelError &e) { /* duplicate or overlapping: keep going */ }
  }
  set<uintb> stringAt;
  for (size_t i = 0; i < datas.size(); ++i) {
    try {
      int4 sz = datas[i].first.second;
      if (sz <= 0 || sz > 0x10000) continue;
      // Scalars as undefinedN (the engine refines them); bigger things as byte arrays.
      Datatype *ct = sz <= 8 ? arch->types->getBase(sz, TYPE_UNKNOWN)
                             : arch->types->getTypeArray(sz, arch->types->getBase(1, TYPE_UNKNOWN));
      glb->addSymbol(datas[i].second, ct, Address(spc, datas[i].first.first), Address());
    } catch (LowlevelError &e) { }
  }
  Datatype *chr = arch->types->findByName("char");
  for (size_t i = 0; i < strings.size(); ++i) {
    try {
      int4 n = strings[i].first.second;
      if (n <= 0 || chr == (Datatype *)0) continue;
      glb->addSymbol(strings[i].second, arch->types->getTypeArray(n, chr), Address(spc, strings[i].first.first), Address());
      stringAt.insert(strings[i].first.first);
    } catch (LowlevelError &e) { }
  }
  for (size_t i = 0; i < funcs.size(); ++i) {
    try {
      Address a(spc, funcs[i].first);
      if (glb->queryFunction(a) == (Funcdata *)0) glb->addFunction(a, funcs[i].second);
    } catch (LowlevelError &e) { }
  }
  for (set<uintb>::const_iterator it = noreturnAt.begin(); it != noreturnAt.end(); ++it) {
    Funcdata *fd = glb->queryFunction(Address(spc, *it));
    if (fd != (Funcdata *)0) fd->getFuncProto().setNoReturn(true);
  }
  for (size_t i = 0; i < models.size(); ++i) {
    Funcdata *fd = glb->queryFunction(Address(spc, models[i].first));
    ProtoModel *m = arch->getModel(models[i].second);
    if (fd != (Funcdata *)0 && m != (ProtoModel *)0 && !fd->getFuncProto().isInputLocked()) {
      fd->getFuncProto().setModel(m);
      fd->getFuncProto().setModelLock(true);
    }
  }
  for (size_t i = 0; i < protos.size(); ++i) {
    Funcdata *fd = glb->queryFunction(Address(spc, protos[i].first));
    if (fd == (Funcdata *)0) continue;
    PrototypePieces pieces;
    string err;
    if (parseProto(arch, protos[i].second, pieces, err)) fd->getFuncProto().setPieces(pieces);
    else cerr << "@@WARN proto 0x" << hex << protos[i].first << ": " << oneLine(err) << endl;
  }

  map<Symbol *, Datatype *> usedAs;
  for (size_t i = 0; i < todo.size(); ++i) {
    Address a(spc, todo[i]);
    ostringstream id;
    id << "0x" << hex << todo[i];
    try {
      Funcdata *fd = glb->queryFunction(a);
      if (fd == (Funcdata *)0) {
        ostringstream nm;
        nm << "FUN_" << setfill('0') << setw(8) << hex << todo[i];
        fd = glb->addFunction(a, nm.str())->getFunction();
      }
      if (fd->isProcStarted()) arch->clearAnalysis(fd);
      fd->followFlow(Address(spc, 0), Address(spc, spc->getHighest()));
      arch->allacts.getCurrent()->reset(*fd);
      arch->allacts.getCurrent()->perform(*fd);
      ostringstream code;
      arch->print->setOutputStream(&code);
      arch->print->docFunction(fd);
      // Globals that only have a size (undefined8 from a symbol table): keep
      // the type the code uses them as (double, char *...) for the report.
      for (VarnodeLocSet::const_iterator vi = fd->beginLoc(arch->getDefaultDataSpace()); vi != fd->endLoc(arch->getDefaultDataSpace()); ++vi) {
        Varnode *vn = *vi;
        if (vn->isFree() || !vn->isPersist() || vn->getSymbolEntry() == (SymbolEntry *)0) continue;
        Symbol *sym = vn->getSymbolEntry()->getSymbol();
        if (sym->getType()->getMetatype() != TYPE_UNKNOWN || usedAs.count(sym)) continue;
        if (vn->getSize() != sym->getType()->getSize() || dynamic_cast<MapEntry *>(vn->getSymbolEntry()) == 0 || vn->getOffset() != dynamic_cast<MapEntry *>(vn->getSymbolEntry())->getFirst()) continue;
        try {
          Datatype *t = vn->getHigh()->getType();
          if (t->getMetatype() != TYPE_UNKNOWN && t->getSize() == vn->getSize()) usedAs[sym] = t;
        } catch (LowlevelError &e) { }
      }
      cout << "@@BEGIN " << id.str() << "\n" << code.str() << "\n@@END" << endl;
      arch->clearAnalysis(fd);
    } catch (LowlevelError &e) {  // RecovError, DataUnavailError... all derive from it
      cout << "@@ERROR " << id.str() << " " << oneLine(e.explain) << endl;
    }
  }
  // The globals: named ones and those found while decompiling, with the type
  // the engine settled on, so rekit export can declare and initialize them.
  set<uintb> slotAt;
  for (size_t i = 0; i < imports.size(); ++i) slotAt.insert(imports[i].first);
  for (MapIterator it = glb->begin(); it != glb->end(); ++it) {
    const MapEntry *e = *it;
    Symbol *sym = e->getSymbol();
    if (dynamic_cast<FunctionSymbol *>(sym) != 0) continue;
    uintb a = e->getFirst();
    if (stringAt.count(a) || slotAt.count(a)) continue;
    if (sym->getName().empty()) continue;
    string base, suffix;
    map<Symbol *, Datatype *>::const_iterator ua = usedAs.find(sym);
    typeText(ua != usedAs.end() ? ua->second : sym->getType(), base, suffix);
    cout << "@@GLOBAL 0x" << hex << a << " " << dec << e->getSize() << " " << sym->getName() << "|" << base << "|" << suffix << endl;
  }
  delete arch;
  shutdownDecompilerLibrary();
  return 0;
}

#ifdef REKIT_STANDALONE
int main(int argc, char **argv) { return rekit_decomp_main(argc, argv); }
#endif
