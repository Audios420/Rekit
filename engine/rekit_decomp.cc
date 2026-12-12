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
//   decompile <addr>                              decompile this function
// Output on stdout, per function:
//   @@BEGIN <addr>\n<C code>\n@@END     or     @@ERROR <addr> <message>

#include "libdecomp.hh"
#include "loadimage.hh"
#include "sleigh_arch.hh"

#include <fstream>
#include <iostream>
#include <sstream>
#include <cstring>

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
class SegImage : public LoadImage {
  vector<uint1> file;
  vector<Seg> segs;
  AddrSpace *space;
public:
  SegImage(const string &path, const vector<Seg> &s) : LoadImage(path), segs(s), space((AddrSpace *)0) {
    ifstream in(path.c_str(), ios::binary);
    if (!in) throw LowlevelError("cannot open " + path);
    file.assign(istreambuf_iterator<char>(in), istreambuf_iterator<char>());
  }
  void attach(AddrSpace *s) { space = s; }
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
  }
  virtual string getArchType(void) const { return "rekit"; }
  virtual void adjustVma(long adjust) {}
};

class RekitArchitecture : public SleighArchitecture {
  SegImage *image;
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
  RekitArchitecture(SegImage *img, const string &target, ostream *err)
    : SleighArchitecture(img->getFileName(), target, err), image(img) {}
};

static uintb hexnum(const string &s) {
  uintb v = 0;
  istringstream in(s);
  in >> hex >> v;
  return v;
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
      else if (kw == "target") in >> target;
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
  int4 ptrsize = spc->getAddrSize();
  // Names first, so calls and references print as names.
  for (size_t i = 0; i < imports.size(); ++i) {
    try {
      Datatype *pt = arch->types->getTypePointer(ptrsize, arch->types->getTypeCode(), spc->getWordSize());
      glb->addSymbol(imports[i].second, pt, Address(spc, imports[i].first), Address());
    } catch (LowlevelError &e) { /* duplicate or overlapping: keep going */ }
  }
  for (size_t i = 0; i < datas.size(); ++i) {
    try {
      int4 sz = datas[i].first.second;
      if (sz <= 0 || sz > 8) continue;
      glb->addSymbol(datas[i].second, arch->types->getBase(sz, TYPE_UNKNOWN), Address(spc, datas[i].first.first), Address());
    } catch (LowlevelError &e) { }
  }
  Datatype *chr = arch->types->findByName("char");
  for (size_t i = 0; i < strings.size(); ++i) {
    try {
      int4 n = strings[i].first.second;
      if (n <= 0 || chr == (Datatype *)0) continue;
      glb->addSymbol(strings[i].second, arch->types->getTypeArray(n, chr), Address(spc, strings[i].first.first), Address());
    } catch (LowlevelError &e) { }
  }
  for (size_t i = 0; i < funcs.size(); ++i) {
    try {
      Address a(spc, funcs[i].first);
      if (glb->queryFunction(a) == (Funcdata *)0) glb->addFunction(a, funcs[i].second);
    } catch (LowlevelError &e) { }
  }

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
      cout << "@@BEGIN " << id.str() << "\n" << code.str() << "\n@@END" << endl;
      arch->clearAnalysis(fd);
    } catch (LowlevelError &e) {  // RecovError, DataUnavailError... all derive from it
      cout << "@@ERROR " << id.str() << " " << oneLine(e.explain) << endl;
    }
  }
  delete arch;
  shutdownDecompilerLibrary();
  return 0;
}

#ifdef REKIT_STANDALONE
int main(int argc, char **argv) { return rekit_decomp_main(argc, argv); }
#endif
