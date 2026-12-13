//! Function discovery and cross-references by recursive descent.
//!
//! Starting from places we know code begins (entry point, symbols, exports,
//! PE .pdata), we follow every branch and call. Each call target becomes a new
//! function. Along the way we record who calls what and which data each
//! instruction touches. Afterwards a prologue scan picks up functions nothing
//! reaches directly (e.g. only called through function-pointer tables).

use crate::binary::Binary;
use crate::decode::{Flow, Insn, InsnDecoder};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// Why we believe a function starts here. Ordered from most to least certain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Symbol,
    Entry,
    /// PE .pdata or ELF .eh_frame.
    Unwind,
    Call,
    Pointer,
    Prologue,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Symbol => "symbol",
            Source::Entry => "entry",
            Source::Unwind => "unwind",
            Source::Call => "call",
            Source::Pointer => "pointer",
            Source::Prologue => "prologue",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Function {
    pub addr: u64,
    pub name: String,
    pub source: Source,
    /// One past the highest instruction byte reached.
    pub end: u64,
    pub insn_count: usize,
    /// Direct call (and tail-call) targets, in order of first appearance.
    pub calls: Vec<u64>,
    /// Imports called, as display names.
    pub import_calls: Vec<String>,
    /// Set if this function is just `jmp [import]` (a PLT stub / import thunk).
    pub thunk_of: Option<usize>,
    /// Basic blocks in address order: the function's control-flow graph.
    pub blocks: Vec<Block>,
    /// False if every path ends in a no-return call, int3/ud2, or a tail call
    /// to a no-return function. Calls to it then end the caller's path.
    pub may_return: bool,
}

/// A straight run of instructions with one way in and one way out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub start: u64,
    /// One past the last instruction byte.
    pub end: u64,
    pub insn_count: usize,
    /// Successor blocks inside this function. Empty for returns, tail calls,
    /// no-return calls, and unresolved indirect jumps.
    pub succs: Vec<u64>,
    pub exit: BlockExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockExit {
    /// Falls into the next block.
    FallThrough,
    Jump,
    CondJump,
    Switch,
    Return,
    /// Tail call, unresolved indirect jump, no-return call, or int3/hlt/ud2.
    Leave,
}

impl BlockExit {
    pub fn as_str(self) -> &'static str {
        match self {
            BlockExit::FallThrough => "fallthrough",
            BlockExit::Jump => "jump",
            BlockExit::CondJump => "branch",
            BlockExit::Switch => "switch",
            BlockExit::Return => "return",
            BlockExit::Leave => "leave",
        }
    }
}

/// A recovered switch-statement jump table.
#[derive(Debug, Clone)]
pub struct JumpTable {
    /// The indirect jump that uses it.
    pub jump: u64,
    pub table: u64,
    /// Case targets in table order (may repeat).
    pub targets: Vec<u64>,
}

impl Function {
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.addr)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    Call,
    TailCall,
    ImportCall,
    ImportJump,
    /// Reads/writes memory at the address.
    Data,
    /// Takes the address (lea / immediate): strings, function pointers.
    Address,
}

impl RefKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RefKind::Call => "call",
            RefKind::TailCall => "tail-call",
            RefKind::ImportCall => "import-call",
            RefKind::ImportJump => "import-jump",
            RefKind::Data => "data",
            RefKind::Address => "address",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct XRef {
    /// Address of the referencing instruction.
    pub from: u64,
    /// Function containing it.
    pub func: u64,
    pub to: u64,
    pub kind: RefKind,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_functions: usize,
    pub max_insns_per_function: usize,
    pub max_total_insns: usize,
    /// Scan executable sections for function prologues nothing calls.
    pub prologue_scan: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_functions: 200_000,
            max_insns_per_function: 250_000,
            max_total_insns: 30_000_000,
            prologue_scan: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct Analysis {
    pub functions: BTreeMap<u64, Function>,
    pub xrefs: Vec<XRef>,
    /// Import slot address -> index into `Binary::imports`.
    pub import_slots: HashMap<u64, usize>,
    pub jump_tables: Vec<JumpTable>,
    /// User names for addresses that aren't function starts (globals, labels).
    pub labels: HashMap<u64, String>,
    pub total_insns: usize,
    pub warnings: Vec<String>,
    owner: HashMap<u64, u64>,
    /// Address -> name of the first symbol there, so `name_of` doesn't scan
    /// every symbol for every instruction.
    symbol_names: HashMap<u64, String>,
}

/// Imports that never return, so code after a call to them is not followed.
const NO_RETURN: &[&str] = &[
    "__libc_start_main",
    "exit",
    "_exit",
    "_Exit",
    "abort",
    "quick_exit",
    "__stack_chk_fail",
    "__assert_fail",
    "__cxa_throw",
    "__cxa_rethrow",
    "longjmp",
    "_longjmp",
    "siglongjmp",
    "err",
    "errx",
    "verr",
    "verrx",
    "__fortify_fail",
    "ExitProcess",
    "ExitThread",
    "FatalExit",
    "FatalAppExitA",
    "FatalAppExitW",
    "_CxxThrowException",
    "RtlExitUserProcess",
    "_invalid_parameter_noinfo_noreturn",
    "__std_terminate",
    "terminate",
];

/// True for imports that never return (exit, abort, ExitProcess...).
pub fn is_no_return(name: &str) -> bool {
    NO_RETURN.contains(&name)
}

impl Analysis {
    /// Best name for an address: function, import slot, or symbol.
    pub fn name_of(&self, bin: &Binary, addr: u64) -> Option<String> {
        if let Some(f) = self.functions.get(&addr) {
            return Some(f.name.clone());
        }
        if let Some(l) = self.labels.get(&addr) {
            return Some(l.clone());
        }
        if let Some(&i) = self.import_slots.get(&addr) {
            return Some(bin.imports[i].display_name());
        }
        if let Some(n) = self.symbol_names.get(&addr) {
            return Some(n.clone());
        }
        // Symbols added after analysis (rare): fall back to a scan.
        if self.symbol_names.is_empty() && !bin.symbols.is_empty() {
            return bin
                .symbols
                .iter()
                .find(|s| s.addr == addr)
                .map(|s| s.name.clone());
        }
        None
    }

    pub fn function_named(&self, name: &str) -> Option<&Function> {
        self.functions.values().find(|f| f.name == name)
    }

    /// The function an instruction address belongs to.
    pub fn function_containing(&self, addr: u64) -> Option<&Function> {
        if let Some(f) = self.owner.get(&addr).and_then(|a| self.functions.get(a)) {
            return Some(f);
        }
        self.functions
            .range(..=addr)
            .next_back()
            .map(|(_, f)| f)
            .filter(|f| addr < f.end)
    }

    /// Distinct instructions reached (functions can share code).
    pub fn covered_insns(&self) -> usize {
        self.owner.len()
    }

    pub fn xrefs_to(&self, start: u64, end: u64) -> Vec<XRef> {
        self.xrefs
            .iter()
            .copied()
            .filter(|x| x.to >= start && x.to < end)
            .collect()
    }
}

pub fn analyze(
    bin: &Binary,
    data: &[u8],
    dec: &dyn InsnDecoder,
    limits: Limits,
) -> Result<Analysis, String> {
    let bitness = bin.arch.x86_bitness().ok_or_else(|| {
        format!(
            "code analysis supports x86 and x86-64 only (this file is {})",
            bin.arch
        )
    })?;
    let mut e = Engine {
        bin,
        data,
        dec,
        bitness,
        limits,
        a: Analysis::default(),
        known: HashSet::new(),
        queue: VecDeque::new(),
        main_candidate: None,
        decode_failures: 0,
        sources: HashMap::new(),
        hint_end: bin
            .func_hints
            .iter()
            .filter_map(|h| h.end.map(|e| (h.addr, e)))
            .collect(),
        in_progress: HashSet::new(),
        depth: 0,
    };
    for (i, imp) in bin.imports.iter().enumerate() {
        if let Some(s) = imp.slot {
            e.a.import_slots.insert(s, i);
        }
    }

    // Seeds the file itself vouches for.
    for s in bin
        .symbols
        .iter()
        .filter(|s| s.is_function && bin.is_code(s.addr))
    {
        e.seed(s.addr, Source::Symbol);
    }
    if let Some(entry) = bin.entry.filter(|&a| bin.is_code(a)) {
        e.seed(entry, Source::Entry);
    }
    for h in bin.func_hints.iter().filter(|h| bin.is_code(h.addr)) {
        e.seed(h.addr, Source::Unwind);
    }
    e.drain();

    if limits.prologue_scan {
        // Repeat: functions found by prologue can call further unseen functions.
        loop {
            let found = e.prologue_candidates();
            if found.is_empty() {
                break;
            }
            for a in found {
                e.seed(a, Source::Prologue);
            }
            e.drain();
        }
    }
    e.finish_names();
    if e.decode_failures > 0 {
        e.a.warnings.push(format!(
            "{} instructions could not be decoded (data in code, or obfuscation)",
            e.decode_failures
        ));
    }
    Ok(e.a)
}

struct Engine<'a> {
    bin: &'a Binary,
    data: &'a [u8],
    dec: &'a dyn InsnDecoder,
    bitness: u32,
    limits: Limits,
    a: Analysis,
    known: HashSet<u64>,
    queue: VecDeque<(u64, Source)>,
    main_candidate: Option<u64>,
    decode_failures: usize,
    /// How each known start was found.
    sources: HashMap<u64, Source>,
    /// Exact function ends from .pdata / .eh_frame.
    hint_end: HashMap<u64, u64>,
    in_progress: HashSet<u64>,
    depth: usize,
}

impl Engine<'_> {
    fn seed(&mut self, addr: u64, src: Source) {
        self.sources.entry(addr).or_insert(src);
        if self.known.insert(addr) {
            self.queue.push_back((addr, src));
        }
    }

    /// Starts we trust enough to stop other functions from running into them.
    /// Pointer and prologue guesses don't qualify: they can land mid-function.
    fn is_reliable_start(&self, addr: u64) -> bool {
        matches!(
            self.sources.get(&addr),
            Some(Source::Symbol | Source::Entry | Source::Unwind | Source::Call)
        )
    }

    fn drain(&mut self) {
        while let Some((addr, src)) = self.queue.pop_front() {
            if self.a.functions.len() >= self.limits.max_functions {
                self.a.warnings.push(format!(
                    "stopped at {} functions",
                    self.limits.max_functions
                ));
                self.queue.clear();
                return;
            }
            if self.a.total_insns >= self.limits.max_total_insns {
                self.a
                    .warnings
                    .push("instruction budget exhausted; results are partial".into());
                self.queue.clear();
                return;
            }
            self.function(addr, src);
        }
    }

    fn fetch(&mut self, addr: u64) -> Option<Insn> {
        let sec = self
            .bin
            .sections
            .iter()
            .find(|s| s.executable && s.size > 0 && addr >= s.addr && addr - s.addr < s.size)?;
        let off = (sec.offset + (addr - sec.addr)) as usize;
        let end = ((sec.offset + sec.size) as usize)
            .min(self.data.len())
            .min(off + 16);
        let bytes = self.data.get(off..end)?;
        let insn = self.dec.decode(bytes, addr, self.bitness);
        if insn.is_none() {
            self.decode_failures += 1;
        }
        insn
    }

    /// If `addr` is an import thunk (`[endbr] jmp [slot]`), the import index.
    fn thunk_import(&mut self, addr: u64) -> Option<usize> {
        let mut at = addr;
        for _ in 0..2 {
            let i = self.fetch(at)?;
            match i.flow {
                Flow::IndirectJump => {
                    return i.mem_ref.and_then(|m| self.a.import_slots.get(&m).copied())
                }
                Flow::Next if i.mem_ref.is_none() => at += i.len as u64, // endbr64 / bnd prefix filler
                _ => return None,
            }
        }
        None
    }

    fn is_noreturn_import(&self, idx: usize) -> bool {
        NO_RETURN.contains(&self.bin.imports[idx].name.as_str())
    }

    fn function(&mut self, start: u64, source: Source) {
        if self.a.functions.contains_key(&start) {
            return;
        }
        let mut f = Function {
            addr: start,
            name: String::new(),
            source,
            end: start,
            insn_count: 0,
            calls: Vec::new(),
            import_calls: Vec::new(),
            thunk_of: None,
            blocks: Vec::new(),
            may_return: true,
        };
        self.in_progress.insert(start);
        let range_end = self.hint_end.get(&start).copied();
        let mut tail_targets: Vec<u64> = Vec::new();
        let mut unresolved_indirect = false;
        let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
        // fall-through predecessor, for looking back from a jump (bounds check, table base)
        let mut prev: HashMap<u64, u64> = HashMap::new();
        let mut leaders: HashSet<u64> = HashSet::from([start]);
        let mut no_succ: HashSet<u64> = HashSet::new(); // calls that never return
        let mut tables: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut work = vec![start];
        let mut last_code_lea: Option<u64> = None;

        while let Some(addr) = work.pop() {
            if insns.contains_key(&addr) || !self.bin.is_code(addr) {
                continue;
            }
            // Never walk into another function's body start, or outside the exact
            // range the unwind info gives us.
            if addr != start
                && (self.is_reliable_start(addr)
                    || range_end.is_some_and(|e| addr < start || addr >= e))
            {
                continue;
            }
            if f.insn_count >= self.limits.max_insns_per_function {
                self.a.warnings.push(format!(
                    "function at {start:#x} truncated at {} instructions",
                    f.insn_count
                ));
                break;
            }
            let Some(i) = self.fetch(addr) else { continue };
            insns.insert(addr, i);
            self.a.owner.entry(addr).or_insert(start);
            f.insn_count += 1;
            self.a.total_insns += 1;
            f.end = f.end.max(addr + i.len as u64);
            let next = addr + i.len as u64;
            let slot_import = i.mem_ref.and_then(|m| self.a.import_slots.get(&m).copied());

            // Data / address references (not the import slot itself, handled below).
            if let (Some(m), None) = (i.mem_ref, slot_import) {
                if self.bin.section_for_addr(m).is_some() {
                    let code = self.bin.is_code(m);
                    let kind = if i.is_lea || (code && i.flow == Flow::Next) {
                        RefKind::Address
                    } else {
                        RefKind::Data
                    };
                    if !matches!(i.flow, Flow::IndirectCall | Flow::IndirectJump) || !code {
                        self.a.xrefs.push(XRef {
                            from: addr,
                            func: start,
                            to: m,
                            kind,
                        });
                    }
                    if i.is_lea && code && !insns.contains_key(&m) && m != start {
                        last_code_lea = Some(m);
                        self.seed(m, Source::Pointer);
                    }
                }
            }

            match i.flow {
                Flow::Next => {
                    prev.insert(next, addr);
                    work.push(next);
                }
                Flow::CondJump => {
                    prev.insert(next, addr);
                    leaders.insert(next);
                    work.push(next);
                    if let Some(t) = i.target {
                        leaders.insert(t);
                        work.push(t);
                    }
                }
                Flow::Jump => {
                    if let Some(t) = i.target {
                        // A jump to a known function, or backwards past our own start
                        // (compilers lay functions out forward), is a tail call.
                        let outside = range_end.is_some_and(|e| t < start || t >= e);
                        let backwards = (t < start || outside) && self.bin.is_code(t);
                        if backwards {
                            self.seed(t, Source::Call);
                        }
                        let to_thunk = t != start && self.thunk_import(t).is_some();
                        if to_thunk {
                            self.seed(t, Source::Call);
                        }
                        if t != start
                            && (backwards
                                || to_thunk
                                || self.is_reliable_start(t)
                                || self.a.functions.contains_key(&t))
                        {
                            tail_targets.push(t);
                            self.a.xrefs.push(XRef {
                                from: addr,
                                func: start,
                                to: t,
                                kind: RefKind::TailCall,
                            });
                            if !f.calls.contains(&t) {
                                f.calls.push(t);
                            }
                        } else {
                            leaders.insert(t);
                            work.push(t);
                        }
                    }
                }
                Flow::Call => {
                    let mut returns = true;
                    if let Some(t) = i.target {
                        self.a.xrefs.push(XRef {
                            from: addr,
                            func: start,
                            to: t,
                            kind: RefKind::Call,
                        });
                        if !f.calls.contains(&t) {
                            f.calls.push(t);
                        }
                        if let Some(idx) = self.thunk_import(t) {
                            returns = !self.is_noreturn_import(idx);
                            if self.bin.imports[idx].name == "__libc_start_main" {
                                self.main_candidate = self.main_candidate.or(last_code_lea);
                            }
                        } else if self.bin.is_code(t) {
                            // Analyze the callee first so we know whether it returns.
                            if !self.a.functions.contains_key(&t)
                                && !self.in_progress.contains(&t)
                                && self.depth < 48
                            {
                                self.known.insert(t);
                                self.sources.entry(t).or_insert(Source::Call);
                                self.depth += 1;
                                self.function(t, Source::Call);
                                self.depth -= 1;
                            }
                            returns = self.a.functions.get(&t).is_none_or(|g| g.may_return);
                        }
                        self.seed(t, Source::Call);
                    }
                    if returns {
                        prev.insert(next, addr);
                        work.push(next);
                    } else {
                        no_succ.insert(addr);
                    }
                }
                Flow::IndirectCall => {
                    let mut returns = true;
                    if let (Some(idx), Some(m)) = (slot_import, i.mem_ref) {
                        self.a.xrefs.push(XRef {
                            from: addr,
                            func: start,
                            to: m,
                            kind: RefKind::ImportCall,
                        });
                        let n = self.bin.imports[idx].display_name();
                        if !f.import_calls.contains(&n) {
                            f.import_calls.push(n);
                        }
                        returns = !self.is_noreturn_import(idx);
                        if self.bin.imports[idx].name == "__libc_start_main" {
                            self.main_candidate = self.main_candidate.or(last_code_lea);
                        }
                    }
                    if returns {
                        prev.insert(next, addr);
                        work.push(next);
                    } else {
                        no_succ.insert(addr);
                    }
                }
                Flow::IndirectJump => {
                    if let (Some(idx), Some(m)) = (slot_import, i.mem_ref) {
                        self.a.xrefs.push(XRef {
                            from: addr,
                            func: start,
                            to: m,
                            kind: RefKind::ImportJump,
                        });
                        if f.insn_count <= 2 {
                            f.thunk_of = Some(idx);
                        } else {
                            let n = self.bin.imports[idx].display_name();
                            if !f.import_calls.contains(&n) {
                                f.import_calls.push(n);
                            }
                        }
                    } else if let Some(jt) = self.jump_table(&insns, &prev, addr) {
                        self.a.xrefs.push(XRef {
                            from: addr,
                            func: start,
                            to: jt.table,
                            kind: RefKind::Data,
                        });
                        for &t in &jt.targets {
                            leaders.insert(t);
                            work.push(t);
                        }
                        tables.insert(addr, jt.targets.clone());
                        self.a.jump_tables.push(jt);
                    } else {
                        unresolved_indirect = true;
                    }
                }
                Flow::Return | Flow::Stop => {}
            }
        }
        self.in_progress.remove(&start);
        if f.insn_count == 0 {
            return; // not decodable: don't invent a function
        }
        f.blocks = build_blocks(&insns, &leaders, &no_succ, &tables);
        f.may_return = match f.thunk_of {
            Some(idx) => !self.is_noreturn_import(idx),
            None => {
                f.blocks.iter().any(|b| b.exit == BlockExit::Return)
                    || unresolved_indirect
                    || tail_targets.iter().any(|t| {
                        self.in_progress.contains(t)
                            || self.a.functions.get(t).is_none_or(|g| g.may_return)
                    })
            }
        };
        self.a.functions.insert(start, f);
    }

    /// Recognize a switch statement's jump table behind the register/memory
    /// jump at `jmp_addr`, by looking back a few instructions for the table
    /// base and the bounds check. Three layouts are understood:
    ///
    /// - gcc/clang PIC: `lea rdx,[T]; movsxd rax,[rdx+rax*4]; add rax,rdx; jmp rax`
    ///   (entries are 32-bit offsets from T)
    /// - MSVC x64: `lea rdx,[__ImageBase]; mov eax,[rdx+rcx*4+RVA]; add rax,rdx; jmp rax`
    ///   (entries are RVAs)
    /// - absolute: `jmp [T+rax*8]` or `mov eax,[T+eax*4]; jmp eax` (entries are pointers)
    fn jump_table(
        &self,
        insns: &BTreeMap<u64, Insn>,
        prev: &HashMap<u64, u64>,
        jmp_addr: u64,
    ) -> Option<JumpTable> {
        let mut window = vec![*insns.get(&jmp_addr)?];
        let mut at = jmp_addr;
        while window.len() < 12 {
            let Some(&p) = prev.get(&at) else { break };
            window.push(*insns.get(&p)?);
            at = p;
        }
        // The bounds check is required: without it we can't tell where the table ends.
        let bound = window
            .iter()
            .find_map(|i| i.cmp_imm)
            .filter(|&n| n < 4096)
            .map(|n| n as usize + 1)?;
        let word = if self.bitness == 64 { 8u8 } else { 4 };
        let leas: Vec<u64> = window
            .iter()
            .filter(|i| i.is_lea)
            .filter_map(|i| i.mem_ref)
            .collect();
        let image_base_lea = self.bin.image_base != 0 && leas.contains(&self.bin.image_base);

        enum Kind {
            Rel(u64),
            Rva,
            Abs,
        }
        let (table, kind, size) = window.iter().find_map(|i| {
            let (disp, scale) = i.indexed?;
            if image_base_lea && scale == 4 {
                Some((self.bin.image_base.wrapping_add(disp), Kind::Rva, 4u64))
            } else if scale == 4 && disp == 0 {
                let base = leas
                    .iter()
                    .copied()
                    .find(|&t| t != self.bin.image_base && self.bin.addr_to_offset(t).is_some())?;
                Some((base, Kind::Rel(base), 4))
            } else if scale == word && disp != 0 && self.bin.addr_to_offset(disp).is_some() {
                Some((disp, Kind::Abs, u64::from(word)))
            } else {
                None
            }
        })?;

        let section = self.bin.section_for_addr(jmp_addr)?;
        let r = crate::reader::Reader::new(self.data, crate::reader::Endian::Little);
        let mut targets = Vec::new();
        for n in 0..bound as u64 {
            let Some(off) = self.bin.addr_to_offset(table + n * size) else {
                break;
            };
            let raw = match size {
                8 => r.u64(off).ok(),
                _ => r.u32(off).ok().map(u64::from),
            };
            let Some(raw) = raw else { break };
            let t = match kind {
                Kind::Rel(base) => base.wrapping_add(raw as u32 as i32 as i64 as u64),
                Kind::Rva => self.bin.image_base.wrapping_add(raw),
                Kind::Abs => raw,
            };
            if !section.contains_addr(t) || !self.bin.is_code(t) {
                break;
            }
            targets.push(t);
        }
        (targets.len() >= 2).then_some(JumpTable {
            jump: jmp_addr,
            table,
            targets,
        })
    }

    fn prologue_candidates(&self) -> Vec<u64> {
        let pats: &[&[u8]] = if self.bitness == 64 {
            &[
                &[0xf3, 0x0f, 0x1e, 0xfa],
                &[0x55, 0x48, 0x89, 0xe5],
                &[0x55, 0x48, 0x8b, 0xec],
            ]
        } else {
            &[
                &[0xf3, 0x0f, 0x1e, 0xfb],
                &[0x55, 0x89, 0xe5],
                &[0x55, 0x8b, 0xec],
            ]
        };
        let mut out = Vec::new();
        for s in self
            .bin
            .sections
            .iter()
            .filter(|s| s.executable && s.size > 0)
        {
            let start = s.offset as usize;
            let end = (s.offset.saturating_add(s.size) as usize).min(self.data.len());
            let Some(bytes) = self.data.get(start..end) else {
                continue;
            };
            for i in 0..bytes.len() {
                // Functions start after padding or the previous function's ret.
                let after_gap = i == 0 || matches!(bytes[i - 1], 0xcc | 0x90 | 0xc3 | 0x00);
                if !after_gap || !pats.iter().any(|p| bytes[i..].starts_with(p)) {
                    continue;
                }
                // A hostile file can put a section at the very top of the address space.
                let Some(addr) = s.addr.checked_add(i as u64) else {
                    break;
                };
                if !self.known.contains(&addr) && !self.a.owner.contains_key(&addr) {
                    out.push(addr);
                    if out.len() >= 100_000 {
                        return out;
                    }
                }
            }
        }
        out
    }

    fn finish_names(&mut self) {
        let pe = self.bin.format == crate::binary::Format::Pe;
        let main = self.main_candidate;
        let index = self.bin.symbol_index();
        for s in &self.bin.symbols {
            self.a
                .symbol_names
                .entry(s.addr)
                .or_insert_with(|| s.name.clone());
        }
        for f in self.a.functions.values_mut() {
            if let Some(s) = index.at(f.addr, true).map(|i| &self.bin.symbols[i]) {
                f.name = s.name.clone();
            } else if let Some(idx) = f.thunk_of {
                let n = self.bin.imports[idx].display_name();
                f.name = if pe {
                    format!("j_{n}")
                } else {
                    format!("{n}@plt")
                };
            } else if Some(f.addr) == main {
                f.name = "main".into();
            } else {
                f.name = format!("sub_{:x}", f.addr);
            }
        }
    }
}

/// A resolved `xrefs --to` target.
#[derive(Debug, Clone)]
pub struct Target {
    pub start: u64,
    pub end: u64,
    pub label: String,
}

/// Turn user text into address ranges: a number, a function or symbol name,
/// an import name (resolved to its slot), or text found in a string.
pub fn resolve_query(bin: &Binary, data: &[u8], an: &Analysis, query: &str) -> Vec<Target> {
    let num = {
        let q = query.trim();
        match q.strip_prefix("0x").or_else(|| q.strip_prefix("0X")) {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => q.parse::<u64>().ok(),
        }
    };
    if let Some(a) = num {
        return vec![Target {
            start: a,
            end: a + 1,
            label: format!("address {a:#x}"),
        }];
    }
    if let Some(f) = an.function_named(query) {
        return vec![Target {
            start: f.addr,
            end: f.addr + 1,
            label: format!("function {}", f.name),
        }];
    }
    let imps: Vec<Target> = bin
        .imports
        .iter()
        .filter(|i| i.name == query || i.display_name() == query)
        .filter_map(|i| {
            i.slot.map(|s| Target {
                start: s,
                end: s + 1,
                label: format!("import {}", i.display_name()),
            })
        })
        .collect();
    if !imps.is_empty() {
        // Thunks that jump to the import count too: callers usually call the thunk.
        let mut all = imps.clone();
        for f in an.functions.values().filter(|f| f.thunk_of.is_some()) {
            if imps
                .iter()
                .any(|t| bin.imports[f.thunk_of.unwrap()].slot == Some(t.start))
            {
                all.push(Target {
                    start: f.addr,
                    end: f.addr + 1,
                    label: format!("thunk {}", f.name),
                });
            }
        }
        return all;
    }
    if let Some(s) = bin.symbol_named(query) {
        return vec![Target {
            start: s.addr,
            end: s.addr.saturating_add(s.size.max(1)),
            label: format!("symbol {}", s.name),
        }];
    }
    // Text inside strings.
    let needle = query.to_lowercase();
    crate::strings::find(
        data,
        0,
        crate::strings::Options {
            min_len: 3,
            ..Default::default()
        },
    )
    .into_iter()
    .filter(|s| s.text.to_lowercase().contains(&needle))
    .filter_map(|s| {
        let addr = bin.offset_to_addr(s.offset)?;
        let bytes = s.text.len() as u64
            * if s.encoding == crate::strings::Encoding::Utf16Le {
                2
            } else {
                1
            };
        Some(Target {
            start: addr,
            end: addr + bytes,
            label: format!("string \"{}\"", s.text),
        })
    })
    .take(50)
    .collect()
}

/// Split a function's instructions into basic blocks and connect them.
fn build_blocks(
    insns: &BTreeMap<u64, Insn>,
    leaders: &HashSet<u64>,
    no_succ: &HashSet<u64>,
    tables: &HashMap<u64, Vec<u64>>,
) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    let mut cur: Option<Block> = None;
    let mut expected = None; // address right after the previous instruction
    for (&addr, i) in insns {
        let next = addr + i.len as u64;
        if cur.is_some() && (leaders.contains(&addr) || expected != Some(addr)) {
            // Previous block ran into a leader (or a gap) without branching.
            let mut b = cur.take().unwrap();
            if expected == Some(addr) {
                b.succs.push(addr);
            }
            blocks.push(b);
        }
        let b = cur.get_or_insert(Block {
            start: addr,
            end: addr,
            insn_count: 0,
            succs: Vec::new(),
            exit: BlockExit::FallThrough,
        });
        b.end = next;
        b.insn_count += 1;
        expected = Some(next);
        let inside = |a: u64| insns.contains_key(&a);
        let exit = match i.flow {
            Flow::CondJump => {
                if let Some(t) = i.target.filter(|&t| inside(t)) {
                    b.succs.push(t);
                }
                if inside(next) && !b.succs.contains(&next) {
                    b.succs.push(next);
                }
                Some(BlockExit::CondJump)
            }
            Flow::Jump => match i.target.filter(|&t| inside(t)) {
                Some(t) => {
                    b.succs.push(t);
                    Some(BlockExit::Jump)
                }
                None => Some(BlockExit::Leave),
            },
            Flow::IndirectJump => match tables.get(&addr) {
                Some(ts) => {
                    for &t in ts {
                        if inside(t) && !b.succs.contains(&t) {
                            b.succs.push(t);
                        }
                    }
                    Some(BlockExit::Switch)
                }
                None => Some(BlockExit::Leave),
            },
            Flow::Return => Some(BlockExit::Return),
            Flow::Stop => Some(BlockExit::Leave),
            Flow::Call | Flow::IndirectCall if no_succ.contains(&addr) => Some(BlockExit::Leave),
            _ => None,
        };
        if let Some(e) = exit {
            let mut b = cur.take().unwrap();
            b.exit = e;
            blocks.push(b);
            expected = None;
        }
    }
    if let Some(mut b) = cur {
        b.exit = BlockExit::Leave; // ran off the end of decodable code
        blocks.push(b);
    }
    blocks
}

// ------------------------------------------------------------------ on-disk cache

/// Bump when the analysis or this encoding changes, so old cache files are
/// ignored rather than misread.
const CACHE_MAGIC: &[u8; 8] = b"RKAN\x00\x00\x00\x02";

impl Analysis {
    /// Encode for the on-disk cache (see `to_cache_bytes` / `from_cache_bytes`).
    /// `labels` are left out on purpose: they come from FILE.rekit.json and
    /// are applied after loading.
    pub fn to_cache_bytes(&self) -> Vec<u8> {
        let mut w = CacheWriter(Vec::with_capacity(1 << 16));
        w.0.extend_from_slice(CACHE_MAGIC);
        w.n(self.functions.len());
        for f in self.functions.values() {
            w.u(f.addr);
            w.s(&f.name);
            w.b(f.source as u8);
            w.u(f.end);
            w.n(f.insn_count);
            w.n(f.calls.len());
            for &c in &f.calls {
                w.u(c);
            }
            w.n(f.import_calls.len());
            for c in &f.import_calls {
                w.s(c);
            }
            w.u(f.thunk_of.map_or(u64::MAX, |t| t as u64));
            w.n(f.blocks.len());
            for b in &f.blocks {
                w.u(b.start);
                w.u(b.end);
                w.n(b.insn_count);
                w.n(b.succs.len());
                for &s in &b.succs {
                    w.u(s);
                }
                w.b(b.exit as u8);
            }
            w.b(f.may_return as u8);
        }
        // Addresses near each other: store the differences (small varints).
        w.n(self.xrefs.len());
        let mut prev = 0u64;
        for x in &self.xrefs {
            w.i(x.from.wrapping_sub(prev));
            w.i(x.func.wrapping_sub(x.from));
            w.i(x.to.wrapping_sub(x.from));
            w.b(x.kind as u8);
            prev = x.from;
        }
        w.n(self.import_slots.len());
        for (&k, &v) in &self.import_slots {
            w.u(k);
            w.n(v);
        }
        w.n(self.jump_tables.len());
        for j in &self.jump_tables {
            w.u(j.jump);
            w.u(j.table);
            w.n(j.targets.len());
            for &t in &j.targets {
                w.u(t);
            }
        }
        w.n(self.total_insns);
        w.n(self.warnings.len());
        for s in &self.warnings {
            w.s(s);
        }
        // One entry per instruction: sorted, as (gap, owner change) varints.
        let mut owner: Vec<(u64, u64)> = self.owner.iter().map(|(&k, &v)| (k, v)).collect();
        owner.sort_unstable();
        w.n(owner.len());
        let (mut pk, mut pv) = (0u64, 0u64);
        for (k, v) in owner {
            w.u(k.wrapping_sub(pk));
            w.i(v.wrapping_sub(pv));
            (pk, pv) = (k, v);
        }
        w.n(self.symbol_names.len());
        for (&k, v) in &self.symbol_names {
            w.u(k);
            w.s(v);
        }
        w.0
    }

    /// Decode a cache file. None if it's from another version or damaged;
    /// the caller then analyzes again.
    pub fn from_cache_bytes(data: &[u8]) -> Option<Analysis> {
        let mut r = CacheReader { d: data, at: 0 };
        if r.take(8)? != CACHE_MAGIC {
            return None;
        }
        let mut a = Analysis::default();
        for _ in 0..r.count()? {
            let addr = r.u()?;
            let name = r.s()?;
            let source = match r.b()? {
                0 => Source::Symbol,
                1 => Source::Entry,
                2 => Source::Unwind,
                3 => Source::Call,
                4 => Source::Pointer,
                5 => Source::Prologue,
                _ => return None,
            };
            let end = r.u()?;
            let insn_count = r.n()?;
            let calls = (0..r.count()?).map(|_| r.u()).collect::<Option<Vec<_>>>()?;
            let import_calls = (0..r.count()?).map(|_| r.s()).collect::<Option<Vec<_>>>()?;
            let thunk_of = match r.u()? {
                u64::MAX => None,
                t => Some(usize::try_from(t).ok()?),
            };
            let mut blocks = Vec::new();
            for _ in 0..r.count()? {
                let start = r.u()?;
                let end = r.u()?;
                let insn_count = r.n()?;
                let succs = (0..r.count()?).map(|_| r.u()).collect::<Option<Vec<_>>>()?;
                let exit = match r.b()? {
                    0 => BlockExit::FallThrough,
                    1 => BlockExit::Jump,
                    2 => BlockExit::CondJump,
                    3 => BlockExit::Switch,
                    4 => BlockExit::Return,
                    5 => BlockExit::Leave,
                    _ => return None,
                };
                blocks.push(Block {
                    start,
                    end,
                    insn_count,
                    succs,
                    exit,
                });
            }
            let may_return = r.b()? != 0;
            a.functions.insert(
                addr,
                Function {
                    addr,
                    name,
                    source,
                    end,
                    insn_count,
                    calls,
                    import_calls,
                    thunk_of,
                    blocks,
                    may_return,
                },
            );
        }
        let mut prev = 0u64;
        for _ in 0..r.count()? {
            let from = prev.wrapping_add(r.i()?);
            let func = from.wrapping_add(r.i()?);
            let to = from.wrapping_add(r.i()?);
            prev = from;
            let kind = match r.b()? {
                0 => RefKind::Call,
                1 => RefKind::TailCall,
                2 => RefKind::ImportCall,
                3 => RefKind::ImportJump,
                4 => RefKind::Data,
                5 => RefKind::Address,
                _ => return None,
            };
            a.xrefs.push(XRef {
                from,
                func,
                to,
                kind,
            });
        }
        for _ in 0..r.count()? {
            let k = r.u()?;
            a.import_slots.insert(k, r.n()?);
        }
        for _ in 0..r.count()? {
            let (jump, table) = (r.u()?, r.u()?);
            let targets = (0..r.count()?).map(|_| r.u()).collect::<Option<Vec<_>>>()?;
            a.jump_tables.push(JumpTable {
                jump,
                table,
                targets,
            });
        }
        a.total_insns = r.n()?;
        a.warnings = (0..r.count()?).map(|_| r.s()).collect::<Option<Vec<_>>>()?;
        let (mut pk, mut pv) = (0u64, 0u64);
        let n = r.count()?;
        a.owner.reserve(n);
        for _ in 0..n {
            pk = pk.wrapping_add(r.u()?);
            pv = pv.wrapping_add(r.i()?);
            a.owner.insert(pk, pv);
        }
        for _ in 0..r.count()? {
            let k = r.u()?;
            a.symbol_names.insert(k, r.s()?);
        }
        (r.at == data.len()).then_some(a)
    }
}

struct CacheWriter(Vec<u8>);

impl CacheWriter {
    /// LEB128 varint.
    fn u(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }
    /// A difference that may be negative (wrapping), zigzag-encoded.
    fn i(&mut self, v: u64) {
        let v = v as i64;
        self.u(((v << 1) ^ (v >> 63)) as u64);
    }
    fn n(&mut self, v: usize) {
        self.u(v as u64);
    }
    fn b(&mut self, v: u8) {
        self.0.push(v);
    }
    fn s(&mut self, v: &str) {
        self.n(v.len());
        self.0.extend_from_slice(v.as_bytes());
    }
}

struct CacheReader<'a> {
    d: &'a [u8],
    at: usize,
}

impl CacheReader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.d.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn u(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.b()?;
            v |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Some(v);
            }
        }
        None
    }
    fn i(&mut self) -> Option<u64> {
        let z = self.u()?;
        Some(((z >> 1) as i64 ^ -((z & 1) as i64)) as u64)
    }
    fn n(&mut self) -> Option<usize> {
        usize::try_from(self.u()?).ok()
    }
    /// A length that must fit in what's left (so a damaged file can't ask
    /// for a huge allocation or loop for long).
    fn count(&mut self) -> Option<usize> {
        let n = self.n()?;
        (n <= self.d.len() - self.at).then_some(n)
    }
    fn b(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn s(&mut self) -> Option<String> {
        let n = self.count()?;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
}
