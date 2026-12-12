//! Function discovery, naming and cross-references on hand-assembled programs.

mod common;
use common::{build_pe, Asm, MiniDecoder, IMAGE_BASE};
use rekit::analysis::{self, Limits, RefKind, Source};
use rekit::binary::{self, Arch, Binary, Format, Import, Section};
use rekit::decode::InsnDecoder;

const B: u64 = IMAGE_BASE;

/// .text is file 0x400..0x600 at VA B+0x1000.
fn game_pe() -> Vec<u8> {
    let mut f = build_pe();
    f[0x900..0x900 + 15].copy_from_slice(b"PLAYER 1 READY\0"); // in .edata, VA B+0x3100
    let mut a = Asm {
        buf: &mut f[0x400..0x600],
        base: B + 0x1000,
    };
    // GameMain (exported, also the entry point)
    a.bytes(B + 0x1000, &[0x55]); //                    push rbp
    a.bytes(B + 0x1001, &[0x48, 0x89, 0xe5]); //        mov rbp, rsp
    a.rel(B + 0x1004, &[0x48, 0x8d, 0x0d], B + 0x3100); // lea rcx, ["PLAYER 1 READY"]
    a.rel(B + 0x100b, &[0x48, 0x8d, 0x15], B + 0x10a0); // lea rdx, [callback]  (function pointer)
    a.rel(B + 0x1012, &[0xe8], B + 0x1040); //          call sub_1040
    a.rel(B + 0x1017, &[0xe8], B + 0x1080); //          call j_USER32!#5
    a.rel(B + 0x101c, &[0xff, 0x15], B + 0x20a0); //    call [ExitProcess]   (never returns)
    a.bytes(B + 0x1022, &[0xd6, 0xd6]); //              garbage: must NOT be decoded
                                        // sub_1040: a branch, a return, and a tail call
    a.bytes(B + 0x1040, &[0x74, 0x03, 0x90, 0x90, 0xc3]); // je +3; nop; nop; ret
    a.rel(B + 0x1045, &[0xe9], B + 0x1080); //          jmp j_USER32!#5   (tail call)
                                            // import thunk
    a.rel(B + 0x1080, &[0xff, 0x25], B + 0x2110); //    jmp [USER32!#5]
                                                  // callback, only referenced by address
    a.bytes(B + 0x10a0, &[0x90, 0xc3]);
    // never referenced: found by its prologue after int3 padding
    a.bytes(B + 0x10bf, &[0xcc, 0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    f
}

fn analyze(bin: &Binary, data: &[u8]) -> analysis::Analysis {
    analysis::analyze(bin, data, &MiniDecoder, Limits::default()).expect("analyze")
}

#[test]
fn discovers_functions_by_every_route() {
    let f = game_pe();
    let bin = binary::parse(&f).unwrap();
    let an = analyze(&bin, &f);
    let got: Vec<_> = an
        .functions
        .values()
        .map(|f| (f.addr - B, f.name.as_str(), f.source))
        .collect();
    assert_eq!(
        got,
        vec![
            (0x1000, "GameMain", Source::Symbol),
            (0x1040, "sub_140001040", Source::Call),
            (0x1080, "j_USER32!#5", Source::Call),
            (0x10a0, "sub_1400010a0", Source::Pointer),
            (0x10c0, "sub_1400010c0", Source::Prologue),
        ]
    );
    assert!(
        an.warnings.is_empty(),
        "the garbage after ExitProcess was decoded: {:?}",
        an.warnings
    );
}

#[test]
fn function_extents_calls_and_imports() {
    let f = game_pe();
    let bin = binary::parse(&f).unwrap();
    let an = analyze(&bin, &f);
    let main = &an.functions[&(B + 0x1000)];
    assert_eq!(main.insn_count, 7);
    assert_eq!(main.size(), 0x22, "stops at the no-return ExitProcess call");
    assert_eq!(main.calls, vec![B + 0x1040, B + 0x1080]);
    assert_eq!(main.import_calls, vec!["KERNEL32!ExitProcess".to_string()]);
    let sub = &an.functions[&(B + 0x1040)];
    assert_eq!(sub.insn_count, 5);
    assert_eq!(sub.calls, vec![B + 0x1080], "tail call recorded as a call");
    assert!(an.functions[&(B + 0x1080)].thunk_of.is_some());
    assert_eq!(
        an.function_containing(B + 0x1043).map(|f| f.addr),
        Some(B + 0x1040)
    );
}

#[test]
fn xrefs_to_import_include_its_thunk_callers() {
    let f = game_pe();
    let bin = binary::parse(&f).unwrap();
    let an = analyze(&bin, &f);
    let targets = analysis::resolve_query(&bin, &f, &an, "USER32!#5");
    assert_eq!(targets.len(), 2, "{targets:?}"); // the IAT slot + the thunk
    let mut refs: Vec<_> = targets
        .iter()
        .flat_map(|t| an.xrefs_to(t.start, t.end))
        .map(|x| (x.from - B, x.kind))
        .collect();
    refs.sort_by_key(|r| r.0);
    assert_eq!(
        refs,
        vec![
            (0x1017, RefKind::Call),
            (0x1045, RefKind::TailCall),
            (0x1080, RefKind::ImportJump)
        ]
    );
}

#[test]
fn xrefs_to_string_text() {
    let f = game_pe();
    let bin = binary::parse(&f).unwrap();
    let an = analyze(&bin, &f);
    let targets = analysis::resolve_query(&bin, &f, &an, "player 1");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].start, B + 0x3100);
    let refs = an.xrefs_to(targets[0].start, targets[0].end);
    assert_eq!(refs.len(), 1);
    assert_eq!(
        (refs[0].from, refs[0].func, refs[0].kind),
        (B + 0x1004, B + 0x1000, RefKind::Address)
    );
}

#[test]
fn disasm_comments_name_imports_functions_and_strings() {
    let f = game_pe();
    let bin = binary::parse(&f).unwrap();
    let an = analyze(&bin, &f);
    let at = |va: u64| {
        let off = bin.addr_to_offset(va).unwrap() as usize;
        MiniDecoder.decode(&f[off..off + 16], va, 64).unwrap()
    };
    let d = |va| rekit::disasm::describe(&bin, Some(&an), &f, &at(va));
    assert_eq!(d(B + 0x1004).as_deref(), Some("\"PLAYER 1 READY\""));
    assert_eq!(d(B + 0x1012).as_deref(), Some("sub_140001040"));
    assert_eq!(d(B + 0x1017).as_deref(), Some("j_USER32!#5"));
    assert_eq!(d(B + 0x101c).as_deref(), Some("KERNEL32!ExitProcess"));
}

#[test]
fn prologue_scan_can_be_disabled() {
    let f = game_pe();
    let bin = binary::parse(&f).unwrap();
    let an = analysis::analyze(
        &bin,
        &f,
        &MiniDecoder,
        Limits {
            prologue_scan: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!an.functions.contains_key(&(B + 0x10c0)));
    assert_eq!(an.functions.len(), 4);
}

/// A stripped Linux-style program: _start passes main to __libc_start_main,
/// main calls printf through its PLT stub.
#[test]
fn elf_style_main_and_plt_naming() {
    let mut data = vec![0u8; 0x100];
    let mut a = Asm {
        buf: &mut data,
        base: 0x1000,
    };
    a.bytes(0x1000, &[0xf3, 0x0f, 0x1e, 0xfa]); //       endbr64
    a.rel(0x1004, &[0x48, 0x8d, 0x3d], 0x1030); //      lea rdi, [main]
    a.rel(0x100b, &[0xff, 0x15], 0x3000); //            call [__libc_start_main]
    a.bytes(0x1011, &[0xd6]); //                        never reached
    a.bytes(0x1020, &[0xf3, 0x0f, 0x1e, 0xfa]); //       printf@plt: endbr64
    a.rel(0x1024, &[0xff, 0x25], 0x3008); //            jmp [printf]
    a.rel(0x1030, &[0xe8], 0x1020); //                  main: call printf@plt
    a.bytes(0x1035, &[0xc3]); //                        ret

    let mut bin = Binary::empty(Format::Elf, data.len() as u64);
    bin.arch = Arch::X86_64;
    bin.bits = 64;
    bin.entry = Some(0x1000);
    bin.sections.push(Section {
        name: ".text".into(),
        addr: 0x1000,
        vsize: 0x100,
        offset: 0,
        size: 0x100,
        readable: true,
        writable: false,
        executable: true,
    });
    bin.imports.push(Import {
        library: "libc.so.6".into(),
        name: "__libc_start_main".into(),
        slot: Some(0x3000),
    });
    bin.imports.push(Import {
        library: "libc.so.6".into(),
        name: "printf".into(),
        slot: Some(0x3008),
    });

    let an = analyze(&bin, &data);
    let names: Vec<_> = an
        .functions
        .values()
        .map(|f| (f.addr, f.name.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            (0x1000, "sub_1000"),
            (0x1020, "printf@plt"),
            (0x1030, "main")
        ]
    );
    assert!(an.warnings.is_empty(), "{:?}", an.warnings);

    let t = analysis::resolve_query(&bin, &data, &an, "printf");
    let callers: Vec<_> = t
        .iter()
        .flat_map(|t| an.xrefs_to(t.start, t.end))
        .filter(|x| x.kind == RefKind::Call)
        .map(|x| x.func)
        .collect();
    assert_eq!(callers, vec![0x1030]);
}

/// gcc's frame_dummy: `endbr64; jmp register_tm_clones`, where the target sits
/// *before* it and nothing else calls it. That jump is a tail call, not more
/// of frame_dummy's body.
#[test]
fn backward_jump_is_a_tail_call_into_a_new_function() {
    let mut data = vec![0u8; 0x60];
    let mut a = Asm {
        buf: &mut data,
        base: 0x1000,
    };
    a.bytes(0x1000, &[0x90, 0x90, 0xc3]); //          register_tm_clones (uncalled)
    a.bytes(0x1040, &[0xf3, 0x0f, 0x1e, 0xfa]); //     frame_dummy: endbr64
    a.rel(0x1044, &[0xe9], 0x1000); //                jmp register_tm_clones
    let mut bin = Binary::empty(Format::Elf, data.len() as u64);
    bin.arch = Arch::X86_64;
    bin.sections.push(Section {
        name: ".text".into(),
        addr: 0x1000,
        vsize: 0x60,
        offset: 0,
        size: 0x60,
        readable: true,
        writable: false,
        executable: true,
    });
    bin.symbols.push(rekit::binary::Symbol {
        name: "frame_dummy".into(),
        addr: 0x1040,
        size: 0,
        is_function: true,
    });
    let an = analysis::analyze(
        &bin,
        &data,
        &MiniDecoder,
        Limits {
            prologue_scan: false,
            ..Default::default()
        },
    )
    .unwrap();
    let fd = &an.functions[&0x1040];
    assert_eq!((fd.insn_count, fd.size()), (2, 9));
    assert_eq!(fd.calls, vec![0x1000]);
    assert_eq!(an.functions[&0x1000].insn_count, 3);
}

#[test]
fn analysis_survives_hostile_code() {
    // Self-loops, jumps outside the section, and a call to itself must terminate.
    let mut data = vec![0x90u8; 0x40];
    let mut a = Asm {
        buf: &mut data,
        base: 0x1000,
    };
    a.bytes(0x1000, &[0xeb, 0xfe]); //            jmp $ (infinite loop)
    a.rel(0x1010, &[0xe8], 0x1010); //            call self
    a.rel(0x1015, &[0xe9], 0xdead_0000); //       jmp outside
    a.rel(0x1020, &[0xe8], 0x1010);
    a.bytes(0x1025, &[0x74, 0x80]); //            jcc backwards out of section
    let mut bin = Binary::empty(Format::Elf, data.len() as u64);
    bin.arch = Arch::X86_64;
    bin.entry = Some(0x1000);
    bin.sections.push(Section {
        name: ".text".into(),
        addr: 0x1000,
        vsize: 0x40,
        offset: 0,
        size: 0x40,
        readable: true,
        writable: false,
        executable: true,
    });
    bin.symbols.push(rekit::binary::Symbol {
        name: "f".into(),
        addr: 0x1020,
        size: 0,
        is_function: true,
    });
    let an = analyze(&bin, &data);
    assert!(an.functions.contains_key(&0x1000));
    assert!(an.functions.contains_key(&0x1010));
    assert!(an.functions.contains_key(&0x1020));
}

// ---------------------------------------------------------------- switches & CFG

use rekit::analysis::BlockExit;

/// .text at `base+0x1000` (file 0..0x200), read-only data at `base+0x2000` (file 0x200..0x400).
fn two_section_bin(format: Format, base: u64) -> Binary {
    let mut bin = Binary::empty(format, 0x400);
    bin.arch = Arch::X86_64;
    bin.bits = 64;
    bin.image_base = if format == Format::Pe { base } else { 0 };
    let sec = |name: &str, addr: u64, offset: u64, exec: bool| Section {
        name: name.into(),
        addr,
        vsize: 0x200,
        offset,
        size: 0x200,
        readable: true,
        writable: false,
        executable: exec,
    };
    bin.sections.push(sec(".text", base + 0x1000, 0, true));
    bin.sections
        .push(sec(".rodata", base + 0x2000, 0x200, false));
    bin.symbols.push(rekit::binary::Symbol {
        name: "dispatch".into(),
        addr: base + 0x1000,
        size: 0,
        is_function: true,
    });
    bin
}

fn no_scan(bin: &Binary, data: &[u8]) -> analysis::Analysis {
    analysis::analyze(
        bin,
        data,
        &MiniDecoder,
        Limits {
            prologue_scan: false,
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn gcc_pic_switch_table_and_cfg() {
    let mut data = vec![0u8; 0x400];
    {
        let mut a = Asm {
            buf: &mut data[..0x200],
            base: 0x1000,
        };
        a.bytes(0x1000, &[0x83, 0xf8, 0x03]); //            cmp eax, 3
        a.bytes(0x1003, &[0x77, 0x3b]); //                  ja default (0x1040)
        a.rel(0x1005, &[0x48, 0x8d, 0x15], 0x2000); //      lea rdx, [table]
        a.bytes(0x100c, &[0x48, 0x63, 0x04, 0x82]); //      movsxd rax, [rdx+rax*4]
        a.bytes(0x1010, &[0x48, 0x01, 0xd0]); //            add rax, rdx
        a.bytes(0x1013, &[0xff, 0xe0]); //                  jmp rax
        for case in [0x1020, 0x1024, 0x1028, 0x102c, 0x1040] {
            a.bytes(case, &[0xc3]);
        }
    }
    // table: 4 cases + a 5th plausible entry that the bound (cmp 3 -> 4 entries) must exclude
    for (n, t) in [0x1020i64, 0x1024, 0x1028, 0x102c, 0x1040]
        .iter()
        .enumerate()
    {
        let o = 0x200 + n * 4;
        data[o..o + 4].copy_from_slice(&((t - 0x2000) as i32).to_le_bytes());
    }
    let bin = two_section_bin(Format::Elf, 0);
    let an = no_scan(&bin, &data);
    assert_eq!(an.jump_tables.len(), 1);
    assert_eq!(an.jump_tables[0].table, 0x2000);
    assert_eq!(
        an.jump_tables[0].targets,
        vec![0x1020, 0x1024, 0x1028, 0x102c]
    );

    let f = &an.functions[&0x1000];
    assert_eq!(f.insn_count, 11);
    let shape: Vec<_> = f
        .blocks
        .iter()
        .map(|b| (b.start, b.exit, b.succs.clone()))
        .collect();
    assert_eq!(
        shape,
        vec![
            (0x1000, BlockExit::CondJump, vec![0x1040, 0x1005]),
            (
                0x1005,
                BlockExit::Switch,
                vec![0x1020, 0x1024, 0x1028, 0x102c]
            ),
            (0x1020, BlockExit::Return, vec![]),
            (0x1024, BlockExit::Return, vec![]),
            (0x1028, BlockExit::Return, vec![]),
            (0x102c, BlockExit::Return, vec![]),
            (0x1040, BlockExit::Return, vec![]),
        ]
    );
    assert_eq!(f.blocks[1].insn_count, 4);
}

#[test]
fn msvc_rva_switch_table() {
    let mut data = vec![0u8; 0x400];
    {
        let mut a = Asm {
            buf: &mut data[..0x200],
            base: B + 0x1000,
        };
        a.bytes(B + 0x1000, &[0x83, 0xf8, 0x02]); //                  cmp eax, 2
        a.bytes(B + 0x1003, &[0x77, 0x3b]); //                        ja default
        a.rel(B + 0x1005, &[0x48, 0x8d, 0x15], B); //                 lea rdx, [__ImageBase]
        a.bytes(B + 0x100c, &[0x8b, 0x84, 0x8a, 0x00, 0x20, 0, 0]); // mov eax, [rdx+rcx*4+0x2000]
        a.bytes(B + 0x1013, &[0x48, 0x01, 0xd0]); //                  add rax, rdx
        a.bytes(B + 0x1016, &[0xff, 0xe0]); //                        jmp rax
        for case in [0x1020u64, 0x1024, 0x1028, 0x1040] {
            a.bytes(B + case, &[0xc3]);
        }
    }
    for (n, rva) in [0x1020u32, 0x1024, 0x1028, 0x1040].iter().enumerate() {
        data[0x200 + n * 4..0x204 + n * 4].copy_from_slice(&rva.to_le_bytes());
    }
    let bin = two_section_bin(Format::Pe, B);
    let an = no_scan(&bin, &data);
    assert_eq!(an.jump_tables.len(), 1, "{:?}", an.jump_tables);
    assert_eq!(
        an.jump_tables[0].targets,
        vec![B + 0x1020, B + 0x1024, B + 0x1028]
    );
}

#[test]
fn absolute_pointer_switch_table() {
    let mut data = vec![0u8; 0x400];
    {
        let mut a = Asm {
            buf: &mut data[..0x200],
            base: 0x1000,
        };
        a.bytes(0x1000, &[0x83, 0xf8, 0x01]); //                    cmp eax, 1
        a.bytes(0x1003, &[0x77, 0x3b]); //                          ja default
        a.bytes(0x1005, &[0xff, 0x24, 0xc5, 0x00, 0x20, 0, 0]); //  jmp [rax*8+0x2000]
        a.bytes(0x1020, &[0xc3]);
        a.bytes(0x1030, &[0x90, 0xc3]);
        a.bytes(0x1040, &[0xc3]);
    }
    data[0x200..0x208].copy_from_slice(&0x1020u64.to_le_bytes());
    data[0x208..0x210].copy_from_slice(&0x1030u64.to_le_bytes());
    data[0x210..0x218].copy_from_slice(&0x1040u64.to_le_bytes()); // beyond the bound
    let an = no_scan(&two_section_bin(Format::Elf, 0), &data);
    assert_eq!(an.jump_tables[0].targets, vec![0x1020, 0x1030]);
    assert_eq!(an.functions[&0x1000].insn_count, 3 + 1 + 2 + 1);
}

#[test]
fn bogus_table_is_rejected() {
    let mut data = vec![0u8; 0x400];
    {
        let mut a = Asm {
            buf: &mut data[..0x200],
            base: 0x1000,
        };
        a.rel(0x1000, &[0x48, 0x8d, 0x15], 0x2000);
        a.bytes(
            0x1007,
            &[0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0],
        );
    }
    // entries point outside .text
    data[0x200..0x204].copy_from_slice(&0x7fff_0000i32.to_le_bytes());
    let an = no_scan(&two_section_bin(Format::Elf, 0), &data);
    assert!(an.jump_tables.is_empty());
    assert_eq!(
        an.functions[&0x1000].blocks.last().unwrap().exit,
        BlockExit::Leave
    );
}

#[test]
fn blocks_split_at_branch_targets_and_loops() {
    // 0x1000: nop; 0x1001: nop (loop head, target of the jcc); 0x1002: jne 0x1001; 0x1004: ret
    let mut data = vec![0u8; 0x400];
    data[0..5].copy_from_slice(&[0x90, 0x90, 0x75, 0xfd, 0xc3]);
    let an = no_scan(&two_section_bin(Format::Elf, 0), &data);
    let shape: Vec<_> = an.functions[&0x1000]
        .blocks
        .iter()
        .map(|b| (b.start, b.end, b.exit, b.succs.clone()))
        .collect();
    assert_eq!(
        shape,
        vec![
            (0x1000, 0x1001, BlockExit::FallThrough, vec![0x1001]),
            (0x1001, 0x1004, BlockExit::CondJump, vec![0x1001, 0x1004]),
            (0x1004, 0x1005, BlockExit::Return, vec![]),
        ]
    );
}

/// Internal functions that never return (like bash's `fatal_error`) must end
/// their callers' paths, or the walker runs into whatever bytes follow.
#[test]
fn infers_internal_no_return_functions() {
    let mut data = vec![0u8; 0x400];
    {
        let mut a = Asm {
            buf: &mut data[..0x200],
            base: 0x1000,
        };
        a.rel(0x1000, &[0xe8], 0x1010); //  A: call fatal
        a.bytes(0x1005, &[0xd6]); //           garbage that must not be decoded
        a.bytes(0x1010, &[0x90, 0xcc]); //  fatal: nop; int3  (no return path)
        a.rel(0x1020, &[0xe9], 0x1010); //  die: jmp fatal   (tail call to a no-return function)
        a.rel(0x1030, &[0xe8], 0x1020); //  D: call die
        a.bytes(0x1035, &[0xd6]);
    }
    let mut bin = two_section_bin(Format::Elf, 0);
    bin.symbols.push(rekit::binary::Symbol {
        name: "D".into(),
        addr: 0x1030,
        size: 0,
        is_function: true,
    });
    let an = no_scan(&bin, &data);
    assert!(an.warnings.is_empty(), "{:?}", an.warnings);
    assert!(!an.functions[&0x1010].may_return);
    assert!(
        !an.functions[&0x1020].may_return,
        "tail call to a no-return function"
    );
    assert_eq!(an.functions[&0x1000].insn_count, 1);
    assert_eq!(an.functions[&0x1030].insn_count, 1);
    assert_eq!(an.functions[&0x1000].blocks[0].exit, BlockExit::Leave);
}

/// With an exact range from unwind info, a function never grows past it.
#[test]
fn unwind_range_limits_the_walk() {
    let mut data = vec![0u8; 0x400];
    data[0..6].copy_from_slice(&[0x90, 0x90, 0x90, 0x90, 0x90, 0xc3]); // 6 bytes, but FDE says 3
    let mut bin = two_section_bin(Format::Elf, 0);
    bin.func_hints.push(rekit::binary::FuncHint {
        addr: 0x1000,
        end: Some(0x1003),
        source: "eh_frame",
    });
    let an = no_scan(&bin, &data);
    assert_eq!(an.functions[&0x1000].size(), 3);
}

#[test]
fn project_names_flow_into_analysis_and_disasm_comments() {
    let f = game_pe();
    let bin = binary::parse(&f).unwrap();
    let mut an = analyze(&bin, &f);
    let mut p = rekit::project::Project::default();
    p.names.insert(B + 0x1040, "update_score".into());
    p.names.insert(B + 0x3100, "ready_msg".into()); // not a function: becomes a label
    p.apply(&mut an);
    assert_eq!(an.functions[&(B + 0x1040)].name, "update_score");
    assert_eq!(
        an.function_named("update_score").map(|f| f.addr),
        Some(B + 0x1040)
    );
    let at = |va: u64| {
        let off = bin.addr_to_offset(va).unwrap() as usize;
        MiniDecoder.decode(&f[off..off + 16], va, 64).unwrap()
    };
    assert_eq!(
        rekit::disasm::describe(&bin, Some(&an), &f, &at(B + 0x1012)).as_deref(),
        Some("update_score")
    );
    assert_eq!(
        rekit::disasm::describe(&bin, Some(&an), &f, &at(B + 0x1004)).as_deref(),
        Some("ready_msg")
    );
}
