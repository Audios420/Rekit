//! The instruction-decoder interface the analysis engine is written against.
//!
//! Analysis only needs a few facts per instruction: its length, how it changes
//! control flow, where a branch goes, and which address it reads or takes. Any
//! decoder that can report those plugs in here: the iced-x86 backend
//! (`--features disasm`), or a tiny test decoder.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Flow {
    /// Falls through to the next instruction.
    #[default]
    Next,
    /// `call rel32`: target in `Insn::target`.
    Call,
    /// `jmp rel`: target in `Insn::target`.
    Jump,
    /// `jcc rel`: both target and fall-through.
    CondJump,
    /// `call [mem]` / `call reg`. If through memory, the address is `Insn::mem_ref`.
    IndirectCall,
    /// `jmp [mem]` / `jmp reg` (import thunks, jump tables, tail calls).
    IndirectJump,
    Return,
    /// Execution does not continue: int3, hlt, ud2.
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Insn {
    pub addr: u64,
    pub len: usize,
    pub flow: Flow,
    /// Direct branch / call destination.
    pub target: Option<u64>,
    /// An absolute address the instruction reads, writes or takes
    /// (RIP-relative memory, absolute memory, or an address-sized immediate).
    pub mem_ref: Option<u64>,
    /// `lea`: takes an address rather than reading memory (function pointers, strings).
    pub is_lea: bool,
    /// `cmp reg, imm`: the immediate. A switch's bounds check before its jump table.
    pub cmp_imm: Option<u64>,
    /// A memory operand with an index register, `[base + index*scale + disp]`:
    /// (disp, scale). Jump tables are read this way.
    pub indexed: Option<(u64, u8)>,
}

pub trait InsnDecoder {
    /// Decode one instruction from `bytes`, which start at virtual address `addr`.
    /// Returns `None` for invalid or unsupported encodings.
    fn decode(&self, bytes: &[u8], addr: u64, bitness: u32) -> Option<Insn>;
}

#[cfg(feature = "disasm")]
pub use iced_backend::IcedDecoder;

#[cfg(feature = "disasm")]
mod iced_backend {
    use super::{Flow, Insn, InsnDecoder};
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

    /// Production decoder: full x86 / x86-64 coverage via iced-x86.
    pub struct IcedDecoder;

    impl InsnDecoder for IcedDecoder {
        fn decode(&self, bytes: &[u8], addr: u64, bitness: u32) -> Option<Insn> {
            let mut d = Decoder::with_ip(bitness, bytes, addr, DecoderOptions::NONE);
            if !d.can_decode() {
                return None;
            }
            let i = d.decode();
            if i.is_invalid() {
                return None;
            }
            let mut target = match i.near_branch_target() {
                0 => None,
                t => Some(t),
            };
            if bitness == 16 {
                // 16-bit addresses are segment << 16 | offset: a near branch
                // stays in its segment, a far one names the segment.
                target = target.map(|t| (addr & !0xffff) | (t & 0xffff));
                if matches!(i.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32) {
                    let seg = (u64::from(i.far_branch_selector())
                        + crate::binary::mz::DOS_LOAD_SEG)
                        & 0xffff;
                    let off = if i.op0_kind() == OpKind::FarBranch16 {
                        u64::from(i.far_branch16())
                    } else {
                        u64::from(i.far_branch32()) & 0xffff
                    };
                    target = Some((seg << 16) | off);
                }
            }
            let flow = match i.flow_control() {
                FlowControl::Next | FlowControl::XbeginXabortXend => match i.mnemonic() {
                    Mnemonic::Hlt => Flow::Stop,
                    _ => Flow::Next,
                },
                FlowControl::UnconditionalBranch => Flow::Jump,
                FlowControl::ConditionalBranch => Flow::CondJump,
                FlowControl::IndirectBranch => Flow::IndirectJump,
                FlowControl::Call => Flow::Call,
                FlowControl::IndirectCall => Flow::IndirectCall,
                FlowControl::Return => Flow::Return,
                FlowControl::Interrupt => match i.mnemonic() {
                    Mnemonic::Int3 => Flow::Stop,
                    _ => Flow::Next,
                },
                FlowControl::Exception => Flow::Stop,
            };
            let mut mem_ref = None;
            let mut indexed = None;
            let mut cmp_imm = None;
            for op in 0..i.op_count() {
                match i.op_kind(op) {
                    OpKind::Memory => {
                        if i.memory_index() != Register::None {
                            indexed =
                                Some((i.memory_displacement64(), i.memory_index_scale() as u8));
                        }
                        if i.is_ip_rel_memory_operand() {
                            mem_ref = Some(i.ip_rel_memory_address());
                        } else if i.memory_base() == Register::None
                            && i.memory_index() == Register::None
                        {
                            mem_ref = Some(i.memory_displacement64());
                        }
                    }
                    OpKind::Immediate8
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate16
                        if i.mnemonic() == Mnemonic::Cmp =>
                    {
                        cmp_imm = Some(i.immediate(op));
                    }
                    OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                        if i.mnemonic() == Mnemonic::Cmp {
                            cmp_imm = Some(i.immediate(op));
                        } else if mem_ref.is_none() {
                            mem_ref = Some(i.immediate(op));
                        }
                    }
                    _ => {}
                }
            }
            if bitness == 16 {
                // Memory operands are relative to a segment register whose
                // value isn't known here, and 16-bit immediates are rarely addresses.
                mem_ref = None;
            }
            Some(Insn {
                addr,
                len: i.len(),
                flow,
                target,
                mem_ref,
                is_lea: i.mnemonic() == Mnemonic::Lea,
                cmp_imm,
                indexed,
            })
        }
    }
}
