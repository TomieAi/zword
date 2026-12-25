//! Scalar effects for 32-bit x86, including explicit FS and GS memory
//! operands and, from IR schema 62, legacy SSE scalar floating point,
//! from IR schema 63, the x87 floating-point stack, from IR schema 64,
//! legacy SSE packed operations, from IR schema 65, one-operand
//! multiply and divide, the string instructions and LAHF, from IR
//! schema 66, the remaining legacy packed SSE operations and, from IR
//! schema 67, the integer and legacy remainder: rotates, double
//! shifts, bit tests, BSWAP, XADD and CMPXCHG, segment selector
//! transfers, the x87 environment and state forms, PUSHFD and POPFD,
//! CPUID and RDTSC, LOOP and JECXZ, INT and UD2, PUSHAD and POPAD,
//! ENTER, XLAT and the flag and hint forms and, from IR schema 68,
//! the extension remainder: 128-bit VEX packed forms, XGETBV, the
//! SSE4.2 packed string compares, memory XCHG, PUSHFD/POPFD and
//! PUSHAD/POPAD, and an ignored REP/REPNE prefix.

use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind,
    Register,
};

use super::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, FlagRule,
    I386_ABI_IR_SCHEMA_VERSION, I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION,
    I386_INTEGER_IR_SCHEMA_VERSION, I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION,
    I386_PACKED_REMAINDER_IR_SCHEMA_VERSION, I386_SEGMENT_IR_SCHEMA_VERSION,
    I386_SSE_PACKED_IR_SCHEMA_VERSION, I386_SSE_SCALAR_IR_SCHEMA_VERSION,
    I386_WIDE_STRING_IR_SCHEMA_VERSION, I386_X87_IR_SCHEMA_VERSION, InstructionIr, LiftStatus,
    Location, PackedBinaryOp, RegisterSlice, SelectCondition, Value, X86BitCountOp, X86BitUpdate,
    X86Flag, X86FloatOp, X86Repeat, X86StringOp, X86SystemOp, X87Op, binary, binary_constant,
    decode_hex_into, location_bits, opaque, operand_immediate, read, unsupported, x86_core,
};
use crate::analysis::InstructionRecord;

#[path = "x86_32_arithmetic.rs"]
mod arithmetic;

pub(super) fn lift_record(record: &InstructionRecord, schema_version: u32) -> InstructionIr {
    lift_record_with_leavew(record, schema_version, false)
}

pub(super) fn lift_record_with_leavew(
    record: &InstructionRecord,
    schema_version: u32,
    leavew: bool,
) -> InstructionIr {
    let mut bytes = [0; 15];
    let Some(length) = decode_hex_into(&record.bytes, &mut bytes) else {
        return opaque(record, "invalid source byte encoding");
    };
    if length == 0 || length > bytes.len() || length != record.size as usize {
        return opaque(
            record,
            "source byte length does not match instruction record",
        );
    }
    let instruction =
        Decoder::with_ip(32, &bytes[..length], record.address, DecoderOptions::NONE).decode();
    if instruction.is_invalid()
        || instruction.len() != length
        || record.address > u64::from(u32::MAX)
    {
        return opaque(
            record,
            "source bytes do not decode to the recorded 32-bit instruction",
        );
    }
    let (status, effects) = if leavew && super::is_x86_leavew(record, &instruction) {
        (
            LiftStatus::Exact,
            x86_core::leave_with_operand(
                full_register("ebp"),
                full_register("esp"),
                register_slice(Register::BP).expect("BP is a general-purpose register"),
            ),
        )
    } else {
        lift(&instruction, schema_version)
    };
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn lift(instruction: &Instruction, schema_version: u32) -> (LiftStatus, Vec<Effect>) {
    let operands = Operands {
        instruction,
        model_segments: schema_version >= I386_SEGMENT_IR_SCHEMA_VERSION,
    };
    // A LOCK, REP or REPNE prefix on a transfer: the prefix rejection
    // below the flow match never sees it, so gate it here. Before IR
    // schema 67 every prefixed transfer stays opaque, as the sealed
    // legacy schemas record it; from 67 a BND/REPZ transfer lifts as
    // the plain transfer, and a LOCK transfer stays opaque.
    if instruction.flow_control() != FlowControl::Next
        && (instruction.has_lock_prefix()
            || (schema_version < I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION
                && (instruction.has_rep_prefix() || instruction.has_repne_prefix())))
    {
        return unsupported("atomic or repeat prefix semantics are not modeled");
    }
    // LOOP, LOOPE, LOOPNE and JECXZ/JCXZ (IR schema 67) decrement or
    // test the count register before branching, and INT3, INT, INT1
    // and UD2 end the block as traps; both shapes fall outside the
    // flow match below, so they lift first. LOOPE/LOOPNE carry a
    // condition code in iced, so the generic conditional-branch arm
    // excludes them from schema 62: opaque at 62..66, which is what
    // selects row 91 for a graph containing one, while the sealed
    // legacy schemas keep the plain branch they recorded.
    if schema_version >= I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION
        && let Some(effects) = lift_count_branch_or_trap(instruction)
    {
        return (LiftStatus::Exact, effects);
    }
    match instruction.flow_control() {
        FlowControl::ConditionalBranch
            if instruction.condition_code() != ConditionCode::None
                && instruction.op0_kind() == OpKind::NearBranch32
                && !(schema_version >= I386_SSE_SCALAR_IR_SCHEMA_VERSION
                    && matches!(instruction.mnemonic(), Mnemonic::Loope | Mnemonic::Loopne)) =>
        {
            return (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target: direct_target(instruction),
                    condition: Some(format!("{:?}", instruction.condition_code())),
                }],
            );
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            let target = match (instruction.code(), instruction.op0_kind()) {
                (_, OpKind::NearBranch32) => Some(direct_target(instruction)),
                (Code::Jmp_rm32, OpKind::Register | OpKind::Memory) => operands
                    .value(0, 32)
                    .map(|value| ControlTarget::Indirect { value }),
                _ => None,
            };
            return match target {
                Some(target) => (
                    LiftStatus::Exact,
                    vec![Effect::Branch {
                        target,
                        condition: None,
                    }],
                ),
                None => unsupported("branch target is not modeled"),
            };
        }
        FlowControl::Call if instruction.op0_kind() == OpKind::NearBranch32 => {
            return (
                LiftStatus::Partial,
                vec![
                    Effect::Call {
                        target: direct_target(instruction),
                    },
                    Effect::Opaque {
                        reason: "32-bit call stack and ABI effects are not modeled".to_owned(),
                    },
                ],
            );
        }
        // From IR schema 49 a call through a register or memory operand has
        // the shape of the direct call; `crate::x86_32_abi` models both.
        FlowControl::IndirectCall
            if schema_version >= I386_ABI_IR_SCHEMA_VERSION
                && instruction.code() == Code::Call_rm32 =>
        {
            let Some(value) = operands.value(0, 32) else {
                return unsupported("call target operand is not modeled for 32-bit x86");
            };
            return (
                LiftStatus::Partial,
                vec![
                    Effect::Call {
                        target: ControlTarget::Indirect { value },
                    },
                    Effect::Opaque {
                        reason: "32-bit call stack and ABI effects are not modeled".to_owned(),
                    },
                ],
            );
        }
        FlowControl::Return => {
            let stack_pop_bytes = match instruction.code() {
                Code::Retnd => 0,
                Code::Retnd_imm16 => instruction.immediate16(),
                _ => return unsupported("return form is not modeled for 32-bit x86"),
            };
            return (LiftStatus::Exact, vec![Effect::Return { stack_pop_bytes }]);
        }
        FlowControl::Next => {}
        _ => return unsupported("control flow form is not modeled for 32-bit x86"),
    }

    // The integer and legacy remainder, from IR schema 67 only. It
    // runs before the wide/string lift and the prefix rejection
    // because it records its own LOCK forms (XADD, CMPXCHG and the
    // updating bit tests) and PAUSE carries a REP prefix; every form
    // it lifts is one the earlier schemas leave opaque.
    if schema_version >= I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION
        && let Some(effects) = lift_integer_remainder(operands)
    {
        return (LiftStatus::Exact, effects);
    }
    // One-operand multiply/divide, string instructions, LOCK forms,
    // CLD/STD and LAHF, from IR schema 65 only.
    if schema_version >= I386_WIDE_STRING_IR_SCHEMA_VERSION
        && let Some(effects) = lift_wide_string(operands)
    {
        return (LiftStatus::Exact, effects);
    }
    // The extension remainder, from IR schema 68 only. It runs before
    // the prefix rejection because it records the ignored REP/REPNE
    // prefix forms; every form it lifts is one schema 67 leaves
    // opaque.
    if schema_version >= I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION
        && let Some(effects) = lift_extension_remainder(operands)
    {
        return (LiftStatus::Exact, effects);
    }
    if instruction.has_lock_prefix()
        || instruction.has_rep_prefix()
        || instruction.has_repne_prefix()
    {
        return unsupported("atomic or repeat prefix semantics are not modeled");
    }
    // Legacy SSE scalar floating point, from IR schema 62 only.
    if schema_version >= I386_SSE_SCALAR_IR_SCHEMA_VERSION
        && let Some(effects) = lift_sse_scalar(operands)
    {
        return (LiftStatus::Exact, effects);
    }
    // The x87 stack, from IR schema 63 only.
    if schema_version >= I386_X87_IR_SCHEMA_VERSION
        && let Some(effects) = lift_x87(operands)
    {
        return (LiftStatus::Exact, effects);
    }
    // Legacy SSE packed operations, from IR schema 64 only.
    if schema_version >= I386_SSE_PACKED_IR_SCHEMA_VERSION
        && let Some(effects) = lift_sse_packed(operands)
    {
        return (LiftStatus::Exact, effects);
    }
    // The remaining legacy packed SSE operations, from IR schema 66 only.
    if schema_version >= I386_PACKED_REMAINDER_IR_SCHEMA_VERSION
        && let Some(effects) = lift_sse_packed_remainder(operands)
    {
        return (LiftStatus::Exact, effects);
    }
    let effects = match instruction.mnemonic() {
        Mnemonic::Nop => Some(vec![Effect::Nop]),
        Mnemonic::Mov => lift_mov(operands),
        Mnemonic::Movsx | Mnemonic::Movzx => lift_extend(operands),
        Mnemonic::Lea => lift_lea(operands),
        Mnemonic::Push => lift_push(operands),
        Mnemonic::Pop => lift_pop(operands),
        Mnemonic::Leave if instruction.code() == Code::Leaved => Some(lift_leave()),
        Mnemonic::Add => lift_binary(operands, BinaryOp::Add, FlagRule::X86Add, true),
        Mnemonic::Sub => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, true),
        Mnemonic::Cmp => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, false),
        Mnemonic::Test => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, false),
        Mnemonic::And => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, true),
        Mnemonic::Or => lift_binary(operands, BinaryOp::Or, FlagRule::X86Logic, true),
        Mnemonic::Xor => lift_binary(operands, BinaryOp::Xor, FlagRule::X86Logic, true),
        _ if schema_version >= I386_INTEGER_IR_SCHEMA_VERSION => lift_integer(operands),
        _ => None,
    };
    match effects {
        Some(effects) => (LiftStatus::Exact, effects),
        None => unsupported("instruction or operand form is not modeled for 32-bit x86"),
    }
}

/// The extension remainder (IR schema 68): the forms the samples
/// still leave opaque after schema 67 that a clean effect names.
///
/// The 128-bit VEX forms write the tracked XMM root exactly as their
/// legacy kin do; a VEX destination also clears bits 255:128 of the
/// YMM register, which no root here names (the x86-64 lift's bounded
/// opaque effects make the same abstraction, and VZEROUPPER, which
/// only clears those untracked bits, is a no-op in the tracked
/// state). The 256-bit YMM forms and the EVEX encodings stay opaque:
/// their low lane is not the whole result. XGETBV is a system
/// effect on ECX and EDX:EAX. The SSE4.2 string compares are one
/// `Effect::X86PackedStringCompare`. Memory XCHG carries its
/// implicit LOCK. PUSHFD/POPFD and PUSHAD/POPAD repair schema 67,
/// which matched the 16-bit mnemonic names (`Pushf`, `Pusha`) the
/// decoder gives the 16-bit forms only; the repair is gated here so
/// the sealed schema 67 rows keep their bytes. A REP or REPNE
/// prefix on a form that takes no repeat is ignored by the
/// processor (BND on a transfer, REPZ on a return, a hint on an
/// arithmetic form) and lifts as the plain instruction at schema
/// 67; the string forms keep their repeat semantics in
/// `lift_wide_string`, which runs first, and a LOCK prefix with a
/// repeat prefix (the HLE hints) stays opaque. The privileged and
/// far forms (HLT, IN/OUT, CLI/STI, ARPL, INS/OUTS), the BCD
/// adjusts, the memory bit-string BT forms and the memory
/// rotate/shift by CL stay opaque, as at schema 67.
fn lift_extension_remainder(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Code::*;
    let instruction = operands.instruction;
    if instruction.has_lock_prefix() {
        return None;
    }
    let whole = |operand: u32| operands.location_bits(operand, 128);
    let effect = match instruction.code() {
        // The 128-bit VEX moves: destination and source, no third
        // operand.
        VEX_Vmovdqa_xmm_xmmm128
        | VEX_Vmovdqa_xmmm128_xmm
        | VEX_Vmovdqu_xmm_xmmm128
        | VEX_Vmovdqu_xmmm128_xmm
        | VEX_Vmovaps_xmm_xmmm128
        | VEX_Vmovaps_xmmm128_xmm
        | VEX_Vmovups_xmm_xmmm128
        | VEX_Vmovups_xmmm128_xmm => write(whole(0)?, read(whole(1)?)),
        VEX_Vzeroupper => return Some(vec![Effect::Nop]),
        VEX_Vpmovmskb_r32_xmm => {
            let source = xmm_operand(operands, 1)?;
            let terms = (0..16u64)
                .map(|lane| {
                    let sign = Value::Extend {
                        value: Box::new(read(Location::Register {
                            slice: xmm_slice_at(source, (lane * 8 + 7) as u8, 1),
                        })),
                        bits: 32,
                        signed: false,
                    };
                    if lane == 0 {
                        sign
                    } else {
                        binary(
                            BinaryOp::ShiftLeft,
                            sign,
                            Value::Constant {
                                value: lane,
                                bits: 32,
                            },
                            32,
                        )
                    }
                })
                .collect();
            write(operands.location_bits(0, 32)?, or_all_terms(terms, 32))
        }
        // The three-operand VEX logic and packed arithmetic:
        // destination, first source, second source.
        VEX_Vpxor_xmm_xmm_xmmm128
        | VEX_Vpand_xmm_xmm_xmmm128
        | VEX_Vpor_xmm_xmm_xmmm128
        | VEX_Vpandn_xmm_xmm_xmmm128 => {
            let destination = whole(0)?;
            let first = read(whole(1)?);
            let second = read(whole(2)?);
            let value = match instruction.code() {
                VEX_Vpxor_xmm_xmm_xmmm128 => binary(BinaryOp::Xor, first, second, 128),
                VEX_Vpand_xmm_xmm_xmmm128 => binary(BinaryOp::And, first, second, 128),
                VEX_Vpor_xmm_xmm_xmmm128 => binary(BinaryOp::Or, first, second, 128),
                _ => {
                    let inverted = binary(
                        BinaryOp::Xor,
                        first,
                        binary(
                            BinaryOp::Subtract,
                            Value::Constant {
                                value: 0,
                                bits: 128,
                            },
                            Value::Constant {
                                value: 1,
                                bits: 128,
                            },
                            128,
                        ),
                        128,
                    );
                    binary(BinaryOp::And, inverted, second, 128)
                }
            };
            write(destination, value)
        }
        VEX_Vpaddb_xmm_xmm_xmmm128
        | VEX_Vpaddw_xmm_xmm_xmmm128
        | VEX_Vpaddd_xmm_xmm_xmmm128
        | VEX_Vpaddq_xmm_xmm_xmmm128
        | VEX_Vpsubb_xmm_xmm_xmmm128
        | VEX_Vpsubw_xmm_xmm_xmmm128
        | VEX_Vpsubd_xmm_xmm_xmmm128
        | VEX_Vpsubq_xmm_xmm_xmmm128
        | VEX_Vpcmpeqb_xmm_xmm_xmmm128
        | VEX_Vpcmpeqw_xmm_xmm_xmmm128
        | VEX_Vpcmpeqd_xmm_xmm_xmmm128
        | VEX_Vpcmpeqq_xmm_xmm_xmmm128 => {
            let (op, lane_bits) = match instruction.code() {
                VEX_Vpaddb_xmm_xmm_xmmm128 => (PackedBinaryOp::Add, 8),
                VEX_Vpaddw_xmm_xmm_xmmm128 => (PackedBinaryOp::Add, 16),
                VEX_Vpaddd_xmm_xmm_xmmm128 => (PackedBinaryOp::Add, 32),
                VEX_Vpaddq_xmm_xmm_xmmm128 => (PackedBinaryOp::Add, 64),
                VEX_Vpsubb_xmm_xmm_xmmm128 => (PackedBinaryOp::Subtract, 8),
                VEX_Vpsubw_xmm_xmm_xmmm128 => (PackedBinaryOp::Subtract, 16),
                VEX_Vpsubd_xmm_xmm_xmmm128 => (PackedBinaryOp::Subtract, 32),
                VEX_Vpsubq_xmm_xmm_xmmm128 => (PackedBinaryOp::Subtract, 64),
                VEX_Vpcmpeqb_xmm_xmm_xmmm128 => (PackedBinaryOp::CompareEqual, 8),
                VEX_Vpcmpeqw_xmm_xmm_xmmm128 => (PackedBinaryOp::CompareEqual, 16),
                VEX_Vpcmpeqd_xmm_xmm_xmmm128 => (PackedBinaryOp::CompareEqual, 32),
                _ => (PackedBinaryOp::CompareEqual, 64),
            };
            let destination = whole(0)?;
            let value = Value::PackedBinary {
                op,
                left: Box::new(read(whole(1)?)),
                right: Box::new(read(whole(2)?)),
                bits: 128,
                lane_bits,
            };
            write(destination, value)
        }
        Xgetbv => {
            return Some(vec![Effect::X86System {
                op: X86SystemOp::Xgetbv,
                address_bits: 32,
            }]);
        }
        Pcmpistri_xmm_xmmm128_imm8
        | Pcmpistrm_xmm_xmmm128_imm8
        | Pcmpestri_xmm_xmmm128_imm8
        | Pcmpestrm_xmm_xmmm128_imm8 => {
            let (explicit, mask) = match instruction.code() {
                Pcmpistri_xmm_xmmm128_imm8 => (false, false),
                Pcmpistrm_xmm_xmmm128_imm8 => (false, true),
                Pcmpestri_xmm_xmmm128_imm8 => (true, false),
                _ => (true, true),
            };
            // The destination register operand is read, not written
            // (the mask forms write XMM0, which the effect names).
            xmm_operand(operands, 0)?;
            return Some(vec![Effect::X86PackedStringCompare {
                explicit,
                mask,
                imm8: immediate8(instruction, 2)? as u8,
                left: read(whole(0)?),
                right: read(whole(1)?),
            }]);
        }
        // Memory XCHG, implicitly locked; the LOCK-prefixed form
        // lifts from IR schema 65 and the register form from the
        // integer lift.
        Xchg_rm8_r8 | Xchg_rm16_r16 | Xchg_rm32_r32 => {
            let first = operands.location(0)?;
            let second = operands.location(1)?;
            let (memory, register) = match (&first, &second) {
                (Location::Memory { .. }, Location::Register { .. }) => (first, second),
                (Location::Register { .. }, Location::Memory { .. }) => (second, first),
                _ => return None,
            };
            if location_bits(&memory) != location_bits(&register) {
                return None;
            }
            return Some(vec![
                Effect::X86Lock,
                write(memory.clone(), read(register.clone())),
                write(register, read(memory)),
            ]);
        }
        // The 32-bit forms schema 67's mnemonic match missed.
        Pushfd => return lift_flags_transfer(true, instruction),
        Popfd => return lift_flags_transfer(false, instruction),
        Pushad => return lift_push_all(operands),
        Popad => return lift_pop_all(operands),
        _ => {
            // An ignored REP/REPNE prefix lifts as the plain
            // instruction at schema 67. The mandatory-prefix forms
            // (CRC32, POPCNT, the SSE encodings) keep their own
            // codes and lift or stay opaque as they do there.
            if instruction.has_rep_prefix() || instruction.has_repne_prefix() {
                let mut plain = *instruction;
                plain.set_has_rep_prefix(false);
                plain.set_has_repne_prefix(false);
                let (status, effects) = lift(&plain, I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION);
                if status == LiftStatus::Exact {
                    return Some(effects);
                }
            }
            return None;
        }
    };
    Some(vec![effect])
}

/// LOOP, LOOPE, LOOPNE, JECXZ and JCXZ, and the trap forms INT3, INT,
/// INT1 and UD2 (IR schema 67). The count branch decrements ECX (or
/// CX under an address-size prefix, preserving the upper half of ECX)
/// before the branch decision, as the x86-64 lift records it; JECXZ
/// and JCXZ only test. INT 29h is the Windows fast-fail trap, as the
/// graph lift has recorded it since IR schema 49; the other vectors
/// are `X86SystemOp::Interrupt`. INTO and the privileged and far
/// forms stay opaque.
fn lift_count_branch_or_trap(instruction: &Instruction) -> Option<Vec<Effect>> {
    use Code::*;
    let (counter_bits, decrement, zero_flag) = match instruction.code() {
        Loop_rel8_32_ECX => (32, true, None),
        // The 67h address-size prefix selects the CX counter; iced
        // names these by the 32-bit branch target, not the counter.
        Loop_rel8_32_CX => (16, true, None),
        Loope_rel8_32_ECX => (32, true, Some(true)),
        Loope_rel8_32_CX => (16, true, Some(true)),
        Loopne_rel8_32_ECX => (32, true, Some(false)),
        Loopne_rel8_32_CX => (16, true, Some(false)),
        Jecxz_rel8_32 => (32, false, None),
        Jcxz_rel8_32 => (16, false, None),
        _ => {
            let op = match instruction.mnemonic() {
                Mnemonic::Int3 => X86SystemOp::Breakpoint,
                Mnemonic::Int1 => X86SystemOp::Interrupt { vector: 1 },
                Mnemonic::Int => match instruction.immediate8() {
                    0x29 => X86SystemOp::FastFail,
                    vector => X86SystemOp::Interrupt { vector },
                },
                Mnemonic::Ud2 => X86SystemOp::UndefinedOpcode,
                _ => return None,
            };
            return Some(vec![Effect::X86System {
                op,
                address_bits: 32,
            }]);
        }
    };
    if instruction.op0_kind() != OpKind::NearBranch32 {
        return None;
    }
    let counter = RegisterSlice {
        root: "ecx".into(),
        low_bit: 0,
        bits: counter_bits,
    };
    let mut effects = Vec::with_capacity(2);
    if decrement {
        let register = Location::Register {
            slice: counter.clone(),
        };
        effects.push(write(
            register.clone(),
            binary_constant(
                BinaryOp::Subtract,
                read(register),
                1,
                u16::from(counter_bits),
            ),
        ));
    }
    effects.push(Effect::X86CountBranch {
        target: instruction.near_branch_target(),
        counter,
        decrement,
        zero_flag,
    });
    Some(effects)
}

/// The integer and legacy remainder (IR schema 67), mirroring the
/// x86-64 lifts with 32-bit roots: rotates and double shifts, the bit
/// tests, BSWAP, XADD and CMPXCHG (with their LOCK forms), segment
/// selector transfers, LES/LDS/LSS, the x87 environment and state
/// forms, PUSHFD/POPFD, CLC/STC/CMC, XLAT, CPUID and RDTSC, PUSHAD/
/// POPAD, ENTER at nesting level zero and the hint and fence forms.
///
/// Segment selectors are pseudo-registers (`seg_es` and kin, 16 bits);
/// only the selector value moves. Loading FS or GS also reloads the
/// segment base the memory operands read, so those loads (and POP FS/
/// GS, LFS and LGS) stay opaque, as does loading CS, which no encoding
/// here performs. A memory destination of a rotate or double shift
/// needs a nonzero immediate count, as for the shifts: the IR does
/// not express a store conditional on the masked count. A register
/// bit index with a memory bit-test base addresses a signed bit
/// string outside the encoded operand and stays opaque, as on
/// x86-64. CMPXCHG8B, FXSAVE/FXRSTOR, EMMS, the BCD adjusts (AAA,
/// AAS, DAA, DAS: undefined flag results), INTO, SALC and the
/// privileged and far forms stay opaque.
fn lift_integer_remainder(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    let instruction = operands.instruction;
    if instruction.encoding() != iced_x86::EncodingKind::Legacy {
        return None;
    }
    // PAUSE is F3 90: the REP prefix is the encoding, not a repeat.
    if instruction.mnemonic() == Pause {
        return Some(vec![Effect::Nop]);
    }
    if instruction.has_rep_prefix() || instruction.has_repne_prefix() {
        return None;
    }
    let locked = instruction.has_lock_prefix();
    let effects = match instruction.mnemonic() {
        Rol => lift_rotate(operands, BinaryOp::RotateLeft),
        Ror => lift_rotate(operands, BinaryOp::RotateRight),
        Rcl => lift_rotate_carry(operands, true),
        Rcr => lift_rotate_carry(operands, false),
        Shld => lift_double_shift(operands, true),
        Shrd => lift_double_shift(operands, false),
        Bt => lift_bit_test(operands, None),
        Bts => lift_bit_test(operands, Some(X86BitUpdate::Set)),
        Btr => lift_bit_test(operands, Some(X86BitUpdate::Reset)),
        Btc => lift_bit_test(operands, Some(X86BitUpdate::Complement)),
        Bswap => lift_bswap(operands),
        Xadd => lift_exchange_add(operands),
        Cmpxchg => lift_compare_exchange(operands),
        Mov => lift_segment_mov(operands),
        Push => lift_segment_push(operands),
        Pop => lift_segment_pop(operands),
        Les | Lds | Lss => lift_far_pointer(operands),
        Fnstenv | Fstenv => lift_x87_environment(operands, X87Op::StoreEnvironment),
        Fldenv => lift_x87_environment(operands, X87Op::LoadEnvironment),
        Fnsave | Fsave => lift_x87_environment(operands, X87Op::StoreState),
        Frstor => lift_x87_environment(operands, X87Op::RestoreState),
        Pushf => lift_flags_transfer(true, instruction),
        Popf => lift_flags_transfer(false, instruction),
        Clc => Some(vec![Effect::X86FlagUpdate {
            flag: X86Flag::Carry,
            update: X86BitUpdate::Reset,
        }]),
        Stc => Some(vec![Effect::X86FlagUpdate {
            flag: X86Flag::Carry,
            update: X86BitUpdate::Set,
        }]),
        Cmc => Some(vec![Effect::X86FlagUpdate {
            flag: X86Flag::Carry,
            update: X86BitUpdate::Complement,
        }]),
        Xlatb => lift_xlat(operands),
        Cpuid => Some(vec![Effect::X86System {
            op: X86SystemOp::Cpuid,
            address_bits: 32,
        }]),
        Rdtsc => Some(vec![Effect::X86System {
            op: X86SystemOp::Rdtsc,
            address_bits: 32,
        }]),
        Pusha => lift_push_all(operands),
        Popa => lift_pop_all(operands),
        Enter => lift_enter(operands),
        // These hints and fences change no register, flag or memory
        // state, as on x86-64.
        Lfence | Sfence | Mfence | Prefetch | Prefetchnta | Prefetcht0 | Prefetcht1
        | Prefetcht2 | Prefetchw => Some(vec![Effect::Nop]),
        _ => None,
    }?;
    if !locked {
        return Some(effects);
    }
    // LOCK records an atomic read-modify-write: only XADD, CMPXCHG
    // and the updating bit tests, on a memory destination. BT under
    // LOCK writes nothing and stays opaque.
    let atomic = match instruction.mnemonic() {
        Xadd | Cmpxchg | Bts | Btr | Btc => matches!(
            effects.first(),
            Some(Effect::Write {
                destination: Location::Memory { .. },
                ..
            }) | Some(Effect::X86CompareExchange {
                destination: Location::Memory { .. },
                ..
            }) | Some(Effect::X86BitTest {
                target: Location::Memory { .. },
                ..
            })
        ),
        _ => false,
    };
    if !atomic {
        return None;
    }
    let mut locked_effects = vec![Effect::X86Lock];
    locked_effects.extend(effects);
    Some(locked_effects)
}

/// The count operand of a rotate or double shift, and its masked
/// value when it is an immediate. A memory destination needs a
/// nonzero immediate count: the IR does not express a store that
/// depends on the masked count.
fn rotate_count(
    operands: Operands<'_>,
    operand: u32,
    destination: &Location,
) -> Option<(Value, Option<u64>)> {
    let count = operands.value(operand, 8)?;
    let constant = match &count {
        Value::Constant { value, .. } => Some(value % 32),
        _ => None,
    };
    if matches!(destination, Location::Memory { .. }) && constant.is_none_or(|count| count == 0) {
        return None;
    }
    Some((count, constant))
}

fn lift_rotate(operands: Operands<'_>, op: BinaryOp) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let (count, constant) = rotate_count(operands, 1, &destination)?;
    let left = read(destination.clone());
    // A register destination is written even at a zero count; the
    // flags only move when the masked count is nonzero, so a zero
    // immediate count records no flag effect, as on x86-64.
    let mut effects = vec![write(
        destination,
        binary(op, left.clone(), count.clone(), bits),
    )];
    if constant != Some(0) {
        effects.push(Effect::Flags {
            op,
            rule: FlagRule::X86Rotate,
            left,
            right: count,
            bits,
        });
    }
    Some(effects)
}

fn lift_rotate_carry(operands: Operands<'_>, left: bool) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let (count, _) = rotate_count(operands, 1, &destination)?;
    Some(vec![Effect::X86RotateCarry {
        destination,
        count,
        left,
        bits,
    }])
}

fn lift_double_shift(operands: Operands<'_>, left: bool) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    if !matches!(bits, 16 | 32) {
        return None;
    }
    let source = operands.value(1, bits)?;
    let (count, _) = rotate_count(operands, 2, &destination)?;
    Some(vec![Effect::X86DoubleShift {
        destination,
        source,
        count: Box::new(count),
        left,
        bits,
    }])
}

fn lift_bit_test(operands: Operands<'_>, update: Option<X86BitUpdate>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let target = operands.location(0)?;
    let bits = location_bits(&target);
    if !matches!(bits, 16 | 32) {
        return None;
    }
    let index = match instruction.op1_kind() {
        OpKind::Immediate8 => Value::Constant {
            value: u64::from(instruction.immediate8()),
            bits: 8,
        },
        OpKind::Register if matches!(target, Location::Register { .. }) => {
            let slice = register_slice(instruction.op1_register())?;
            if u16::from(slice.bits) != bits {
                return None;
            }
            read(Location::Register { slice })
        }
        // A register index with a memory base addresses a signed bit
        // string, which can move the effective address outside the
        // encoded operand.
        _ => return None,
    };
    Some(vec![Effect::X86BitTest {
        target,
        index,
        update,
        bits,
    }])
}

fn lift_bswap(operands: Operands<'_>) -> Option<Vec<Effect>> {
    // The 16-bit form has an undefined result and stays opaque.
    if operands.instruction.code() != Code::Bswap_r32 {
        return None;
    }
    let destination = operands.location(0)?;
    Some(vec![write(
        destination.clone(),
        Value::ByteSwap {
            value: Box::new(read(destination)),
            bits: 32,
            lane_bits: 32,
        },
    )])
}

fn lift_exchange_add(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let source @ Location::Register { .. } = operands.location(1)? else {
        return None;
    };
    let bits = location_bits(&destination);
    if location_bits(&source) != bits {
        return None;
    }
    let left = read(destination.clone());
    let right = read(source.clone());
    let sum = write(
        destination.clone(),
        binary(BinaryOp::Add, left.clone(), right.clone(), bits),
    );
    let flags = Effect::Flags {
        op: BinaryOp::Add,
        rule: FlagRule::X86Add,
        left: left.clone(),
        right,
        bits,
    };
    match (&destination, &source) {
        // The source receives the old destination first and the sum is
        // stored last, so one shared register ends up holding the sum;
        // the identical-slice form records the sum alone, as on x86-64.
        (Location::Register { slice: target }, Location::Register { slice: other })
            if target == other =>
        {
            Some(vec![sum, flags])
        }
        (Location::Register { slice: target }, Location::Register { slice: other })
            if target.root == other.root =>
        {
            None
        }
        _ => Some(vec![sum, write(source, left), flags]),
    }
}

fn lift_compare_exchange(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let source = operands.value(1, bits)?;
    if let Location::Register { slice } = &destination
        && slice.root == "eax"
        && slice.low_bit != 0
    {
        // A destination sharing EAX with the accumulator is modeled
        // only when it is the accumulator's own low slice (AL, AX or
        // EAX); AH would need two writes to one root in one effect.
        return None;
    }
    Some(vec![Effect::X86CompareExchange {
        destination,
        source,
        bits,
        address_bits: 32,
    }])
}

/// The selector pseudo-register of a segment register operand.
fn segment_slice(register: Register) -> Option<RegisterSlice> {
    let root = match register {
        Register::ES => "seg_es",
        Register::CS => "seg_cs",
        Register::SS => "seg_ss",
        Register::DS => "seg_ds",
        Register::FS => "seg_fs",
        Register::GS => "seg_gs",
        _ => return None,
    };
    Some(RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits: 16,
    })
}

/// MOV between a segment selector and a register or memory word. A
/// 32-bit register destination receives the selector zero-extended
/// and a 32-bit register source contributes its low word; a memory
/// operand is always the selector word. Loading ES, SS or DS records
/// the selector alone (their bases are flat in this model); loading
/// FS or GS would reload a tracked base and stays opaque.
fn lift_segment_mov(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    if let Some(segment) = segment_slice(instruction.op1_register()) {
        // MOV r/m, Sreg: the store direction.
        if instruction.op1_kind() != OpKind::Register {
            return None;
        }
        let value = read(Location::Register { slice: segment });
        return match instruction.op0_kind() {
            OpKind::Register => {
                let destination = operands.location(0)?;
                let bits = location_bits(&destination);
                let value = if bits == 32 {
                    Value::Extend {
                        value: Box::new(value),
                        bits: 32,
                        signed: false,
                    }
                } else if bits == 16 {
                    value
                } else {
                    return None;
                };
                Some(vec![write(destination, value)])
            }
            OpKind::Memory => Some(vec![write(operands.location_bits(0, 16)?, value)]),
            _ => None,
        };
    }
    let segment = segment_slice(instruction.op0_register())?;
    if instruction.op0_kind() != OpKind::Register
        || !matches!(segment.root.as_str(), "seg_es" | "seg_ss" | "seg_ds")
    {
        return None;
    }
    let source = match instruction.op1_kind() {
        OpKind::Register => {
            let slice = register_slice(instruction.op1_register())?;
            Location::Register {
                slice: RegisterSlice {
                    root: slice.root,
                    low_bit: 0,
                    bits: 16,
                },
            }
        }
        OpKind::Memory => operands.location_bits(1, 16)?,
        _ => return None,
    };
    Some(vec![write(
        Location::Register { slice: segment },
        read(source),
    )])
}

/// PUSH Sreg: the selector, zero-extended in the 32-bit form, at the
/// decremented stack pointer.
fn lift_segment_push(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let segment = segment_slice(instruction.op0_register())?;
    if instruction.op0_kind() != OpKind::Register {
        return None;
    }
    let bytes = -instruction.stack_pointer_increment();
    if !matches!(bytes, 2 | 4) {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let value = read(Location::Register { slice: segment });
    let value = if bits == 32 {
        Value::Extend {
            value: Box::new(value),
            bits: 32,
            signed: false,
        }
    } else {
        value
    };
    Some(vec![
        write(stack_memory("esp", bits, -i64::from(bytes)), value),
        adjust_stack_pointer(BinaryOp::Subtract, bytes as u64),
    ])
}

/// POP Sreg for ES, SS and DS: the selector is the low word of the
/// popped slot. POP FS and GS would reload a tracked base and stay
/// opaque; there is no POP CS encoding.
fn lift_segment_pop(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let segment = segment_slice(instruction.op0_register())?;
    if instruction.op0_kind() != OpKind::Register
        || !matches!(segment.root.as_str(), "seg_es" | "seg_ss" | "seg_ds")
    {
        return None;
    }
    let bytes = instruction.stack_pointer_increment();
    if !matches!(bytes, 2 | 4) {
        return None;
    }
    Some(vec![
        adjust_stack_pointer(BinaryOp::Add, bytes as u64),
        write(
            Location::Register { slice: segment },
            read(stack_memory("esp", 16, 0)),
        ),
    ])
}

/// LES, LDS and LSS: the offset word or dword and the selector word
/// above it. LFS and LGS would reload a tracked base and stay opaque.
fn lift_far_pointer(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination @ Location::Register { .. } = operands.location(0)? else {
        return None;
    };
    let bits = location_bits(&destination);
    if !matches!(bits, 16 | 32) || instruction.op1_kind() != OpKind::Memory {
        return None;
    }
    let offset = operands.location_bits(1, bits)?;
    let Location::Memory { address, .. } = operands.location_bits(1, 16)? else {
        return None;
    };
    let mut selector_address = address;
    match &mut selector_address.absolute {
        Some(absolute) => {
            *absolute = absolute.wrapping_add(u64::from(bits / 8));
        }
        None => selector_address.displacement += i64::from(bits / 8),
    }
    let segment = match instruction.mnemonic() {
        Mnemonic::Les => "seg_es",
        Mnemonic::Lds => "seg_ds",
        Mnemonic::Lss => "seg_ss",
        _ => return None,
    };
    Some(vec![
        write(destination, read(offset)),
        write(
            Location::Register {
                slice: RegisterSlice {
                    root: segment.into(),
                    low_bit: 0,
                    bits: 16,
                },
            },
            read(Location::Memory {
                address: selector_address,
                bits: 16,
            }),
        ),
    ])
}

/// FNSTENV, FLDENV, FNSAVE and FRSTOR: the environment or state image
/// at the memory operand, 14 or 28 bytes for the environment and 94
/// or 108 for the state (the operand-size prefix selects the smaller
/// image). The effect names the x87 state it reads and writes; the
/// image layout itself is not decoded.
fn lift_x87_environment(operands: Operands<'_>, op: X87Op) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    if instruction.op0_kind() != OpKind::Memory {
        return None;
    }
    let bits = (instruction.memory_size().size() * 8) as u16;
    let (source, destination) = match op {
        X87Op::StoreEnvironment | X87Op::StoreState => {
            (None, Some(operands.location_bits(0, bits)?))
        }
        X87Op::LoadEnvironment | X87Op::RestoreState => {
            (Some(Box::new(read(operands.location_bits(0, bits)?))), None)
        }
        _ => return None,
    };
    Some(vec![Effect::X87 {
        op,
        bits,
        register: None,
        pops: 0,
        source,
        destination,
    }])
}

/// PUSHFD/POPFD and their 16-bit forms. The flags word's system bits
/// are untracked, so the transfer is its own effect (see
/// `Effect::X86FlagsTransfer`).
fn lift_flags_transfer(push: bool, instruction: &Instruction) -> Option<Vec<Effect>> {
    let bits = match instruction.code() {
        Code::Pushfd | Code::Popfd => 32,
        Code::Pushfw | Code::Popfw => 16,
        _ => return None,
    };
    Some(vec![Effect::X86FlagsTransfer { push, bits }])
}

/// XLAT: AL receives the byte at DS:[EBX + AL] (BX and a 16-bit
/// address under an address-size prefix), with the segment override
/// rules of the other memory operands.
fn lift_xlat(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let (base_bits, address_bits) = match instruction.memory_base() {
        Register::EBX => (32, 32),
        Register::BX => (16, 16),
        _ => return None,
    };
    let segment = match instruction.segment_prefix() {
        Register::FS if operands.model_segments => Some("fs".to_owned()),
        Register::GS if operands.model_segments => Some("gs".to_owned()),
        Register::FS | Register::GS => return None,
        _ => None,
    };
    let address = EffectiveAddress::from(EffectiveAddressParts {
        linear_bits: segment.as_ref().map(|_| 32),
        segment,
        base: Some(RegisterSlice {
            root: "ebx".into(),
            low_bit: 0,
            bits: base_bits,
        }),
        index: Some(RegisterSlice {
            root: "eax".into(),
            low_bit: 0,
            bits: 8,
        }),
        index_signed: false,
        scale: 1,
        displacement: 0,
        address_bits,
        absolute: None,
    });
    Some(vec![write(
        Location::Register {
            slice: RegisterSlice {
                root: "eax".into(),
                low_bit: 0,
                bits: 8,
            },
        },
        read(Location::Memory { address, bits: 8 }),
    )])
}

/// PUSHAD and PUSHAW: EAX, ECX, EDX, EBX, the original ESP, EBP, ESI
/// and EDI (or their 16-bit slices) below the stack pointer, then the
/// stack pointer moves past them.
fn lift_push_all(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let bytes = -operands.instruction.stack_pointer_increment();
    if !matches!(bytes, 16 | 32) {
        return None;
    }
    let bits = if bytes == 32 { 32 } else { 16 };
    let slot = i64::from(bits / 8);
    let mut effects = Vec::with_capacity(9);
    for (index, root) in ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
        .into_iter()
        .enumerate()
    {
        effects.push(write(
            stack_memory("esp", bits, -slot * (index as i64 + 1)),
            read(Location::Register {
                slice: RegisterSlice {
                    root: root.into(),
                    low_bit: 0,
                    bits: bits as u8,
                },
            }),
        ));
    }
    effects.push(adjust_stack_pointer(BinaryOp::Subtract, bytes as u64));
    Some(effects)
}

/// POPAD and POPAW: EDI, ESI, EBP, EBX, EDX, ECX and EAX (or their
/// 16-bit slices) from the stack slots, skipping the saved ESP slot,
/// then the stack pointer moves past them.
fn lift_pop_all(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let bytes = operands.instruction.stack_pointer_increment();
    if !matches!(bytes, 16 | 32) {
        return None;
    }
    let bits = if bytes == 32 { 32 } else { 16 };
    let slot = i64::from(bits / 8);
    let mut effects = Vec::with_capacity(8);
    for (index, root) in ["edi", "esi", "ebp", "", "ebx", "edx", "ecx", "eax"]
        .into_iter()
        .enumerate()
    {
        if root.is_empty() {
            continue;
        }
        effects.push(write(
            Location::Register {
                slice: RegisterSlice {
                    root: root.into(),
                    low_bit: 0,
                    bits: bits as u8,
                },
            },
            read(stack_memory("esp", bits, slot * index as i64)),
        ));
    }
    effects.push(adjust_stack_pointer(BinaryOp::Add, bytes as u64));
    Some(effects)
}

/// ENTER imm16, 0 in the 32-bit operand form: push EBP, set EBP to
/// the pushed slot and allocate the frame below it. A nonzero
/// nesting level copies display pointers and stays opaque, as does
/// the 16-bit operand form.
fn lift_enter(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    if instruction.code() != Code::Enterd_imm16_imm8 || instruction.immediate8_2nd() != 0 {
        return None;
    }
    let frame = u64::from(instruction.immediate16());
    let esp = Location::Register {
        slice: full_register("esp"),
    };
    Some(vec![
        write(
            stack_memory("esp", 32, -4),
            read(Location::Register {
                slice: full_register("ebp"),
            }),
        ),
        write(
            Location::Register {
                slice: full_register("ebp"),
            },
            binary_constant(BinaryOp::Subtract, read(esp.clone()), 4, 32),
        ),
        write(
            esp.clone(),
            binary_constant(BinaryOp::Subtract, read(esp), 4 + frame, 32),
        ),
    ])
}

/// One-operand multiply and divide, the string instructions, LOCK
/// forms, CLD/STD and LAHF (IR schema 65), mirroring the x86-64 lift
/// with 32-bit roots (`address_bits: 32`): EDX:EAX is the wide pair,
/// ECX/ESI/EDI the string registers, AH the high byte of EAX. The
/// two- and three-operand IMUL forms keep their earlier lift. PUSHFD
/// and POPFD stay opaque here (IR schema 67 lifts them), as do the
/// 16-bit addressing string forms (67h) and a source segment override
/// other than DS. A LOCK prefix on a memory read-modify-write form
/// the integer lift models prepends `Effect::X86Lock`; CMPXCHG, XADD
/// and the updating bit tests are schema 67 forms.
fn lift_wide_string(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Code::*;
    use Mnemonic::*;
    let instruction = operands.instruction;
    if instruction.encoding() != iced_x86::EncodingKind::Legacy {
        return None;
    }
    if instruction.has_lock_prefix() {
        return lift_locked(operands);
    }
    let repeat = match (instruction.has_rep_prefix(), instruction.has_repne_prefix()) {
        (false, false) => X86Repeat::None,
        (true, false) => X86Repeat::Count,
        (false, true) => X86Repeat::WhileNotEqual,
        (true, true) => return None,
    };
    let string = match instruction.code() {
        Movsb_m8_m8 => Some((X86StringOp::Move, 8)),
        Movsw_m16_m16 => Some((X86StringOp::Move, 16)),
        Movsd_m32_m32 => Some((X86StringOp::Move, 32)),
        Stosb_m8_AL => Some((X86StringOp::Store, 8)),
        Stosw_m16_AX => Some((X86StringOp::Store, 16)),
        Stosd_m32_EAX => Some((X86StringOp::Store, 32)),
        Lodsb_AL_m8 => Some((X86StringOp::Load, 8)),
        Lodsw_AX_m16 => Some((X86StringOp::Load, 16)),
        Lodsd_EAX_m32 => Some((X86StringOp::Load, 32)),
        Cmpsb_m8_m8 => Some((X86StringOp::Compare, 8)),
        Cmpsw_m16_m16 => Some((X86StringOp::Compare, 16)),
        Cmpsd_m32_m32 => Some((X86StringOp::Compare, 32)),
        Scasb_AL_m8 => Some((X86StringOp::Scan, 8)),
        Scasw_AX_m16 => Some((X86StringOp::Scan, 16)),
        Scasd_EAX_m32 => Some((X86StringOp::Scan, 32)),
        _ => None,
    };
    if let Some((op, element_bits)) = string {
        // Only 32-bit index registers and the DS source segment: the
        // destination is always ES:[EDI], which the effect names.
        for operand in 0..instruction.op_count() {
            if !matches!(
                instruction.op_kind(operand),
                OpKind::Register | OpKind::MemorySegESI | OpKind::MemoryESEDI
            ) {
                return None;
            }
        }
        if op.reads_source_index()
            && !matches!(instruction.segment_prefix(), Register::None | Register::DS)
        {
            return None;
        }
        let repeat = match (repeat, op.compares()) {
            (X86Repeat::Count, true) => X86Repeat::WhileEqual,
            (X86Repeat::WhileNotEqual, false) => return None,
            (repeat, _) => repeat,
        };
        return Some(vec![Effect::X86String {
            op,
            element_bits,
            repeat,
            address_bits: 32,
        }]);
    }
    if repeat != X86Repeat::None {
        return None;
    }
    match instruction.mnemonic() {
        Mul | Imul if instruction.op_count() == 1 => {
            let source = operands.location(0)?;
            let bits = location_bits(&source);
            if !matches!(bits, 8 | 16 | 32) {
                return None;
            }
            Some(vec![Effect::X86WideMultiply {
                multiplier: read(source),
                bits,
                signed: instruction.mnemonic() == Imul,
                address_bits: 32,
            }])
        }
        Div | Idiv if instruction.op_count() == 1 => {
            let source = operands.location(0)?;
            let bits = location_bits(&source);
            if !matches!(bits, 8 | 16 | 32) {
                return None;
            }
            Some(vec![Effect::X86Divide {
                divisor: read(source),
                bits,
                signed: instruction.mnemonic() == Idiv,
                address_bits: 32,
            }])
        }
        Mnemonic::Lahf => Some(vec![Effect::X86LoadAh { address_bits: 32 }]),
        Mnemonic::Cld => Some(vec![Effect::X86FlagUpdate {
            flag: X86Flag::Direction,
            update: X86BitUpdate::Reset,
        }]),
        Mnemonic::Std => Some(vec![Effect::X86FlagUpdate {
            flag: X86Flag::Direction,
            update: X86BitUpdate::Set,
        }]),
        _ => None,
    }
}

/// A LOCK-prefixed memory read-modify-write form (IR schema 65): the
/// integer lift's effects with `Effect::X86Lock` first, as the x86-64
/// lift records it. XCHG with memory exchanges the pre-instruction
/// values. Register destinations and
/// the forms the integer lift does not model stay opaque here;
/// CMPXCHG, XADD and BTS/BTR/BTC lift from IR schema 67.
fn lift_locked(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    let instruction = operands.instruction;
    if instruction.has_rep_prefix() || instruction.has_repne_prefix() {
        return None;
    }
    let effects = match instruction.mnemonic() {
        Add => lift_binary(operands, BinaryOp::Add, FlagRule::X86Add, true),
        Sub => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, true),
        And => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, true),
        Or => lift_binary(operands, BinaryOp::Or, FlagRule::X86Logic, true),
        Xor => lift_binary(operands, BinaryOp::Xor, FlagRule::X86Logic, true),
        Inc | Dec | Neg | Not => lift_unary(operands),
        Adc | Sbb => arithmetic::lift(operands),
        Xchg => {
            let first = operands.location(0)?;
            let second = operands.location(1)?;
            let (memory, register) = match (&first, &second) {
                (Location::Memory { .. }, Location::Register { .. }) => (first, second),
                (Location::Register { .. }, Location::Memory { .. }) => (second, first),
                _ => return None,
            };
            if location_bits(&memory) != location_bits(&register) {
                return None;
            }
            Some(vec![
                write(memory.clone(), read(register.clone())),
                write(register, read(memory)),
            ])
        }
        _ => None,
    }?;
    // The destination the effects write first must be memory: LOCK on a
    // register form is not an atomic read-modify-write.
    match effects.first() {
        Some(Effect::Write {
            destination: Location::Memory { .. },
            ..
        }) => {}
        _ => return None,
    }
    let mut locked = vec![Effect::X86Lock];
    locked.extend(effects);
    Some(locked)
}

/// Legacy SSE scalar floating point (IR schema 62), mirroring the x86-64
/// lift in `x86_simd`: MOVSS/MOVSD moves, one [`Effect::X86Float`] for the
/// arithmetic, comparison and conversion forms, and the register-zeroing
/// XORPS/XORPD form. The packed forms stay opaque until IR schema 64
/// (`lift_sse_packed`), the MMX forms and the VEX and EVEX encodings
/// stay opaque, as do the 64-bit integer conversion forms,
/// which 32-bit code cannot encode. Memory operands keep the 32-bit
/// effective address and segment rules of the integer lift.
fn lift_sse_scalar(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Code::*;
    use X86FloatOp::*;
    let instruction = operands.instruction;
    if instruction.encoding() != iced_x86::EncodingKind::Legacy || instruction.op_count() != 2 {
        return None;
    }
    match instruction.code() {
        Movss_xmm_xmmm32 | Movss_xmmm32_xmm => return lift_sse_move(operands, 32),
        Movsd_xmm_xmmm64 | Movsd_xmmm64_xmm => return lift_sse_move(operands, 64),
        // The zeroing idiom only: a packed XOR of two registers, or of a
        // register with memory, is a packed operation and stays opaque.
        Xorps_xmm_xmmm128 | Xorpd_xmm_xmmm128 => {
            let destination = instruction.op0_register();
            if instruction.op0_kind() != OpKind::Register
                || instruction.op1_kind() != OpKind::Register
                || instruction.op1_register() != destination
                || !destination.is_xmm()
                || destination.number() >= 8
            {
                return None;
            }
            let register = Location::Register {
                slice: xmm_slice(destination, 128),
            };
            let value = binary(
                BinaryOp::Xor,
                read(register.clone()),
                read(register.clone()),
                128,
            );
            return Some(vec![write(register, value)]);
        }
        _ => {}
    }
    let (op, bits, integer_bits) = match instruction.code() {
        Addss_xmm_xmmm32 => (Add, 32, None),
        Addsd_xmm_xmmm64 => (Add, 64, None),
        Subss_xmm_xmmm32 => (Subtract, 32, None),
        Subsd_xmm_xmmm64 => (Subtract, 64, None),
        Mulss_xmm_xmmm32 => (Multiply, 32, None),
        Mulsd_xmm_xmmm64 => (Multiply, 64, None),
        Divss_xmm_xmmm32 => (Divide, 32, None),
        Divsd_xmm_xmmm64 => (Divide, 64, None),
        Minss_xmm_xmmm32 => (Minimum, 32, None),
        Minsd_xmm_xmmm64 => (Minimum, 64, None),
        Maxss_xmm_xmmm32 => (Maximum, 32, None),
        Maxsd_xmm_xmmm64 => (Maximum, 64, None),
        Sqrtss_xmm_xmmm32 => (SquareRoot, 32, None),
        Sqrtsd_xmm_xmmm64 => (SquareRoot, 64, None),
        Comiss_xmm_xmmm32 => (CompareOrdered, 32, None),
        Comisd_xmm_xmmm64 => (CompareOrdered, 64, None),
        Ucomiss_xmm_xmmm32 => (CompareUnordered, 32, None),
        Ucomisd_xmm_xmmm64 => (CompareUnordered, 64, None),
        Cvtsi2ss_xmm_rm32 => (FromSigned, 32, Some(32)),
        Cvtsi2sd_xmm_rm32 => (FromSigned, 64, Some(32)),
        Cvtss2sd_xmm_xmmm32 => (Widen, 64, None),
        Cvtsd2ss_xmm_xmmm64 => (Narrow, 32, None),
        Cvtss2si_r32_xmmm32 => (ToSigned, 32, Some(32)),
        Cvtsd2si_r32_xmmm64 => (ToSigned, 64, Some(32)),
        Cvttss2si_r32_xmmm32 => (ToSignedTruncate, 32, Some(32)),
        Cvttsd2si_r32_xmmm64 => (ToSignedTruncate, 64, Some(32)),
        _ => return None,
    };
    if instruction.op0_kind() != OpKind::Register {
        return None;
    }
    let destination = instruction.op0_register();
    let register = if op.to_integer() {
        register_slice(destination).filter(|slice| slice.bits == 32 && slice.low_bit == 0)?
    } else {
        if !destination.is_xmm() || destination.number() >= 8 {
            return None;
        }
        xmm_slice(destination, 128)
    };
    let source_bits = op.source_bits(bits, integer_bits)?;
    let source = operands.location_bits(1, source_bits)?;
    Some(vec![Effect::X86Float {
        op,
        bits,
        integer_bits,
        register,
        source: read(source),
    }])
}

/// MOVSS/MOVSD, as the x86-64 lift models them: a load from memory clears
/// the lanes above the scalar, a register-to-register move merges into
/// the low lane and keeps the rest, and a store writes the low lane.
fn lift_sse_move(operands: Operands<'_>, bits: u16) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let into_xmm =
        instruction.op0_kind() == OpKind::Register && instruction.op0_register().is_xmm();
    let clears_upper_xmm = into_xmm && instruction.op1_kind() == OpKind::Memory;
    let destination_bits = if clears_upper_xmm { 128 } else { bits };
    let destination = operands.location_bits(0, destination_bits)?;
    let source = read(operands.location_bits(1, bits)?);
    let value = if clears_upper_xmm {
        Value::Extend {
            value: Box::new(source),
            bits: 128,
            signed: false,
        }
    } else {
        source
    };
    Some(vec![write(destination, value)])
}

fn xmm_slice(register: Register, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("xmm{}", register.number()).into(),
        low_bit: 0,
        bits,
    }
}

/// Legacy SSE packed operations (IR schema 64), mirroring the x86-64
/// lifts in `x86_simd` and `x86_simd_shuffle`: the 128-bit moves and
/// logic, MOVD/MOVQ, the half moves, the shuffles, PEXTRW, the immediate
/// lane shifts, the packed integer arithmetic as
/// [`Value::PackedBinary`], and the packed conversions and packed
/// floating-point arithmetic as one [`Effect::X86Float`]. The MMX forms,
/// the register-count lane shifts, the unpacks and inserts, and the VEX
/// and EVEX encodings stay opaque. Memory operands keep the 32-bit
/// effective address and segment rules of the integer lift. The
/// register-zeroing XORPS/XORPD form keeps the schema 62 lift, which
/// runs first; the general form here covers the rest.
fn lift_sse_packed(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Code::*;
    use X86FloatOp::*;
    let instruction = operands.instruction;
    if instruction.encoding() != iced_x86::EncodingKind::Legacy {
        return None;
    }
    let whole = |operand: u32| operands.location_bits(operand, 128);
    let effect = match instruction.code() {
        Movaps_xmm_xmmm128 | Movaps_xmmm128_xmm | Movups_xmm_xmmm128 | Movups_xmmm128_xmm
        | Movapd_xmm_xmmm128 | Movapd_xmmm128_xmm | Movupd_xmm_xmmm128 | Movupd_xmmm128_xmm
        | Movdqa_xmm_xmmm128 | Movdqa_xmmm128_xmm | Movdqu_xmm_xmmm128 | Movdqu_xmmm128_xmm => {
            write(whole(0)?, read(whole(1)?))
        }
        Xorps_xmm_xmmm128 | Xorpd_xmm_xmmm128 | Pxor_xmm_xmmm128 => {
            packed_logic(operands, BinaryOp::Xor)?
        }
        Andps_xmm_xmmm128 | Andpd_xmm_xmmm128 | Pand_xmm_xmmm128 => {
            packed_logic(operands, BinaryOp::And)?
        }
        Orps_xmm_xmmm128 | Orpd_xmm_xmmm128 | Por_xmm_xmmm128 => {
            packed_logic(operands, BinaryOp::Or)?
        }
        Andnps_xmm_xmmm128 | Andnpd_xmm_xmmm128 | Pandn_xmm_xmmm128 => {
            let destination = whole(0)?;
            let inverted = binary(
                BinaryOp::Xor,
                read(destination.clone()),
                binary(
                    BinaryOp::Subtract,
                    Value::Constant {
                        value: 0,
                        bits: 128,
                    },
                    Value::Constant {
                        value: 1,
                        bits: 128,
                    },
                    128,
                ),
                128,
            );
            write(
                destination,
                binary(BinaryOp::And, inverted, read(whole(1)?), 128),
            )
        }
        Movd_xmm_rm32 | Movd_rm32_xmm => packed_scalar_move(operands, 32)?,
        Movq_xmm_xmmm64 | Movq_xmmm64_xmm => packed_scalar_move(operands, 64)?,
        Movlpd_xmm_m64 | Movlps_xmm_m64 => half_move(operands, 0, true)?,
        Movhpd_xmm_m64 | Movhps_xmm_m64 => half_move(operands, 64, true)?,
        Movlpd_m64_xmm | Movlps_m64_xmm => half_move(operands, 0, false)?,
        Movhpd_m64_xmm | Movhps_m64_xmm => half_move(operands, 64, false)?,
        Movhlps_xmm_xmm | Movlhps_xmm_xmm => {
            let destination = xmm_operand(operands, 0)?;
            let source = xmm_operand(operands, 1)?;
            let (to, from) = if instruction.code() == Movhlps_xmm_xmm {
                (0, 64)
            } else {
                (64, 0)
            };
            write(
                Location::Register {
                    slice: xmm_slice_at(destination, to, 64),
                },
                read(Location::Register {
                    slice: xmm_slice_at(source, from, 64),
                }),
            )
        }
        Pshufd_xmm_xmmm128_imm8 => {
            let imm = immediate8(instruction, 2)?;
            let source = PackedLanes::of(operands, 1)?;
            let picks = (0..4)
                .map(|i| (&source, (imm >> (2 * i)) & 3))
                .collect::<Vec<_>>();
            write(whole(0)?, gather_lanes(&picks, 32))
        }
        Pshuflw_xmm_xmmm128_imm8 | Pshufhw_xmm_xmmm128_imm8 => {
            let imm = immediate8(instruction, 2)?;
            let source = PackedLanes::of(operands, 1)?;
            let high = instruction.code() == Pshufhw_xmm_xmmm128_imm8;
            let base = if high { 4 } else { 0 };
            let picks = (0..8)
                .map(|i| {
                    let shuffled = (i >= 4) == high;
                    let lane = if shuffled {
                        base + ((imm >> (2 * (i - base))) & 3)
                    } else {
                        i
                    };
                    (&source, lane)
                })
                .collect::<Vec<_>>();
            write(whole(0)?, gather_lanes(&picks, 16))
        }
        Shufps_xmm_xmmm128_imm8 => {
            let imm = immediate8(instruction, 2)?;
            let destination = PackedLanes::of(operands, 0)?;
            let source = PackedLanes::of(operands, 1)?;
            let picks = [
                (&destination, imm & 3),
                (&destination, (imm >> 2) & 3),
                (&source, (imm >> 4) & 3),
                (&source, (imm >> 6) & 3),
            ];
            write(whole(0)?, gather_lanes(&picks, 32))
        }
        Shufpd_xmm_xmmm128_imm8 => {
            let imm = immediate8(instruction, 2)?;
            let destination = PackedLanes::of(operands, 0)?;
            let source = PackedLanes::of(operands, 1)?;
            let picks = [(&destination, imm & 1), (&source, (imm >> 1) & 1)];
            write(whole(0)?, gather_lanes(&picks, 64))
        }
        Pextrw_r32_xmm_imm8 | Pextrw_r32m16_xmm_imm8 => {
            let source = xmm_operand(operands, 1)?;
            let lane = immediate8(instruction, 2)? % 8;
            let value = read(Location::Register {
                slice: xmm_slice_at(source, (lane * 16) as u8, 16),
            });
            // A general-purpose destination receives the lane
            // zero-extended to 32 bits; a memory destination the lane.
            let bits = if instruction.op0_kind() == OpKind::Register {
                32
            } else {
                16
            };
            let value = if bits > 16 {
                Value::Extend {
                    value: Box::new(value),
                    bits,
                    signed: false,
                }
            } else {
                value
            };
            write(operands.location_bits(0, bits)?, value)
        }
        Psrldq_xmm_imm8 | Pslldq_xmm_imm8 => {
            let destination = whole(0)?;
            let count = immediate8(instruction, 1)?;
            let value = if count > 15 {
                Value::Constant {
                    value: 0,
                    bits: 128,
                }
            } else {
                let op = if instruction.code() == Psrldq_xmm_imm8 {
                    BinaryOp::ShiftRight
                } else {
                    BinaryOp::ShiftLeft
                };
                binary(
                    op,
                    read(destination.clone()),
                    Value::Constant {
                        value: count * 8,
                        bits: 128,
                    },
                    128,
                )
            };
            write(destination, value)
        }
        Psllw_xmm_imm8 | Pslld_xmm_imm8 | Psllq_xmm_imm8 | Psrlw_xmm_imm8 | Psrld_xmm_imm8
        | Psrlq_xmm_imm8 | Psraw_xmm_imm8 | Psrad_xmm_imm8 => {
            let register = xmm_operand(operands, 0)?;
            let lane_bits = match instruction.code() {
                Psllw_xmm_imm8 | Psrlw_xmm_imm8 | Psraw_xmm_imm8 => 16,
                Pslld_xmm_imm8 | Psrld_xmm_imm8 | Psrad_xmm_imm8 => 32,
                _ => 64,
            };
            let op = match instruction.code() {
                Psllw_xmm_imm8 | Pslld_xmm_imm8 | Psllq_xmm_imm8 => BinaryOp::ShiftLeft,
                Psrlw_xmm_imm8 | Psrld_xmm_imm8 | Psrlq_xmm_imm8 => BinaryOp::ShiftRight,
                _ => BinaryOp::ShiftArithmeticRight,
            };
            let count = immediate8(instruction, 1)?;
            write(whole(0)?, packed_lane_shift(register, lane_bits, op, count))
        }
        _ => {
            // The packed integer arithmetic, as `x86_simd` models it.
            if let Some((op, lane_bits)) = match instruction.code() {
                Paddb_xmm_xmmm128 => Some((PackedBinaryOp::Add, 8)),
                Paddw_xmm_xmmm128 => Some((PackedBinaryOp::Add, 16)),
                Paddd_xmm_xmmm128 => Some((PackedBinaryOp::Add, 32)),
                Paddq_xmm_xmmm128 => Some((PackedBinaryOp::Add, 64)),
                Psubb_xmm_xmmm128 => Some((PackedBinaryOp::Subtract, 8)),
                Psubw_xmm_xmmm128 => Some((PackedBinaryOp::Subtract, 16)),
                Psubd_xmm_xmmm128 => Some((PackedBinaryOp::Subtract, 32)),
                Psubq_xmm_xmmm128 => Some((PackedBinaryOp::Subtract, 64)),
                Pmullw_xmm_xmmm128 => Some((PackedBinaryOp::Multiply, 16)),
                Pmulld_xmm_xmmm128 => Some((PackedBinaryOp::Multiply, 32)),
                _ => None,
            } {
                let destination = whole(0)?;
                let value = Value::PackedBinary {
                    op,
                    left: Box::new(read(destination.clone())),
                    right: Box::new(read(whole(1)?)),
                    bits: 128,
                    lane_bits,
                };
                return Some(vec![write(destination, value)]);
            }
            // The packed conversions (IR schema 48 on x86-64) and the
            // packed floating-point arithmetic: one `Effect::X86Float`
            // replacing the whole destination register.
            let (op, bits) = match instruction.code() {
                Cvtdq2pd_xmm_xmmm64 => (PackedFromSigned, 64),
                Cvtdq2ps_xmm_xmmm128 => (PackedFromSigned, 32),
                Cvtps2pd_xmm_xmmm64 => (PackedWiden, 64),
                Cvtpd2ps_xmm_xmmm128 => (PackedNarrow, 32),
                Cvtps2dq_xmm_xmmm128 => (PackedToSigned, 32),
                Cvtpd2dq_xmm_xmmm128 => (PackedToSigned, 64),
                Cvttps2dq_xmm_xmmm128 => (PackedToSignedTruncate, 32),
                Cvttpd2dq_xmm_xmmm128 => (PackedToSignedTruncate, 64),
                Addps_xmm_xmmm128 => (PackedAdd, 32),
                Addpd_xmm_xmmm128 => (PackedAdd, 64),
                Subps_xmm_xmmm128 => (PackedSubtract, 32),
                Subpd_xmm_xmmm128 => (PackedSubtract, 64),
                Mulps_xmm_xmmm128 => (PackedMultiply, 32),
                Mulpd_xmm_xmmm128 => (PackedMultiply, 64),
                Divps_xmm_xmmm128 => (PackedDivide, 32),
                Divpd_xmm_xmmm128 => (PackedDivide, 64),
                Minps_xmm_xmmm128 => (PackedMinimum, 32),
                Minpd_xmm_xmmm128 => (PackedMinimum, 64),
                Maxps_xmm_xmmm128 => (PackedMaximum, 32),
                Maxpd_xmm_xmmm128 => (PackedMaximum, 64),
                Sqrtps_xmm_xmmm128 => (PackedSquareRoot, 32),
                Sqrtpd_xmm_xmmm128 => (PackedSquareRoot, 64),
                _ => return None,
            };
            if instruction.op_count() != 2 {
                return None;
            }
            let destination = xmm_operand(operands, 0)?;
            let integer_bits = op.is_packed_integer().then_some(32);
            let source_bits = op.source_bits(bits, integer_bits)?;
            let source = operands.location_bits(1, source_bits)?;
            if instruction.op1_kind() == OpKind::Register && !instruction.op1_register().is_xmm() {
                return None;
            }
            return Some(vec![Effect::X86Float {
                op,
                bits,
                integer_bits,
                register: xmm_slice(destination, 128),
                source: read(source),
            }]);
        }
    };
    Some(vec![effect])
}

/// The remaining legacy packed SSE operations (IR schema 66), following
/// the Intel SDM operation pseudocode: the unpacks and PALIGNR as lane
/// gathers, PINSRB/W/D and PEXTRB/D as lane slice writes and reads (as
/// PEXTRW is at schema 64), PMOVMSKB/MOVMSKPS/PD as sign-bit gathers,
/// the packed integer compares, minima, maxima, saturating arithmetic,
/// packs, PMULHW/PMULHUW, PMADDWD, PSADBW, PAVGB/W, PSHUFB and the
/// register-count lane shifts as [`Value::PackedBinary`], MOVNTPS/PD/DQ
/// as plain 128-bit stores (the non-temporal hint changes no value),
/// STMXCSR/LDMXCSR on the `mxcsr` control and `mxcsr_status` flag
/// pseudo-registers the `Effect::X86Float` forms read and write, and
/// CMPPS/PD/SS/SD as `Effect::X86Float` compare masks. The MMX forms
/// stay opaque: an MM register aliases an x87 physical register and its
/// tag word, which no 64-bit root here names honestly. The SSSE3 and
/// SSE4.1 forms not named here (PHADDW, PSIGNB, PABSB, BLENDPS,
/// INSERTPS, PMOVSXBW, PTEST, DPPS and their kin), the string compares
/// (PCMPISTRI and family), MASKMOVDQU and the VEX and EVEX encodings
/// stay opaque too. Memory operands keep the 32-bit effective address
/// and segment rules of the integer lift.
fn lift_sse_packed_remainder(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Code::*;
    use PackedBinaryOp::*;
    let instruction = operands.instruction;
    if instruction.encoding() != iced_x86::EncodingKind::Legacy {
        return None;
    }
    let whole = |operand: u32| operands.location_bits(operand, 128);
    // A two-operand packed integer operation on the whole register.
    let packed = |op: PackedBinaryOp, lane_bits: u16| -> Option<Effect> {
        let destination = whole(0)?;
        let value = Value::PackedBinary {
            op,
            left: Box::new(read(destination.clone())),
            right: Box::new(read(whole(1)?)),
            bits: 128,
            lane_bits,
        };
        Some(write(destination, value))
    };
    let effect = match instruction.code() {
        Punpcklbw_xmm_xmmm128 => unpack_lanes(operands, 8, false)?,
        Punpcklwd_xmm_xmmm128 => unpack_lanes(operands, 16, false)?,
        Punpckldq_xmm_xmmm128 | Unpcklps_xmm_xmmm128 => unpack_lanes(operands, 32, false)?,
        Punpcklqdq_xmm_xmmm128 | Unpcklpd_xmm_xmmm128 => unpack_lanes(operands, 64, false)?,
        Punpckhbw_xmm_xmmm128 => unpack_lanes(operands, 8, true)?,
        Punpckhwd_xmm_xmmm128 => unpack_lanes(operands, 16, true)?,
        Punpckhdq_xmm_xmmm128 | Unpckhps_xmm_xmmm128 => unpack_lanes(operands, 32, true)?,
        Punpckhqdq_xmm_xmmm128 | Unpckhpd_xmm_xmmm128 => unpack_lanes(operands, 64, true)?,
        Palignr_xmm_xmmm128_imm8 => {
            // Result byte `i` is byte `i + imm8` of the concatenation
            // source:destination (the source is the low half); a byte
            // past the concatenation is zero.
            let imm = immediate8(instruction, 2)?;
            let destination = PackedLanes::of(operands, 0)?;
            let source = PackedLanes::of(operands, 1)?;
            let terms = (0..16u64)
                .map(|i| {
                    let index = i + imm;
                    let lane = if index < 16 {
                        source.lane(index, 8)
                    } else if index < 32 {
                        destination.lane(index - 16, 8)
                    } else {
                        Value::Constant {
                            value: 0,
                            bits: 128,
                        }
                    };
                    if i == 0 {
                        lane
                    } else {
                        binary(
                            BinaryOp::ShiftLeft,
                            lane,
                            Value::Constant {
                                value: i * 8,
                                bits: 128,
                            },
                            128,
                        )
                    }
                })
                .collect();
            write(whole(0)?, or_all_lanes(terms))
        }
        Pinsrb_xmm_r32m8_imm8 | Pinsrw_xmm_r32m16_imm8 | Pinsrd_xmm_rm32_imm8 => {
            let lane_bits: u16 = match instruction.code() {
                Pinsrb_xmm_r32m8_imm8 => 8,
                Pinsrw_xmm_r32m16_imm8 => 16,
                _ => 32,
            };
            let destination = xmm_operand(operands, 0)?;
            let lane = immediate8(instruction, 2)? % u64::from(128 / lane_bits);
            // A general-register source contributes its low lane; a
            // memory source is read at the lane width.
            let source = match instruction.op1_kind() {
                OpKind::Register => {
                    let slice = register_slice(instruction.op1_register())?;
                    read(Location::Register {
                        slice: RegisterSlice {
                            bits: u8::try_from(lane_bits).ok()?,
                            ..slice
                        },
                    })
                }
                OpKind::Memory => read(operands.location_bits(1, lane_bits)?),
                _ => return None,
            };
            write(
                Location::Register {
                    slice: xmm_slice_at(
                        destination,
                        (lane * u64::from(lane_bits)) as u8,
                        lane_bits as u8,
                    ),
                },
                source,
            )
        }
        Pextrb_r32m8_xmm_imm8 | Pextrd_rm32_xmm_imm8 => {
            let lane_bits: u16 = if instruction.code() == Pextrb_r32m8_xmm_imm8 {
                8
            } else {
                32
            };
            let source = xmm_operand(operands, 1)?;
            let lane = immediate8(instruction, 2)? % u64::from(128 / lane_bits);
            let value = read(Location::Register {
                slice: xmm_slice_at(source, (lane * u64::from(lane_bits)) as u8, lane_bits as u8),
            });
            // As PEXTRW at schema 64: a general-purpose destination
            // receives the lane zero-extended to 32 bits, a memory
            // destination the lane itself.
            let bits = if instruction.op0_kind() == OpKind::Register {
                32
            } else {
                lane_bits
            };
            let value = if bits > lane_bits {
                Value::Extend {
                    value: Box::new(value),
                    bits,
                    signed: false,
                }
            } else {
                value
            };
            write(operands.location_bits(0, bits)?, value)
        }
        Pmovmskb_r32_xmm | Movmskps_r32_xmm | Movmskpd_r32_xmm => {
            let lane_bits: u16 = match instruction.code() {
                Pmovmskb_r32_xmm => 8,
                Movmskps_r32_xmm => 32,
                _ => 64,
            };
            let source = xmm_operand(operands, 1)?;
            let terms = (0..128 / lane_bits)
                .map(|lane| {
                    let sign = Value::Extend {
                        value: Box::new(read(Location::Register {
                            slice: xmm_slice_at(
                                source,
                                (lane * lane_bits + lane_bits - 1) as u8,
                                1,
                            ),
                        })),
                        bits: 32,
                        signed: false,
                    };
                    if lane == 0 {
                        sign
                    } else {
                        binary(
                            BinaryOp::ShiftLeft,
                            sign,
                            Value::Constant {
                                value: u64::from(lane),
                                bits: 32,
                            },
                            32,
                        )
                    }
                })
                .collect();
            write(operands.location_bits(0, 32)?, or_all_terms(terms, 32))
        }
        Movntps_m128_xmm | Movntpd_m128_xmm | Movntdq_m128_xmm => write(whole(0)?, read(whole(1)?)),
        Stmxcsr_m32 => {
            // The stored word is the control fields (bits 15:6, the
            // `mxcsr` pseudo-register) over the exception flags (bits
            // 5:0, `mxcsr_status`).
            let value = binary(
                BinaryOp::Or,
                read(Location::Register {
                    slice: mxcsr_slice("mxcsr"),
                }),
                read(Location::Register {
                    slice: mxcsr_slice("mxcsr_status"),
                }),
                32,
            );
            write(operands.location_bits(0, 32)?, value)
        }
        Ldmxcsr_m32 => {
            // The loaded word splits the same way. Bits above 15 are
            // reserved and fault when set, so on the successful path
            // the masks lose nothing.
            let source = read(operands.location_bits(0, 32)?);
            let masked = |mask: u64| {
                binary(
                    BinaryOp::And,
                    source.clone(),
                    Value::Constant {
                        value: mask,
                        bits: 32,
                    },
                    32,
                )
            };
            return Some(vec![
                Effect::Write {
                    destination: Location::Register {
                        slice: mxcsr_slice("mxcsr"),
                    },
                    value: masked(0xffc0),
                    zero_extend_upper: true,
                },
                Effect::Write {
                    destination: Location::Register {
                        slice: mxcsr_slice("mxcsr_status"),
                    },
                    value: masked(0x3f),
                    zero_extend_upper: true,
                },
            ]);
        }
        Psllw_xmm_xmmm128 | Pslld_xmm_xmmm128 | Psllq_xmm_xmmm128 | Psrlw_xmm_xmmm128
        | Psrld_xmm_xmmm128 | Psrlq_xmm_xmmm128 | Psraw_xmm_xmmm128 | Psrad_xmm_xmmm128 => {
            let lane_bits = match instruction.code() {
                Psllw_xmm_xmmm128 | Psrlw_xmm_xmmm128 | Psraw_xmm_xmmm128 => 16,
                Pslld_xmm_xmmm128 | Psrld_xmm_xmmm128 | Psrad_xmm_xmmm128 => 32,
                _ => 64,
            };
            let op = match instruction.code() {
                Psllw_xmm_xmmm128 | Pslld_xmm_xmmm128 | Psllq_xmm_xmmm128 => ShiftLeftByCount,
                Psrlw_xmm_xmmm128 | Psrld_xmm_xmmm128 | Psrlq_xmm_xmmm128 => ShiftRightByCount,
                _ => ShiftArithmeticRightByCount,
            };
            // The count is the low quadword of the source operand.
            let destination = whole(0)?;
            let count = Value::Extend {
                value: Box::new(read(operands.location_bits(1, 64)?)),
                bits: 128,
                signed: false,
            };
            let value = Value::PackedBinary {
                op,
                left: Box::new(read(destination.clone())),
                right: Box::new(count),
                bits: 128,
                lane_bits,
            };
            write(destination, value)
        }
        Cmpps_xmm_xmmm128_imm8
        | Cmppd_xmm_xmmm128_imm8
        | Cmpss_xmm_xmmm32_imm8
        | Cmpsd_xmm_xmmm64_imm8 => {
            use X86FloatOp::*;
            let predicate = immediate8(instruction, 2)? & 7;
            let packed_form = matches!(
                instruction.code(),
                Cmpps_xmm_xmmm128_imm8 | Cmppd_xmm_xmmm128_imm8
            );
            let op = match (packed_form, predicate) {
                (true, 0) => PackedCompareEqual,
                (true, 1) => PackedCompareLessThan,
                (true, 2) => PackedCompareLessOrEqual,
                (true, 3) => PackedCompareUnordered,
                (true, 4) => PackedCompareNotEqual,
                (true, 5) => PackedCompareNotLessThan,
                (true, 6) => PackedCompareNotLessOrEqual,
                (true, _) => PackedCompareOrdered,
                (false, 0) => CompareEqualMask,
                (false, 1) => CompareLessThanMask,
                (false, 2) => CompareLessOrEqualMask,
                (false, 3) => CompareUnorderedMask,
                (false, 4) => CompareNotEqualMask,
                (false, 5) => CompareNotLessThanMask,
                (false, 6) => CompareNotLessOrEqualMask,
                (false, _) => CompareOrderedMask,
            };
            let bits = match instruction.code() {
                Cmpps_xmm_xmmm128_imm8 | Cmpss_xmm_xmmm32_imm8 => 32,
                _ => 64,
            };
            let destination = xmm_operand(operands, 0)?;
            let source_bits = op.source_bits(bits, None)?;
            let source = operands.location_bits(1, source_bits)?;
            if instruction.op1_kind() == OpKind::Register && !instruction.op1_register().is_xmm() {
                return None;
            }
            return Some(vec![Effect::X86Float {
                op,
                bits,
                integer_bits: None,
                register: xmm_slice(destination, 128),
                source: read(source),
            }]);
        }
        _ => {
            let (op, lane_bits) = match instruction.code() {
                Pcmpeqb_xmm_xmmm128 => (CompareEqual, 8),
                Pcmpeqw_xmm_xmmm128 => (CompareEqual, 16),
                Pcmpeqd_xmm_xmmm128 => (CompareEqual, 32),
                Pcmpeqq_xmm_xmmm128 => (CompareEqual, 64),
                Pcmpgtb_xmm_xmmm128 => (CompareGreaterSigned, 8),
                Pcmpgtw_xmm_xmmm128 => (CompareGreaterSigned, 16),
                Pcmpgtd_xmm_xmmm128 => (CompareGreaterSigned, 32),
                Pcmpgtq_xmm_xmmm128 => (CompareGreaterSigned, 64),
                Pmaxsb_xmm_xmmm128 => (MaximumSigned, 8),
                Pmaxsw_xmm_xmmm128 => (MaximumSigned, 16),
                Pmaxsd_xmm_xmmm128 => (MaximumSigned, 32),
                Pmaxub_xmm_xmmm128 => (MaximumUnsigned, 8),
                Pmaxuw_xmm_xmmm128 => (MaximumUnsigned, 16),
                Pmaxud_xmm_xmmm128 => (MaximumUnsigned, 32),
                Pminsb_xmm_xmmm128 => (MinimumSigned, 8),
                Pminsw_xmm_xmmm128 => (MinimumSigned, 16),
                Pminsd_xmm_xmmm128 => (MinimumSigned, 32),
                Pminub_xmm_xmmm128 => (MinimumUnsigned, 8),
                Pminuw_xmm_xmmm128 => (MinimumUnsigned, 16),
                Pminud_xmm_xmmm128 => (MinimumUnsigned, 32),
                Paddsb_xmm_xmmm128 => (SignedSaturatingAdd, 8),
                Paddsw_xmm_xmmm128 => (SignedSaturatingAdd, 16),
                Paddusb_xmm_xmmm128 => (UnsignedSaturatingAdd, 8),
                Paddusw_xmm_xmmm128 => (UnsignedSaturatingAdd, 16),
                Psubsb_xmm_xmmm128 => (SignedSaturatingSubtract, 8),
                Psubsw_xmm_xmmm128 => (SignedSaturatingSubtract, 16),
                Psubusb_xmm_xmmm128 => (UnsignedSaturatingSubtract, 8),
                Psubusw_xmm_xmmm128 => (UnsignedSaturatingSubtract, 16),
                Pmulhw_xmm_xmmm128 => (MultiplyHighSigned, 16),
                Pmulhuw_xmm_xmmm128 => (MultiplyHighUnsigned, 16),
                Pmaddwd_xmm_xmmm128 => (MultiplyAddWords, 16),
                Psadbw_xmm_xmmm128 => (SumAbsoluteDifferences, 8),
                Pavgb_xmm_xmmm128 => (AverageUnsigned, 8),
                Pavgw_xmm_xmmm128 => (AverageUnsigned, 16),
                Pshufb_xmm_xmmm128 => (ShuffleBytes, 8),
                Packsswb_xmm_xmmm128 => (PackSignedSaturate, 16),
                Packssdw_xmm_xmmm128 => (PackSignedSaturate, 32),
                Packuswb_xmm_xmmm128 => (PackUnsignedSaturate, 16),
                Packusdw_xmm_xmmm128 => (PackUnsignedSaturate, 32),
                _ => return None,
            };
            packed(op, lane_bits)?
        }
    };
    Some(vec![effect])
}

/// PUNPCKL*/PUNPCKH* and UNPCKL/HPS/PD: interleave the low or high
/// halves of the destination and the source, destination lane first,
/// as `x86_simd_shuffle` models them for x86-64.
fn unpack_lanes(operands: Operands<'_>, lane_bits: u16, high: bool) -> Option<Effect> {
    let destination = PackedLanes::of(operands, 0)?;
    let source = PackedLanes::of(operands, 1)?;
    let half = u64::from(128 / lane_bits / 2);
    let first = if high { half } else { 0 };
    let mut picks = Vec::with_capacity(2 * half as usize);
    for k in 0..half {
        picks.push((&destination, first + k));
        picks.push((&source, first + k));
    }
    Some(write(
        operands.location_bits(0, 128)?,
        gather_lanes(&picks, lane_bits),
    ))
}

/// The 32-bit slice of an MXCSR pseudo-register root (`mxcsr` for the
/// control fields, `mxcsr_status` for the exception flags).
fn mxcsr_slice(root: &str) -> RegisterSlice {
    RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits: 32,
    }
}

fn packed_logic(operands: Operands<'_>, op: BinaryOp) -> Option<Effect> {
    let destination = operands.location_bits(0, 128)?;
    let source = operands.location_bits(1, 128)?;
    let value = binary(op, read(destination.clone()), read(source), 128);
    Some(write(destination, value))
}

/// MOVD/MOVQ, as the x86-64 lift models them: a move into an XMM
/// register clears the lanes above the scalar, a move out writes the
/// low lane.
fn packed_scalar_move(operands: Operands<'_>, bits: u16) -> Option<Effect> {
    let instruction = operands.instruction;
    let into_xmm =
        instruction.op0_kind() == OpKind::Register && instruction.op0_register().is_xmm();
    let destination_bits = if into_xmm { 128 } else { bits };
    let destination = operands.location_bits(0, destination_bits)?;
    let source = read(operands.location_bits(1, bits)?);
    let value = if into_xmm {
        Value::Extend {
            value: Box::new(source),
            bits: 128,
            signed: false,
        }
    } else {
        source
    };
    Some(write(destination, value))
}

/// MOVLPD/MOVHPD/MOVLPS/MOVHPS: one 64-bit lane of an XMM register
/// loaded from or stored to memory, the other lane kept.
fn half_move(operands: Operands<'_>, low_bit: u8, load: bool) -> Option<Effect> {
    if load {
        let destination = xmm_operand(operands, 0)?;
        Some(write(
            Location::Register {
                slice: xmm_slice_at(destination, low_bit, 64),
            },
            read(operands.location_bits(1, 64)?),
        ))
    } else {
        let source = xmm_operand(operands, 1)?;
        Some(write(
            operands.location_bits(0, 64)?,
            read(Location::Register {
                slice: xmm_slice_at(source, low_bit, 64),
            }),
        ))
    }
}

fn xmm_operand(operands: Operands<'_>, operand: u32) -> Option<Register> {
    let instruction = operands.instruction;
    (instruction.op_kind(operand) == OpKind::Register)
        .then(|| instruction.op_register(operand))
        .filter(|register| register.is_xmm() && register.number() < 8)
}

fn immediate8(instruction: &Instruction, operand: u32) -> Option<u64> {
    (instruction.op_kind(operand) == OpKind::Immediate8)
        .then(|| u64::from(instruction.immediate8()))
}

fn xmm_slice_at(register: Register, low_bit: u8, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("xmm{}", register.number()).into(),
        low_bit,
        bits,
    }
}

/// The lanes of a packed operand: an XMM register's slices, or a
/// 128-bit memory operand read once per lane at its offset, as
/// `x86_simd_shuffle` models them for x86-64.
enum PackedLanes {
    Register(Register),
    Memory(Location),
}

impl PackedLanes {
    fn of(operands: Operands<'_>, operand: u32) -> Option<Self> {
        match operands.instruction.op_kind(operand) {
            OpKind::Register => xmm_operand(operands, operand).map(Self::Register),
            OpKind::Memory => operands.location_bits(operand, 128).map(Self::Memory),
            _ => None,
        }
    }

    /// Lane `index` of `lane_bits`, zero-extended to 128 bits.
    fn lane(&self, index: u64, lane_bits: u16) -> Value {
        let low_bit = index * u64::from(lane_bits);
        match self {
            Self::Register(register) => Value::Extend {
                value: Box::new(read(Location::Register {
                    slice: xmm_slice_at(*register, low_bit as u8, lane_bits as u8),
                })),
                bits: 128,
                signed: false,
            },
            Self::Memory(location) => {
                let shifted = if low_bit == 0 {
                    read(location.clone())
                } else {
                    binary(
                        BinaryOp::ShiftRight,
                        read(location.clone()),
                        Value::Constant {
                            value: low_bit,
                            bits: 128,
                        },
                        128,
                    )
                };
                if lane_bits == 128 {
                    shifted
                } else {
                    let mask = if lane_bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << lane_bits) - 1
                    };
                    binary(
                        BinaryOp::And,
                        shifted,
                        Value::Constant {
                            value: mask,
                            bits: 128,
                        },
                        128,
                    )
                }
            }
        }
    }
}

/// The value whose lane `i` is lane `picks[i].1` of `picks[i].0`.
fn gather_lanes(picks: &[(&PackedLanes, u64)], lane_bits: u16) -> Value {
    let terms = picks
        .iter()
        .enumerate()
        .map(|(position, (lanes, index))| {
            let lane = lanes.lane(*index, lane_bits);
            let at = position as u64 * u64::from(lane_bits);
            if at == 0 {
                lane
            } else {
                binary(
                    BinaryOp::ShiftLeft,
                    lane,
                    Value::Constant {
                        value: at,
                        bits: 128,
                    },
                    128,
                )
            }
        })
        .collect();
    or_all_lanes(terms)
}

/// Each `lane_bits` lane of the register shifted by an immediate count,
/// as `x86_simd_shuffle` models it: a logical shift by the lane width
/// or more clears the lane, an arithmetic one fills it with its sign
/// bit (Intel SDM PSRAW/PSRAD).
fn packed_lane_shift(register: Register, lane_bits: u16, op: BinaryOp, count: u64) -> Value {
    let lanes = 128 / lane_bits;
    if op != BinaryOp::ShiftArithmeticRight && count >= u64::from(lane_bits) {
        return Value::Constant {
            value: 0,
            bits: 128,
        };
    }
    let count = count.min(u64::from(lane_bits) - 1);
    let terms = (0..lanes)
        .map(|lane| {
            let low_bit = lane * lane_bits;
            let value = read(Location::Register {
                slice: xmm_slice_at(register, low_bit as u8, lane_bits as u8),
            });
            let shifted = binary(
                op,
                value,
                Value::Constant {
                    value: count,
                    bits: lane_bits,
                },
                lane_bits,
            );
            let wide = Value::Extend {
                value: Box::new(shifted),
                bits: 128,
                signed: false,
            };
            if low_bit == 0 {
                wide
            } else {
                binary(
                    BinaryOp::ShiftLeft,
                    wide,
                    Value::Constant {
                        value: u64::from(low_bit),
                        bits: 128,
                    },
                    128,
                )
            }
        })
        .collect();
    or_all_lanes(terms)
}

/// OR of the terms as a balanced tree, so that the expression stays
/// shallow.
fn or_all_lanes(terms: Vec<Value>) -> Value {
    or_all_terms(terms, 128)
}

fn or_all_terms(mut terms: Vec<Value>, bits: u16) -> Value {
    while terms.len() > 1 {
        let mut next = Vec::with_capacity(terms.len().div_ceil(2));
        let mut iter = terms.into_iter();
        while let Some(left) = iter.next() {
            next.push(match iter.next() {
                Some(right) => binary(BinaryOp::Or, left, right, bits),
                None => left,
            });
        }
        terms = next;
    }
    terms.pop().unwrap_or(Value::Constant { value: 0, bits })
}

/// The x87 floating-point stack (IR schema 63) and SAHF, which the
/// `fnstsw ax` / `sahf` compare pattern needs. One [`Effect::X87`] per
/// instruction; the environment and state save/restore forms
/// (FLDENV/FNSTENV/FRSTOR/FNSAVE/FXSAVE), the BCD forms (FBLD/FBSTP),
/// LAHF (whose `Effect::X86LoadAh` names the x86-64 accumulator root)
/// and the undocumented alias encodings iced names with an opcode
/// suffix stay opaque, as do the Cyrix forms. Memory operands keep the
/// 32-bit effective address and segment rules of the integer lift.
fn lift_x87(operands: Operands<'_>) -> Option<Vec<Effect>> {
    use Code::*;
    use X87Op::*;
    let instruction = operands.instruction;
    if instruction.encoding() != iced_x86::EncodingKind::Legacy {
        return None;
    }
    // FWAIT and FNOP check for a pending unmasked exception and
    // otherwise change no state; the trap is outside the successful
    // path, as for the arithmetic forms.
    if matches!(instruction.code(), Wait | Fnop) {
        return Some(vec![Effect::Nop]);
    }
    if instruction.code() == Sahf {
        return Some(vec![Effect::Flags {
            op: BinaryOp::Or,
            rule: FlagRule::X86StoreAh,
            left: read(Location::Register {
                slice: register_slice(Register::AH)?,
            }),
            right: Value::Constant { value: 0, bits: 8 },
            bits: 8,
        }]);
    }
    let memory = |bits: u16| -> Option<Box<Value>> {
        (instruction.op0_kind() == OpKind::Memory)
            .then(|| {
                operands
                    .location_bits(0, bits)
                    .map(|location| Box::new(read(location)))
            })
            .flatten()
    };
    let destination = |bits: u16| -> Option<Location> {
        (instruction.op0_kind() == OpKind::Memory)
            .then(|| operands.location_bits(0, bits))
            .flatten()
    };
    // The st(i) an encoding names: the operand that is not st(0), or
    // st(0) itself for `fld st(0)` and its kin.
    let register = (0..instruction.op_count())
        .filter(|&operand| instruction.op_kind(operand) == OpKind::Register)
        .filter_map(|operand| st_index(instruction.op_register(operand)))
        .max();
    let effect = |op: X87Op,
                  bits: u16,
                  register: Option<u8>,
                  pops: u8,
                  source: Option<Box<Value>>,
                  destination: Option<Location>| {
        vec![Effect::X87 {
            op,
            bits,
            register,
            pops,
            source,
            destination,
        }]
    };
    let load = |op: X87Op, bits: u16| Some(effect(op, bits, None, 0, Some(memory(bits)?), None));
    let store = |op: X87Op, bits: u16, pops: u8| {
        Some(effect(op, bits, None, pops, None, Some(destination(bits)?)))
    };
    let stack = |op: X87Op, pops: u8| Some(effect(op, 80, None, pops, None, None));
    let named = |op: X87Op, pops: u8| Some(effect(op, 80, Some(register?), pops, None, None));
    // An arithmetic or compare form whose source is memory or st(i).
    let binary = |op: X87Op, bits: u16, pops: u8| -> Option<Vec<Effect>> {
        if instruction.op0_kind() == OpKind::Memory {
            Some(effect(op, bits, None, pops, Some(memory(bits)?), None))
        } else {
            Some(effect(op, 80, Some(register?), pops, None, None))
        }
    };
    match instruction.code() {
        Fld_m32fp => load(Load, 32),
        Fld_m64fp => load(Load, 64),
        Fld_m80fp => load(Load, 80),
        Fild_m16int => load(LoadInteger, 16),
        Fild_m32int => load(LoadInteger, 32),
        Fild_m64int => load(LoadInteger, 64),
        Fld_sti => named(LoadRegister, 0),
        Fld1 => stack(LoadOne, 0),
        Fldz => stack(LoadZero, 0),
        Fldpi => stack(LoadPi, 0),
        Fldl2t => stack(LoadLog2Ten, 0),
        Fldl2e => stack(LoadLog2E, 0),
        Fldlg2 => stack(LoadLog10Two, 0),
        Fldln2 => stack(LoadLnTwo, 0),
        Fst_m32fp => store(Store, 32, 0),
        Fst_m64fp => store(Store, 64, 0),
        Fstp_m32fp => store(Store, 32, 1),
        Fstp_m64fp => store(Store, 64, 1),
        Fstp_m80fp => store(Store, 80, 1),
        Fst_sti => named(Store, 0),
        Fstp_sti => named(Store, 1),
        Fist_m16int => store(StoreInteger, 16, 0),
        Fist_m32int => store(StoreInteger, 32, 0),
        Fistp_m16int => store(StoreInteger, 16, 1),
        Fistp_m32int => store(StoreInteger, 32, 1),
        Fistp_m64int => store(StoreInteger, 64, 1),
        Fisttp_m16int => store(StoreIntegerTruncate, 16, 1),
        Fisttp_m32int => store(StoreIntegerTruncate, 32, 1),
        Fisttp_m64int => store(StoreIntegerTruncate, 64, 1),
        Fxch_st0_sti => named(Exchange, 0),
        Ffree_sti => named(Free, 0),
        Ffreep_sti => named(FreePop, 1),
        Fadd_m32fp | Fadd_st0_sti => binary(Add, 32, 0),
        Fadd_m64fp => binary(Add, 64, 0),
        Fsub_m32fp | Fsub_st0_sti => binary(Subtract, 32, 0),
        Fsub_m64fp => binary(Subtract, 64, 0),
        Fsubr_m32fp | Fsubr_st0_sti => binary(SubtractReverse, 32, 0),
        Fsubr_m64fp => binary(SubtractReverse, 64, 0),
        Fmul_m32fp | Fmul_st0_sti => binary(Multiply, 32, 0),
        Fmul_m64fp => binary(Multiply, 64, 0),
        Fdiv_m32fp | Fdiv_st0_sti => binary(Divide, 32, 0),
        Fdiv_m64fp => binary(Divide, 64, 0),
        Fdivr_m32fp | Fdivr_st0_sti => binary(DivideReverse, 32, 0),
        Fdivr_m64fp => binary(DivideReverse, 64, 0),
        Fiadd_m16int => load(AddInteger, 16),
        Fiadd_m32int => load(AddInteger, 32),
        Fisub_m16int => load(SubtractInteger, 16),
        Fisub_m32int => load(SubtractInteger, 32),
        Fisubr_m16int => load(SubtractReverseInteger, 16),
        Fisubr_m32int => load(SubtractReverseInteger, 32),
        Fimul_m16int => load(MultiplyInteger, 16),
        Fimul_m32int => load(MultiplyInteger, 32),
        Fidiv_m16int => load(DivideInteger, 16),
        Fidiv_m32int => load(DivideInteger, 32),
        Fidivr_m16int => load(DivideReverseInteger, 16),
        Fidivr_m32int => load(DivideReverseInteger, 32),
        Fadd_sti_st0 => named(AddTo, 0),
        Faddp_sti_st0 => named(AddTo, 1),
        Fsub_sti_st0 => named(SubtractTo, 0),
        Fsubp_sti_st0 => named(SubtractTo, 1),
        Fsubr_sti_st0 => named(SubtractReverseTo, 0),
        Fsubrp_sti_st0 => named(SubtractReverseTo, 1),
        Fmul_sti_st0 => named(MultiplyTo, 0),
        Fmulp_sti_st0 => named(MultiplyTo, 1),
        Fdiv_sti_st0 => named(DivideTo, 0),
        Fdivp_sti_st0 => named(DivideTo, 1),
        Fdivr_sti_st0 => named(DivideReverseTo, 0),
        Fdivrp_sti_st0 => named(DivideReverseTo, 1),
        Fcom_m32fp | Fcom_st0_sti => binary(Compare, 32, 0),
        Fcom_m64fp => binary(Compare, 64, 0),
        Fcomp_m32fp | Fcomp_st0_sti => binary(Compare, 32, 1),
        Fcomp_m64fp => binary(Compare, 64, 1),
        Fucom_st0_sti => named(CompareUnordered, 0),
        Fucomp_st0_sti => named(CompareUnordered, 1),
        Ficom_m16int => Some(effect(CompareInteger, 16, None, 0, Some(memory(16)?), None)),
        Ficom_m32int => Some(effect(CompareInteger, 32, None, 0, Some(memory(32)?), None)),
        Ficomp_m16int => Some(effect(CompareInteger, 16, None, 1, Some(memory(16)?), None)),
        Ficomp_m32int => Some(effect(CompareInteger, 32, None, 1, Some(memory(32)?), None)),
        Fcomi_st0_sti => named(CompareEflags, 0),
        Fcomip_st0_sti => named(CompareEflags, 1),
        Fucomi_st0_sti => named(CompareEflagsUnordered, 0),
        Fucomip_st0_sti => named(CompareEflagsUnordered, 1),
        Fcompp => Some(effect(ComparePopTwice, 80, Some(1), 2, None, None)),
        Fucompp => Some(effect(CompareUnorderedPopTwice, 80, Some(1), 2, None, None)),
        Ftst => stack(CompareZero, 0),
        Fxam => stack(Examine, 0),
        Fchs => stack(Negate, 0),
        Fabs => stack(Absolute, 0),
        Fsqrt => stack(SquareRoot, 0),
        Fcmovb_st0_sti => named(MoveIfBelow, 0),
        Fcmove_st0_sti => named(MoveIfEqual, 0),
        Fcmovbe_st0_sti => named(MoveIfBelowOrEqual, 0),
        Fcmovu_st0_sti => named(MoveIfUnordered, 0),
        Fcmovnb_st0_sti => named(MoveIfNotBelow, 0),
        Fcmovne_st0_sti => named(MoveIfNotEqual, 0),
        Fcmovnbe_st0_sti => named(MoveIfNotBelowOrEqual, 0),
        Fcmovnu_st0_sti => named(MoveIfNotUnordered, 0),
        Fsin => stack(Sine, 0),
        Fcos => stack(Cosine, 0),
        Fsincos => stack(SineCosine, 0),
        Fptan => stack(Tangent, 0),
        Fpatan => stack(Arctangent, 1),
        Fyl2x => stack(YLog2X, 1),
        Fyl2xp1 => stack(YLog2XPlus1, 1),
        F2xm1 => stack(TwoToXMinus1, 0),
        Fprem => stack(PartialRemainder, 0),
        Fprem1 => stack(PartialRemainder1, 0),
        Fscale => stack(Scale, 0),
        Frndint => stack(RoundToInteger, 0),
        Fxtract => stack(Extract, 0),
        Fldcw_m2byte => load(LoadControl, 16),
        Fnstcw_m2byte | Fstcw_m2byte => store(StoreControl, 16, 0),
        Fnstsw_m2byte | Fstsw_m2byte => store(StoreStatus, 16, 0),
        Fnstsw_AX | Fstsw_AX => Some(effect(
            StoreStatus,
            16,
            None,
            0,
            None,
            Some(Location::Register {
                slice: register_slice(Register::AX)?,
            }),
        )),
        Fnclex | Fclex => stack(ClearExceptions, 0),
        Fninit | Finit => stack(Initialize, 0),
        Fincstp => stack(IncrementStackPointer, 0),
        Fdecstp => stack(DecrementStackPointer, 0),
        _ => None,
    }
}

/// The index of an x87 stack register operand, `st(i)`.
fn st_index(register: Register) -> Option<u8> {
    match register {
        Register::ST0 => Some(0),
        Register::ST1 => Some(1),
        Register::ST2 => Some(2),
        Register::ST3 => Some(3),
        Register::ST4 => Some(4),
        Register::ST5 => Some(5),
        Register::ST6 => Some(6),
        Register::ST7 => Some(7),
        _ => None,
    }
}

fn lift_integer(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    use Mnemonic::*;
    match instruction.mnemonic() {
        Inc | Dec | Neg | Not => lift_unary(operands),
        Imul => lift_imul(operands),
        Xchg => lift_xchg(operands),
        Bsf | Bsr => lift_bit_scan(operands),
        Cbw => lift_sign_extension(Register::AL, Register::AX),
        Cwde => lift_sign_extension(Register::AX, Register::EAX),
        Cwd => lift_sign_extension(Register::AX, Register::DX),
        Cdq => lift_sign_extension(Register::EAX, Register::EDX),
        Seto | Setno | Setb | Setae | Sete | Setne | Setbe | Seta | Sets | Setns | Setp | Setnp
        | Setl | Setge | Setle | Setg => lift_conditional(operands, true),
        Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns
        | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg => lift_conditional(operands, false),
        _ => arithmetic::lift(operands),
    }
}

fn lift_unary(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let value = read(destination.clone());
    let one = Value::Constant { value: 1, bits };
    let (op, left, right, rule) = match instruction.mnemonic() {
        Mnemonic::Inc => (BinaryOp::Add, value, one, Some(FlagRule::X86Increment)),
        Mnemonic::Dec => (BinaryOp::Subtract, value, one, Some(FlagRule::X86Decrement)),
        Mnemonic::Neg => (
            BinaryOp::Subtract,
            Value::Constant { value: 0, bits },
            value,
            Some(FlagRule::X86Subtract),
        ),
        Mnemonic::Not => (
            BinaryOp::Xor,
            value,
            Value::Constant {
                value: u64::from(u32::MAX) >> (32 - bits),
                bits,
            },
            None,
        ),
        _ => return None,
    };
    Some(arithmetic_effects32(destination, op, left, right, rule))
}

fn lift_imul(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let operand_count = instruction.op_count();
    if !matches!(operand_count, 2 | 3) {
        return None;
    }
    let destination @ Location::Register { .. } = operands.location(0)? else {
        return None;
    };
    let bits = location_bits(&destination);
    let left = operands.value(operand_count - 2, bits)?;
    let right = operands.value(operand_count - 1, bits)?;
    Some(arithmetic_effects32(
        destination,
        BinaryOp::Multiply,
        left,
        right,
        Some(FlagRule::X86SignedMultiply),
    ))
}

fn lift_xchg(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let first = operands.location(0)?;
    let second = operands.location(1)?;
    let (Location::Register { slice: left }, Location::Register { slice: right }) =
        (&first, &second)
    else {
        // The memory form is implicitly locked.
        return None;
    };
    Some(x86_core::exchange_registers(left.clone(), right.clone()))
}

fn lift_bit_scan(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let Location::Register { slice: destination } = operands.location(0)? else {
        return None;
    };
    let source = operands.value(1, u16::from(destination.bits))?;
    let op = if instruction.mnemonic() == Mnemonic::Bsf {
        X86BitCountOp::ForwardScan
    } else {
        X86BitCountOp::ReverseScan
    };
    Some(vec![Effect::X86BitCount {
        op,
        destination,
        source,
    }])
}

fn lift_sign_extension(low: Register, high: Register) -> Option<Vec<Effect>> {
    Some(x86_core::sign_extend_register(
        register_slice(low)?,
        register_slice(high)?,
    ))
}

fn lift_conditional(operands: Operands<'_>, set_byte: bool) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let (when_true, when_false) = if set_byte {
        (
            Value::Constant { value: 1, bits },
            Value::Constant { value: 0, bits },
        )
    } else {
        (operands.value(1, bits)?, read(destination.clone()))
    };
    let condition = SelectCondition::X86 {
        code: format!("{:?}", operands.instruction.condition_code()),
    };
    Some(vec![write(
        destination,
        Value::Select {
            condition,
            when_true: Box::new(when_true),
            when_false: Box::new(when_false),
            bits,
        },
    )])
}

fn lift_mov(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let value = operands.value(1, location_bits(&destination))?;
    Some(vec![write(destination, value)])
}

fn lift_extend(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination @ Location::Register { .. } = operands.location(0)? else {
        return None;
    };
    let source = operands.location(1)?;
    let bits = location_bits(&destination);
    let value = Value::Extend {
        value: Box::new(read(source)),
        bits,
        signed: instruction.mnemonic() == Mnemonic::Movsx,
    };
    Some(vec![write(destination, value)])
}

fn lift_lea(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination = operands.location(0)?;
    let address = effective_address(instruction, None)?;
    let bits = location_bits(&destination);
    Some(vec![write(destination, Value::Address { address, bits })])
}

fn lift_binary(
    operands: Operands<'_>,
    op: BinaryOp,
    rule: FlagRule,
    writes_result: bool,
) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let left = read(destination.clone());
    let right = operands.value(1, bits)?;
    if writes_result {
        Some(arithmetic_effects32(
            destination,
            op,
            left,
            right,
            Some(rule),
        ))
    } else {
        Some(vec![Effect::Flags {
            op,
            rule,
            left,
            right,
            bits,
        }])
    }
}

fn arithmetic_effects32(
    destination: Location,
    op: BinaryOp,
    left: Value,
    right: Value,
    rule: Option<FlagRule>,
) -> Vec<Effect> {
    let bits = location_bits(&destination);
    match rule {
        Some(rule) => vec![
            write(destination, binary(op, left.clone(), right.clone(), bits)),
            Effect::Flags {
                op,
                rule,
                left,
                right,
                bits,
            },
        ],
        None => vec![write(destination, binary(op, left, right, bits))],
    }
}

fn lift_push(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let bytes = -instruction.stack_pointer_increment();
    if !matches!(bytes, 2 | 4) {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let value = operands.value(0, bits)?;
    Some(vec![
        write(stack_memory("esp", bits, -i64::from(bytes)), value),
        adjust_stack_pointer(BinaryOp::Subtract, bytes as u64),
    ])
}

fn lift_pop(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let bytes = instruction.stack_pointer_increment();
    if !matches!(bytes, 2 | 4) {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let mut destination = operands.location(0)?;
    if location_bits(&destination) != bits {
        return None;
    }
    let mut effects = Vec::with_capacity(2);
    match &mut destination {
        Location::Register { slice } if slice.root == "esp" => {
            if slice.bits != 32 {
                return None;
            }
            // The load replaces the incremented stack pointer.
        }
        Location::Memory { address, .. } => {
            // POP addresses its destination using the incremented ESP.
            if address.base.as_ref().is_some_and(|base| base.root == "esp") {
                address.displacement += i64::from(bytes);
            }
            effects.push(adjust_stack_pointer(BinaryOp::Add, bytes as u64));
        }
        Location::Register { .. } => {
            effects.push(adjust_stack_pointer(BinaryOp::Add, bytes as u64));
        }
    }
    effects.push(write(destination, read(stack_memory("esp", bits, 0))));
    Some(effects)
}

fn lift_leave() -> Vec<Effect> {
    x86_core::leave(full_register("ebp"), full_register("esp"))
}

fn adjust_stack_pointer(op: BinaryOp, bytes: u64) -> Effect {
    let stack_pointer = Location::Register {
        slice: full_register("esp"),
    };
    write(
        stack_pointer.clone(),
        binary_constant(op, read(stack_pointer), bytes, 32),
    )
}

fn stack_memory(base: &str, bits: u16, displacement: i64) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            base: Some(full_register(base)),
            index: None,
            index_signed: false,
            scale: 1,
            displacement,
            address_bits: 32,
            linear_bits: None,
            absolute: None,
        }),
        bits,
    }
}

fn write(destination: Location, value: Value) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}

fn direct_target(instruction: &Instruction) -> ControlTarget {
    ControlTarget::Direct {
        address: instruction.near_branch_target(),
    }
}

#[derive(Clone, Copy)]
struct Operands<'a> {
    instruction: &'a Instruction,
    model_segments: bool,
}

impl Operands<'_> {
    fn value(self, operand: u32, bits: u16) -> Option<Value> {
        match self.location(operand) {
            Some(location) => (location_bits(&location) == bits).then(|| read(location)),
            None => operand_immediate(self.instruction, operand, bits),
        }
    }

    /// An operand of `bits` bits: an XMM register, a general register of
    /// that width, or a memory operand of that width at the 32-bit (or
    /// 16-bit, under an address-size prefix) effective address, with the
    /// segment rules of [`Operands::location`]. The SSE scalar lift reads
    /// its operands this way; the integer lift keeps the narrower
    /// [`Operands::location`], whose memory widths stop at 32 bits.
    fn location_bits(self, operand: u32, bits: u16) -> Option<Location> {
        let instruction = self.instruction;
        match instruction.op_kind(operand) {
            OpKind::Register => {
                let register = instruction.op_register(operand);
                let slice = if register.is_xmm() && register.number() < 8 {
                    xmm_slice(register, u8::try_from(bits).ok()?)
                } else {
                    register_slice(register).filter(|slice| u16::from(slice.bits) == bits)?
                };
                Some(Location::Register { slice })
            }
            OpKind::Memory => {
                let segment = match instruction.segment_prefix() {
                    Register::FS if self.model_segments => Some("fs"),
                    Register::GS if self.model_segments => Some("gs"),
                    Register::FS | Register::GS => return None,
                    _ => None,
                };
                Some(Location::Memory {
                    address: effective_address(instruction, segment)?,
                    bits,
                })
            }
            _ => None,
        }
    }

    fn location(self, operand: u32) -> Option<Location> {
        let instruction = self.instruction;
        match instruction.op_kind(operand) {
            OpKind::Register => Some(Location::Register {
                slice: register_slice(instruction.op_register(operand))?,
            }),
            OpKind::Memory => {
                let segment = match instruction.segment_prefix() {
                    Register::FS if self.model_segments => Some("fs"),
                    Register::GS if self.model_segments => Some("gs"),
                    Register::FS | Register::GS => return None,
                    _ => None,
                };
                let bits = instruction.memory_size().size().checked_mul(8)?;
                if !matches!(bits, 8 | 16 | 32) {
                    return None;
                }
                Some(Location::Memory {
                    address: effective_address(instruction, segment)?,
                    bits: bits as u16,
                })
            }
            _ => None,
        }
    }
}

fn effective_address(instruction: &Instruction, segment: Option<&str>) -> Option<EffectiveAddress> {
    let base = match instruction.memory_base() {
        Register::None => None,
        register => Some(register_slice(register)?),
    };
    let index = match instruction.memory_index() {
        Register::None => None,
        register => Some(register_slice(register)?),
    };
    let raw_displacement = instruction.memory_displacement32();
    let (address_bits, displacement, absolute) = match base.as_ref().or(index.as_ref()) {
        Some(register) if register.bits == 16 => (16, i64::from(raw_displacement as i16), None),
        Some(register) if register.bits == 32 => (32, i64::from(raw_displacement as i32), None),
        Some(_) => return None,
        None => match instruction.memory_displ_size() {
            2 => (16, 0, Some(u64::from(raw_displacement as u16))),
            4 => (32, 0, Some(u64::from(raw_displacement))),
            _ => return None,
        },
    };
    Some(EffectiveAddress::from(EffectiveAddressParts {
        segment: segment.map(str::to_owned),
        base,
        index,
        index_signed: false,
        scale: instruction.memory_index_scale(),
        displacement,
        address_bits,
        linear_bits: segment.map(|_| 32),
        absolute,
    }))
}

fn register_slice(register: Register) -> Option<RegisterSlice> {
    let root = match register.full_register32() {
        Register::EAX => "eax",
        Register::ECX => "ecx",
        Register::EDX => "edx",
        Register::EBX => "ebx",
        Register::ESP => "esp",
        Register::EBP => "ebp",
        Register::ESI => "esi",
        Register::EDI => "edi",
        _ => return None,
    };
    let bits = (register.size() * 8) as u8;
    if !matches!(bits, 8 | 16 | 32) {
        return None;
    }
    let low_bit = if matches!(
        register,
        Register::AH | Register::CH | Register::DH | Register::BH
    ) {
        8
    } else {
        0
    };
    Some(RegisterSlice {
        root: root.into(),
        low_bit,
        bits,
    })
}

fn full_register(root: &str) -> RegisterSlice {
    RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits: 32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lift_hex(bytes: &str) -> InstructionIr {
        lift_hex_for_schema(bytes, I386_INTEGER_IR_SCHEMA_VERSION)
    }

    fn lift_hex_for_schema(bytes: &str, schema_version: u32) -> InstructionIr {
        lift_record(
            &InstructionRecord {
                address: 0x401000,
                size: (bytes.len() / 2) as u32,
                bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                text: String::new(),
                flow: Default::default(),
                successors: smallvec::SmallVec::new(),
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: None,
                xbe_kernel_import: None,
            },
            schema_version,
        )
    }

    #[test]
    fn exchanges_byte_aliases_with_one_root_write_in_the_new_profile() {
        let exchanged = lift_hex("86e0");
        assert_eq!(exchanged.status, LiftStatus::Exact);
        assert!(matches!(
            exchanged.effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::ByteSwap { bits: 16, lane_bits: 16, .. },
                zero_extend_upper: false,
            }] if slice.root == "eax" && slice.low_bit == 0 && slice.bits == 16
        ));
        let old = lift_hex_for_schema("86e0", crate::ir::I386_IR_SCHEMA_VERSION);
        assert_eq!(old.status, LiftStatus::Opaque);
        assert_eq!(lift_hex("8708").status, LiftStatus::Opaque);
    }

    #[test]
    fn uses_legacy_register_roots_and_preserves_partial_slices() {
        let byte = lift_hex("b47f");
        let word = lift_hex("66b83412");
        let dword = lift_hex("b834120000");
        for (instruction, low_bit, bits) in [(byte, 8, 8), (word, 0, 16), (dword, 0, 32)] {
            assert_eq!(instruction.status, LiftStatus::Exact);
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    zero_extend_upper: false,
                    ..
                },
            ] = instruction.effects.as_slice()
            else {
                panic!("unexpected effects: {:?}", instruction.effects);
            };
            assert_eq!(
                (slice.root.as_str(), slice.low_bit, slice.bits),
                ("eax", low_bit, bits)
            );
        }
    }

    #[test]
    fn addresses_wrap_at_the_decoded_width_and_pop_uses_incremented_esp() {
        let absolute = lift_hex("67a134f2");
        let [
            Effect::Write {
                value: Value::Read { location },
                ..
            },
        ] = absolute.effects.as_slice()
        else {
            panic!("unexpected effects: {:?}", absolute.effects);
        };
        let Location::Memory { address, .. } = location.as_ref() else {
            panic!("unexpected operand: {location:?}");
        };
        assert_eq!(address.address_bits, 16);
        assert_eq!(address.absolute, Some(0xf234));

        let popped = lift_hex("8f4424fc");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
            Effect::Write {
                destination:
                    Location::Memory {
                        address: destination,
                        ..
                    },
                value: Value::Read { location },
                ..
            },
        ] = popped.effects.as_slice()
        else {
            panic!("unexpected effects: {:?}", popped.effects);
        };
        assert_eq!(slice.root, "esp");
        let Location::Memory { address, .. } = location.as_ref() else {
            panic!("unexpected operand: {location:?}");
        };
        assert_eq!(address, destination);
        assert_eq!(destination.displacement, 0);
        assert_eq!(destination.address_bits, 32);
    }

    #[test]
    fn keeps_unmodeled_control_and_segment_effects_explicit() {
        assert_eq!(lift_hex("e800000000").status, LiftStatus::Partial);
        assert_eq!(lift_hex("c20c00").status, LiftStatus::Exact);
        assert!(matches!(
            lift_hex("c20c00").effects.as_slice(),
            [Effect::Return {
                stack_pop_bytes: 12
            }]
        ));
        for bytes in [
            "66c3",
            "cb",
            "66ff2d00000000",
            "648b0500000000",
            "e200",
            "665c",
            "90909090909090909090909090909090",
        ] {
            assert_eq!(lift_hex(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn segmented_operands_preserve_offset_width_and_linear_width() {
        for (bytes, segment, address_bits, absolute, base, index, displacement) in [
            ("64a130000000", "fs", 32, Some(0x30), None, None, 0),
            ("6567a134f2", "gs", 16, Some(0xf234), None, None, 0),
            ("64678b40fc", "fs", 16, None, Some("ebx"), Some("esi"), -4),
            ("658b4488fc", "gs", 32, None, Some("eax"), Some("ecx"), -4),
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_SEGMENT_IR_SCHEMA_VERSION);
            assert_eq!(instruction.bytes, bytes);
            assert_eq!(instruction.status, LiftStatus::Exact);
            let [
                Effect::Write {
                    value: Value::Read { location },
                    ..
                },
            ] = instruction.effects.as_slice()
            else {
                panic!("unexpected effects: {:?}", instruction.effects);
            };
            let Location::Memory { address, bits: 32 } = location.as_ref() else {
                panic!("unexpected operand: {location:?}");
            };
            assert_eq!(address.segment.as_deref(), Some(segment));
            assert_eq!(address.address_bits, address_bits);
            assert_eq!(address.linear_bits, Some(32));
            assert_eq!(address.absolute, absolute);
            assert_eq!(address.displacement, displacement);
            assert_eq!(address.base.as_ref().map(|reg| reg.root.as_str()), base);
            assert_eq!(address.index.as_ref().map(|reg| reg.root.as_str()), index);
            for version in crate::ir::I386_IR_SCHEMA_VERSION..I386_SEGMENT_IR_SCHEMA_VERSION {
                let old = lift_hex_for_schema(bytes, version);
                assert_eq!(old.status, LiftStatus::Opaque);
                assert!(matches!(
                    old.effects.as_slice(),
                    [Effect::Opaque { reason }]
                        if reason == "instruction or operand form is not modeled for 32-bit x86"
                ));
            }
        }
    }

    #[test]
    fn applies_segment_only_to_the_explicit_push_or_pop_operand() {
        let push = lift_hex_for_schema("64ff3424", I386_SEGMENT_IR_SCHEMA_VERSION);
        assert_eq!(push.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Memory { address: stack, .. },
                value: Value::Read { location },
                ..
            },
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = push.effects.as_slice()
        else {
            panic!("unexpected push effects: {:?}", push.effects);
        };
        let Location::Memory {
            address: source, ..
        } = location.as_ref()
        else {
            panic!("unexpected push source: {location:?}");
        };
        assert_eq!(slice.root, "esp");
        assert_eq!(stack.segment, None);
        assert_eq!(stack.displacement, -4);
        assert_eq!(source.segment.as_deref(), Some("fs"));
        assert_eq!(source.displacement, 0);

        let pop = lift_hex_for_schema("658f4424fc", I386_SEGMENT_IR_SCHEMA_VERSION);
        assert_eq!(pop.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
            Effect::Write {
                destination:
                    Location::Memory {
                        address: destination,
                        ..
                    },
                value: Value::Read { location },
                ..
            },
        ] = pop.effects.as_slice()
        else {
            panic!("unexpected pop effects: {:?}", pop.effects);
        };
        let Location::Memory { address: stack, .. } = location.as_ref() else {
            panic!("unexpected pop source: {location:?}");
        };
        assert_eq!(slice.root, "esp");
        assert_eq!(stack.segment, None);
        assert_eq!(stack.displacement, 0);
        assert_eq!(destination.segment.as_deref(), Some("gs"));
        assert_eq!(destination.displacement, 0);
    }

    #[test]
    fn segment_prefix_does_not_change_lea_or_enable_unsupported_effects() {
        let lea = lift_hex_for_schema("64678d40fc", I386_SEGMENT_IR_SCHEMA_VERSION);
        assert_eq!(lea.status, LiftStatus::Exact);
        assert!(matches!(
            lea.effects.as_slice(),
            [Effect::Write { value: Value::Address { address, .. }, .. }]
                if address.segment.is_none() && address.linear_bits.is_none()
                    && address.address_bits == 16 && address.displacement == -4
        ));

        for bytes in ["648e20", "64a4", "64f0ff00", "648700", "64d320"] {
            let instruction = lift_hex_for_schema(bytes, I386_SEGMENT_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Opaque, "{bytes}");
        }
        for bytes in ["64ff20", "641110", "64d128", "640f9400", "650f4400"] {
            let instruction = lift_hex_for_schema(bytes, I386_SEGMENT_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Exact, "{bytes}");
        }
        let branch = lift_hex("64ff20");
        assert!(matches!(
            branch.effects.as_slice(),
            [Effect::Opaque { reason }] if reason == "branch target is not modeled"
        ));
    }

    #[test]
    fn sse_scalar_float_lifts_at_schema_62_and_stays_opaque_before_it() {
        use X86FloatOp::*;
        // Mnemonic, float op, lane bits and integer bits, from the Intel
        // SDM operation section of each instruction; the source is xmm1's
        // low lane unless the encoding names memory or a general register.
        for (bytes, op, bits, integer_bits, source_bits) in [
            ("f30f58c1", Add, 32, None, 32),              // addss xmm0, xmm1
            ("f20f58c1", Add, 64, None, 64),              // addsd xmm0, xmm1
            ("f30f5cc1", Subtract, 32, None, 32),         // subss
            ("f20f5cc1", Subtract, 64, None, 64),         // subsd
            ("f30f59c1", Multiply, 32, None, 32),         // mulss
            ("f20f59c1", Multiply, 64, None, 64),         // mulsd
            ("f30f5ec1", Divide, 32, None, 32),           // divss
            ("f20f5ec1", Divide, 64, None, 64),           // divsd
            ("f30f5dc1", Minimum, 32, None, 32),          // minss
            ("f20f5dc1", Minimum, 64, None, 64),          // minsd
            ("f30f5fc1", Maximum, 32, None, 32),          // maxss
            ("f20f5fc1", Maximum, 64, None, 64),          // maxsd
            ("f30f51c1", SquareRoot, 32, None, 32),       // sqrtss
            ("f20f51c1", SquareRoot, 64, None, 64),       // sqrtsd
            ("0f2fc1", CompareOrdered, 32, None, 32),     // comiss xmm0, xmm1
            ("660f2fc1", CompareOrdered, 64, None, 64),   // comisd
            ("0f2ec1", CompareUnordered, 32, None, 32),   // ucomiss
            ("660f2ec1", CompareUnordered, 64, None, 64), // ucomisd
            ("f30f5ac1", Widen, 64, None, 32),            // cvtss2sd
            ("f20f5ac1", Narrow, 32, None, 64),           // cvtsd2ss
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(
                instruction.effects,
                vec![Effect::X86Float {
                    op,
                    bits,
                    integer_bits,
                    register: xmm_slice(Register::XMM0, 128),
                    source: read(Location::Register {
                        slice: xmm_slice(Register::XMM1, source_bits),
                    }),
                }],
                "{bytes}"
            );
            let old = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION - 1);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
        // Memory sources keep the 32-bit effective address: comiss xmm0,
        // [eax] reads 32 bits at eax, cvtsi2sd xmm0, [ebp-4] a signed
        // 32-bit integer, cvttsd2si eax, [eax] a 64-bit double into eax.
        let comiss = lift_hex_for_schema("0f2f00", I386_SSE_SCALAR_IR_SCHEMA_VERSION);
        assert!(matches!(
            comiss.effects.as_slice(),
            [Effect::X86Float {
                op: CompareOrdered,
                bits: 32,
                source: Value::Read { location },
                ..
            }] if matches!(location.as_ref(), Location::Memory { address, bits: 32 }
                if address.address_bits == 32
                    && address.base.as_ref().is_some_and(|base| base.root == "eax" && base.bits == 32))
        ));
        let cvtsi2sd = lift_hex_for_schema("f20f2a45fc", I386_SSE_SCALAR_IR_SCHEMA_VERSION);
        assert!(matches!(
            cvtsi2sd.effects.as_slice(),
            [Effect::X86Float {
                op: FromSigned,
                bits: 64,
                integer_bits: Some(32),
                source: Value::Read { location },
                ..
            }] if matches!(location.as_ref(), Location::Memory { address, bits: 32 }
                if address.displacement == -4
                    && address.base.as_ref().is_some_and(|base| base.root == "ebp"))
        ));
        for (bytes, op, bits) in [
            ("f30f2dc1", ToSigned, 32),         // cvtss2si eax, xmm1
            ("f20f2dc1", ToSigned, 64),         // cvtsd2si eax, xmm1
            ("f30f2cc1", ToSignedTruncate, 32), // cvttss2si eax, xmm1
            ("f20f2cc1", ToSignedTruncate, 64), // cvttsd2si eax, xmm1
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION);
            assert_eq!(
                instruction.effects,
                vec![Effect::X86Float {
                    op,
                    bits,
                    integer_bits: Some(32),
                    register: register_slice(Register::EAX).unwrap(),
                    source: read(Location::Register {
                        slice: xmm_slice(Register::XMM1, bits as u8),
                    }),
                }],
                "{bytes}"
            );
        }
        // cvtsi2ss xmm0, eax: the source is the general register.
        let cvtsi2ss = lift_hex_for_schema("f30f2ac0", I386_SSE_SCALAR_IR_SCHEMA_VERSION);
        assert_eq!(
            cvtsi2ss.effects,
            vec![Effect::X86Float {
                op: FromSigned,
                bits: 32,
                integer_bits: Some(32),
                register: xmm_slice(Register::XMM0, 128),
                source: read(Location::Register {
                    slice: register_slice(Register::EAX).unwrap(),
                }),
            }]
        );
    }

    #[test]
    fn sse_scalar_moves_merge_or_clear_upper_lanes_like_x86_64() {
        // movss xmm0, [eax]: the load clears the lanes above the scalar.
        let load = lift_hex_for_schema("f30f1000", I386_SSE_SCALAR_IR_SCHEMA_VERSION);
        assert_eq!(load.status, LiftStatus::Exact);
        assert!(matches!(
            load.effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Extend { bits: 128, signed: false, value },
                zero_extend_upper: false,
            }] if slice.root == "xmm0" && slice.bits == 128
                && matches!(value.as_ref(), Value::Read { location }
                    if matches!(location.as_ref(), Location::Memory { bits: 32, .. }))
        ));
        // movsd xmm0, [eax]: a 64-bit load, upper lanes cleared.
        let load64 = lift_hex_for_schema("f20f1000", I386_SSE_SCALAR_IR_SCHEMA_VERSION);
        assert!(matches!(
            load64.effects.as_slice(),
            [Effect::Write {
                value: Value::Extend { bits: 128, value, .. },
                ..
            }] if matches!(value.as_ref(), Value::Read { location }
                if matches!(location.as_ref(), Location::Memory { bits: 64, .. }))
        ));
        // movss xmm0, xmm1 and movsd xmm0, xmm1 merge into the low lane.
        for (bytes, bits) in [("f30f10c1", 32), ("f20f10c1", 64)] {
            let merge = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION);
            assert_eq!(
                merge.effects,
                vec![write(
                    Location::Register {
                        slice: xmm_slice(Register::XMM0, bits),
                    },
                    read(Location::Register {
                        slice: xmm_slice(Register::XMM1, bits),
                    }),
                )],
                "{bytes}"
            );
        }
        // movss [eax], xmm1 and movsd [eax], xmm1 store the low lane.
        for (bytes, bits) in [("f30f1108", 32), ("f20f1108", 64)] {
            let store = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION);
            assert!(
                matches!(
                    store.effects.as_slice(),
                    [Effect::Write {
                        destination: Location::Memory { bits: width, .. },
                        value: Value::Read { location },
                        ..
                    }] if *width == u16::from(bits)
                        && matches!(location.as_ref(), Location::Register { slice }
                            if slice.root == "xmm1" && slice.bits == bits)
                ),
                "{bytes}"
            );
        }
        for bytes in ["f30f1000", "f20f1108"] {
            let old = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION - 1);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn sse_zeroing_idiom_lifts_and_packed_forms_stay_opaque() {
        for (bytes, root) in [("0f57c0", "xmm0"), ("660f57c9", "xmm1")] {
            let zero = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION);
            assert_eq!(zero.status, LiftStatus::Exact, "{bytes}");
            assert!(
                matches!(
                    zero.effects.as_slice(),
                    [Effect::Write {
                        destination: Location::Register { slice },
                        value: Value::Binary { op: BinaryOp::Xor, bits: 128, .. },
                        ..
                    }] if slice.root == root && slice.bits == 128
                ),
                "{bytes}"
            );
        }
        for bytes in [
            "0f57c1",   // xorps xmm0, xmm1: packed, not the zeroing idiom
            "0f5700",   // xorps xmm0, [eax]
            "0f58c1",   // addps xmm0, xmm1
            "660f58c1", // addpd xmm0, xmm1
            "0f28c1",   // movaps xmm0, xmm1
            "0f6ec0",   // movd xmm0, eax
            "0f2ac8",   // cvtpi2ps xmm1, mm0
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Opaque, "{bytes}");
        }
    }
    /// The x87 forms of IR schema 63, by encoding: the operation, the
    /// operand width, the st(i) named and the pops. Every one is opaque
    /// at schema 62, which is what selects row 87 for a graph with one.
    #[test]
    fn x87_stack_lifts_at_schema_63_and_stays_opaque_before_it() {
        use X87Op::*;
        for (bytes, op, bits, register, pops) in [
            ("d900", Load, 32, None, 0),                        // fld dword ptr [eax]
            ("dd00", Load, 64, None, 0),                        // fld qword ptr [eax]
            ("db28", Load, 80, None, 0),                        // fld tbyte ptr [eax]
            ("df00", LoadInteger, 16, None, 0),                 // fild word ptr [eax]
            ("db00", LoadInteger, 32, None, 0),                 // fild dword ptr [eax]
            ("df28", LoadInteger, 64, None, 0),                 // fild qword ptr [eax]
            ("d9c1", LoadRegister, 80, Some(1), 0),             // fld st(1)
            ("d9e8", LoadOne, 80, None, 0),                     // fld1
            ("d9ee", LoadZero, 80, None, 0),                    // fldz
            ("d9eb", LoadPi, 80, None, 0),                      // fldpi
            ("d9e9", LoadLog2Ten, 80, None, 0),                 // fldl2t
            ("d9ea", LoadLog2E, 80, None, 0),                   // fldl2e
            ("d9ec", LoadLog10Two, 80, None, 0),                // fldlg2
            ("d9ed", LoadLnTwo, 80, None, 0),                   // fldln2
            ("d910", Store, 32, None, 0),                       // fst dword ptr [eax]
            ("dd10", Store, 64, None, 0),                       // fst qword ptr [eax]
            ("d918", Store, 32, None, 1),                       // fstp dword ptr [eax]
            ("dd18", Store, 64, None, 1),                       // fstp qword ptr [eax]
            ("db38", Store, 80, None, 1),                       // fstp tbyte ptr [eax]
            ("ddd1", Store, 80, Some(1), 0),                    // fst st(1)
            ("ddd9", Store, 80, Some(1), 1),                    // fstp st(1)
            ("db10", StoreInteger, 32, None, 0),                // fist dword ptr [eax]
            ("df18", StoreInteger, 16, None, 1),                // fistp word ptr [eax]
            ("db18", StoreInteger, 32, None, 1),                // fistp dword ptr [eax]
            ("df38", StoreInteger, 64, None, 1),                // fistp qword ptr [eax]
            ("db08", StoreIntegerTruncate, 32, None, 1),        // fisttp dword ptr [eax]
            ("d9c9", Exchange, 80, Some(1), 0),                 // fxch st(1)
            ("ddc1", Free, 80, Some(1), 0),                     // ffree st(1)
            ("dfc1", FreePop, 80, Some(1), 1),                  // ffreep st(1)
            ("d800", Add, 32, None, 0),                         // fadd dword ptr [eax]
            ("dc00", Add, 64, None, 0),                         // fadd qword ptr [eax]
            ("d8c1", Add, 80, Some(1), 0),                      // fadd st(0), st(1)
            ("dcc1", AddTo, 80, Some(1), 0),                    // fadd st(1), st(0)
            ("dec1", AddTo, 80, Some(1), 1),                    // faddp st(1)
            ("d820", Subtract, 32, None, 0),                    // fsub dword ptr [eax]
            ("d828", SubtractReverse, 32, None, 0),             // fsubr dword ptr [eax]
            ("dee1", SubtractReverseTo, 80, Some(1), 1),        // fsubrp st(1)
            ("dee9", SubtractTo, 80, Some(1), 1),               // fsubp st(1)
            ("d808", Multiply, 32, None, 0),                    // fmul dword ptr [eax]
            ("dec9", MultiplyTo, 80, Some(1), 1),               // fmulp st(1)
            ("d830", Divide, 32, None, 0),                      // fdiv dword ptr [eax]
            ("d838", DivideReverse, 32, None, 0),               // fdivr dword ptr [eax]
            ("dcf1", DivideReverseTo, 80, Some(1), 0),          // fdivr st(1), st(0)
            ("dcf9", DivideTo, 80, Some(1), 0),                 // fdiv st(1), st(0)
            ("def1", DivideReverseTo, 80, Some(1), 1),          // fdivrp st(1)
            ("def9", DivideTo, 80, Some(1), 1),                 // fdivp st(1)
            ("da00", AddInteger, 32, None, 0),                  // fiadd dword ptr [eax]
            ("de28", SubtractReverseInteger, 16, None, 0),      // fisubr word ptr [eax]
            ("d810", Compare, 32, None, 0),                     // fcom dword ptr [eax]
            ("dc18", Compare, 64, None, 1),                     // fcomp qword ptr [eax]
            ("dde1", CompareUnordered, 80, Some(1), 0),         // fucom st(1)
            ("dde9", CompareUnordered, 80, Some(1), 1),         // fucomp st(1)
            ("da10", CompareInteger, 32, None, 0),              // ficom dword ptr [eax]
            ("da18", CompareInteger, 32, None, 1),              // ficomp dword ptr [eax]
            ("dbf1", CompareEflags, 80, Some(1), 0),            // fcomi st(0), st(1)
            ("dff1", CompareEflags, 80, Some(1), 1),            // fcomip st(0), st(1)
            ("dbe9", CompareEflagsUnordered, 80, Some(1), 0),   // fucomi st(0), st(1)
            ("dfe9", CompareEflagsUnordered, 80, Some(1), 1),   // fucomip st(0), st(1)
            ("ded9", ComparePopTwice, 80, Some(1), 2),          // fcompp
            ("dae9", CompareUnorderedPopTwice, 80, Some(1), 2), // fucompp
            ("d9e4", CompareZero, 80, None, 0),                 // ftst
            ("d9e5", Examine, 80, None, 0),                     // fxam
            ("d9e0", Negate, 80, None, 0),                      // fchs
            ("d9e1", Absolute, 80, None, 0),                    // fabs
            ("d9fa", SquareRoot, 80, None, 0),                  // fsqrt
            ("dac1", MoveIfBelow, 80, Some(1), 0),              // fcmovb st(0), st(1)
            ("dbc9", MoveIfNotEqual, 80, Some(1), 0),           // fcmovne st(0), st(1)
            ("d9fe", Sine, 80, None, 0),                        // fsin
            ("d9ff", Cosine, 80, None, 0),                      // fcos
            ("d9fb", SineCosine, 80, None, 0),                  // fsincos
            ("d9f2", Tangent, 80, None, 0),                     // fptan
            ("d9f3", Arctangent, 80, None, 1),                  // fpatan
            ("d9f1", YLog2X, 80, None, 1),                      // fyl2x
            ("d9f9", YLog2XPlus1, 80, None, 1),                 // fyl2xp1
            ("d9f0", TwoToXMinus1, 80, None, 0),                // f2xm1
            ("d9f8", PartialRemainder, 80, None, 0),            // fprem
            ("d9f5", PartialRemainder1, 80, None, 0),           // fprem1
            ("d9fd", Scale, 80, None, 0),                       // fscale
            ("d9fc", RoundToInteger, 80, None, 0),              // frndint
            ("d9f4", Extract, 80, None, 0),                     // fxtract
            ("d928", LoadControl, 16, None, 0),                 // fldcw word ptr [eax]
            ("d938", StoreControl, 16, None, 0),                // fnstcw word ptr [eax]
            ("dd38", StoreStatus, 16, None, 0),                 // fnstsw word ptr [eax]
            ("dfe0", StoreStatus, 16, None, 0),                 // fnstsw ax
            ("dbe2", ClearExceptions, 80, None, 0),             // fnclex
            ("dbe3", Initialize, 80, None, 0),                  // fninit
            ("d9f7", IncrementStackPointer, 80, None, 0),       // fincstp
            ("d9f6", DecrementStackPointer, 80, None, 0),       // fdecstp
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_X87_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Exact, "{bytes}");
            assert!(
                matches!(
                    instruction.effects.as_slice(),
                    [Effect::X87 {
                        op: got,
                        bits: width,
                        register: index,
                        pops: count,
                        ..
                    }] if *got == op && *width == bits && *index == register && *count == pops
                ),
                "{bytes}: {:?}",
                instruction.effects
            );
            let old = lift_hex_for_schema(bytes, I386_X87_IR_SCHEMA_VERSION - 1);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
        // FWAIT and FNOP change no state on the successful path; SAHF
        // writes the flags from AH, as the x86-64 lift models it.
        for bytes in ["9b", "d9d0"] {
            let instruction = lift_hex_for_schema(bytes, I386_X87_IR_SCHEMA_VERSION);
            assert_eq!(instruction.effects, [Effect::Nop], "{bytes}");
            let old = lift_hex_for_schema(bytes, I386_X87_IR_SCHEMA_VERSION - 1);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
        let sahf = lift_hex_for_schema("9e", I386_X87_IR_SCHEMA_VERSION);
        assert!(matches!(
            sahf.effects.as_slice(),
            [Effect::Flags {
                rule: FlagRule::X86StoreAh,
                bits: 8,
                ..
            }]
        ));
        assert_eq!(
            lift_hex_for_schema("9e", I386_X87_IR_SCHEMA_VERSION - 1).status,
            LiftStatus::Opaque
        );
        // The environment, BCD and alias forms stay opaque.
        for bytes in [
            "d920", // fldenv [eax]
            "d930", // fnstenv [eax]
            "dd20", // frstor [eax]
            "dd30", // fnsave [eax]
            "df20", // fbld tbyte ptr [eax]
            "df30", // fbstp tbyte ptr [eax]
            "dcd1", // the undocumented fcom alias encoding
            "9f",   // lahf: its effect names the x86-64 accumulator root
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_X87_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Opaque, "{bytes}");
        }
    }

    /// A push and the pop that balances it: the depth a sequence
    /// leaves is the pushes less the pops its effects record.
    #[test]
    fn x87_pushes_and_pops_balance() {
        use X87Op::*;
        let depth = |sequence: &[&str]| -> i32 {
            sequence
                .iter()
                .map(|bytes| {
                    let instruction = lift_hex_for_schema(bytes, I386_X87_IR_SCHEMA_VERSION);
                    let [Effect::X87 { op, pops, .. }] = instruction.effects.as_slice() else {
                        panic!("{bytes}: {:?}", instruction.effects);
                    };
                    let pushes = i32::from(matches!(
                        op,
                        Load | LoadInteger
                            | LoadRegister
                            | LoadOne
                            | LoadZero
                            | LoadPi
                            | LoadLog2Ten
                            | LoadLog2E
                            | LoadLog10Two
                            | LoadLnTwo
                            | SineCosine
                            | Tangent
                            | Extract
                    ));
                    pushes - i32::from(*pops)
                })
                .sum()
        };
        // fld a; fld b; faddp; fstp [ecx]: a + b stored, stack as found.
        assert_eq!(depth(&["d900", "d901", "dec1", "d919"]), 0);
        // fld1; fchs; fstp st(0).
        assert_eq!(depth(&["d9e8", "d9e0", "ddd8"]), 0);
        // fld a; fld b; fcompp.
        assert_eq!(depth(&["d900", "d901", "ded9"]), 0);
        // A lone load leaves its value for the caller, as a float
        // return does.
        assert_eq!(depth(&["dd00"]), 1);
    }

    /// The memory operand of a load and a store round-trips through
    /// the effect: `fld dword ptr [eax]` reads 32 bits at EAX and
    /// `fstp dword ptr [ecx]` writes them at ECX.
    #[test]
    fn x87_load_and_store_name_their_memory() {
        let load = lift_hex_for_schema("d900", I386_X87_IR_SCHEMA_VERSION);
        let [
            Effect::X87 {
                source: Some(source),
                destination: None,
                ..
            },
        ] = load.effects.as_slice()
        else {
            panic!("unexpected load: {:?}", load.effects);
        };
        let Value::Read { location } = source.as_ref() else {
            panic!("unexpected source: {source:?}");
        };
        let Location::Memory { address, bits: 32 } = location.as_ref() else {
            panic!("unexpected operand: {location:?}");
        };
        assert_eq!(
            address.base.as_ref().map(|reg| reg.root.as_str()),
            Some("eax")
        );
        let store = lift_hex_for_schema("d919", I386_X87_IR_SCHEMA_VERSION);
        let [
            Effect::X87 {
                source: None,
                destination: Some(Location::Memory { address, bits: 32 }),
                ..
            },
        ] = store.effects.as_slice()
        else {
            panic!("unexpected store: {:?}", store.effects);
        };
        assert_eq!(
            address.base.as_ref().map(|reg| reg.root.as_str()),
            Some("ecx")
        );
        // fnstsw ax writes the low word of EAX, keeping the rest.
        let status = lift_hex_for_schema("dfe0", I386_X87_IR_SCHEMA_VERSION);
        assert!(matches!(
            status.effects.as_slice(),
            [Effect::X87 {
                destination: Some(Location::Register { slice }),
                ..
            }] if slice.root == "eax" && slice.low_bit == 0 && slice.bits == 16
        ));
    }

    /// The stored form of an x87 effect: the operation by name, and
    /// the fields at their defaults (no st(i), no pops) left out, so
    /// a reader of an older schema never sees a field it cannot name.
    #[test]
    fn x87_effect_serializes_without_its_default_fields() {
        let load = lift_hex_for_schema("d900", I386_X87_IR_SCHEMA_VERSION);
        let json = serde_json::to_value(&load.effects[0]).unwrap();
        assert_eq!(json["kind"], "x87");
        assert_eq!(json["op"], "load");
        assert_eq!(json["bits"], 32);
        assert!(json.get("register").is_none(), "{json}");
        assert!(json.get("pops").is_none(), "{json}");
        assert!(json.get("destination").is_none(), "{json}");
        let round: Effect = serde_json::from_value(json).unwrap();
        assert_eq!(round, load.effects[0]);
    }

    #[test]
    fn sse_packed_lifts_at_schema_64_and_stays_opaque_before_it() {
        // Encodings from the Intel SDM opcode maps, checked with
        // objdump -m i386: 128-bit moves and logic, MOVD/MOVQ, half
        // moves, shuffles, PEXTRW, immediate lane shifts, packed
        // integer arithmetic, packed conversions and packed
        // floating-point arithmetic.
        for bytes in [
            "0f28c1",       // movaps xmm0, xmm1
            "0f2900",       // movaps [eax], xmm0
            "0f1000",       // movups xmm0, [eax]
            "0f1100",       // movups [eax], xmm0
            "660f28c1",     // movapd xmm0, xmm1
            "660f2900",     // movapd [eax], xmm0
            "660f10c1",     // movupd xmm0, xmm1
            "660f1100",     // movupd [eax], xmm0
            "660f6fc1",     // movdqa xmm0, xmm1
            "660f7f00",     // movdqa [eax], xmm0
            "f30f6fc1",     // movdqu xmm0, xmm1
            "f30f7f00",     // movdqu [eax], xmm0
            "0f57c1",       // xorps xmm0, xmm1 (the general form)
            "660f57c1",     // xorpd xmm0, xmm1
            "660fefc1",     // pxor xmm0, xmm1
            "0f54c1",       // andps xmm0, xmm1
            "660f54c1",     // andpd xmm0, xmm1
            "660fdbc1",     // pand xmm0, xmm1
            "0f56c1",       // orps xmm0, xmm1
            "660f56c1",     // orpd xmm0, xmm1
            "660febc1",     // por xmm0, xmm1
            "0f55c1",       // andnps xmm0, xmm1
            "660f55c1",     // andnpd xmm0, xmm1
            "660fdfc1",     // pandn xmm0, xmm1
            "660f6ec0",     // movd xmm0, eax
            "660f6e00",     // movd xmm0, [eax]
            "660f7ec0",     // movd eax, xmm0
            "660f7e00",     // movd [eax], xmm0
            "f30f7ec1",     // movq xmm0, xmm1
            "f30f7e00",     // movq xmm0, [eax]
            "660fd600",     // movq [eax], xmm0
            "660f1200",     // movlpd xmm0, [eax]
            "660f1300",     // movlpd [eax], xmm0
            "660f1600",     // movhpd xmm0, [eax]
            "660f1700",     // movhpd [eax], xmm0
            "0f1200",       // movlps xmm0, [eax]
            "0f1300",       // movlps [eax], xmm0
            "0f1600",       // movhps xmm0, [eax]
            "0f1700",       // movhps [eax], xmm0
            "0f12c1",       // movhlps xmm0, xmm1
            "0f16c1",       // movlhps xmm0, xmm1
            "660f70c11b",   // pshufd xmm0, xmm1, 0x1b
            "f20f70c11b",   // pshuflw xmm0, xmm1, 0x1b
            "f30f70c11b",   // pshufhw xmm0, xmm1, 0x1b
            "0fc6c11b",     // shufps xmm0, xmm1, 0x1b
            "660fc6c101",   // shufpd xmm0, xmm1, 1
            "660fc5c003",   // pextrw eax, xmm0, 3
            "660f3a150003", // pextrw [eax], xmm0, 3
            "660f71f003",   // psllw xmm0, 3
            "660f71d003",   // psrlw xmm0, 3
            "660f71e003",   // psraw xmm0, 3
            "660f72f003",   // pslld xmm0, 3
            "660f72d003",   // psrld xmm0, 3
            "660f72e003",   // psrad xmm0, 3
            "660f73f003",   // psllq xmm0, 3
            "660f73d003",   // psrlq xmm0, 3
            "660f73f803",   // pslldq xmm0, 3
            "660f73d803",   // psrldq xmm0, 3
            "660ffcc1",     // paddb xmm0, xmm1
            "660ffdc1",     // paddw xmm0, xmm1
            "660ffec1",     // paddd xmm0, xmm1
            "660fd4c1",     // paddq xmm0, xmm1
            "660ff8c1",     // psubb xmm0, xmm1
            "660ff9c1",     // psubw xmm0, xmm1
            "660ffac1",     // psubd xmm0, xmm1
            "660ffbc1",     // psubq xmm0, xmm1
            "660fd5c1",     // pmullw xmm0, xmm1
            "660f3840c1",   // pmulld xmm0, xmm1
            "f30fe6c1",     // cvtdq2pd xmm0, xmm1
            "0f5bc1",       // cvtdq2ps xmm0, xmm1
            "0f5ac1",       // cvtps2pd xmm0, xmm1
            "660f5ac1",     // cvtpd2ps xmm0, xmm1
            "660f5bc1",     // cvtps2dq xmm0, xmm1
            "f20fe6c1",     // cvtpd2dq xmm0, xmm1
            "f30f5bc1",     // cvttps2dq xmm0, xmm1
            "660fe6c1",     // cvttpd2dq xmm0, xmm1
            "0f58c1",       // addps xmm0, xmm1
            "660f58c1",     // addpd xmm0, xmm1
            "0f5cc1",       // subps xmm0, xmm1
            "660f5cc1",     // subpd xmm0, xmm1
            "0f59c1",       // mulps xmm0, xmm1
            "660f59c1",     // mulpd xmm0, xmm1
            "0f5ec1",       // divps xmm0, xmm1
            "660f5ec1",     // divpd xmm0, xmm1
            "0f5dc1",       // minps xmm0, xmm1
            "660f5dc1",     // minpd xmm0, xmm1
            "0f5fc1",       // maxps xmm0, xmm1
            "660f5fc1",     // maxpd xmm0, xmm1
            "0f51c1",       // sqrtps xmm0, xmm1
            "660f51c1",     // sqrtpd xmm0, xmm1
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Exact, "{bytes}");
            let old = lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION - 1);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
        // The zeroing idiom keeps its schema 62 lift and bytes.
        let zeroing = lift_hex_for_schema("0f57c0", I386_SSE_PACKED_IR_SCHEMA_VERSION);
        assert_eq!(
            zeroing.effects,
            lift_hex_for_schema("0f57c0", I386_SSE_SCALAR_IR_SCHEMA_VERSION).effects
        );
        // Outside this lift: the MMX forms, the VEX encoding, the
        // register-count lane shifts, the unpacks and MOVMSKPS.
        for bytes in [
            "0fefc1",   // pxor mm0, mm1
            "0ffcc1",   // paddb mm0, mm1
            "0f6ec0",   // movd mm0, eax
            "c5f458c1", // vaddps ymm0, ymm1, ymm1
            "660fd3c1", // psrlq xmm0, xmm1
            "660f60c1", // punpcklbw xmm0, xmm1
            "0f50c0",   // movmskps eax, xmm0
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn sse_packed_effects_name_their_lanes_and_widths() {
        use X86FloatOp::*;
        let packed = |bytes: &str| lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION);
        // movaps xmm0, [eax]: a whole 128-bit read at the 32-bit address.
        assert!(matches!(
            packed("0f2800").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Read { location },
                ..
            }] if slice.root == "xmm0" && slice.bits == 128
                && matches!(location.as_ref(), Location::Memory { bits: 128, .. })
        ));
        // xorps xmm0, xmm1: the general packed logic form.
        assert_eq!(
            packed("0f57c1").effects,
            vec![write(
                Location::Register {
                    slice: xmm_slice(Register::XMM0, 128)
                },
                binary(
                    BinaryOp::Xor,
                    read(Location::Register {
                        slice: xmm_slice(Register::XMM0, 128)
                    }),
                    read(Location::Register {
                        slice: xmm_slice(Register::XMM1, 128)
                    }),
                    128
                )
            )]
        );
        // movd xmm0, eax clears the lanes above the low 32 bits;
        // movq [eax], xmm0 stores the low 64.
        assert!(matches!(
            packed("660f6ec0").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Extend { bits: 128, signed: false, .. },
                ..
            }] if slice.root == "xmm0" && slice.bits == 128
        ));
        assert!(matches!(
            packed("660fd600").effects.as_slice(),
            [Effect::Write {
                destination: Location::Memory { bits: 64, .. },
                value: Value::Read { location },
                ..
            }] if matches!(location.as_ref(), Location::Register { slice }
                if slice.root == "xmm0" && slice.low_bit == 0 && slice.bits == 64)
        ));
        // movhpd xmm0, [eax] writes the high lane and keeps the low;
        // movlpd [eax], xmm0 stores the low lane.
        assert!(matches!(
            packed("660f1600").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                ..
            }] if slice.root == "xmm0" && slice.low_bit == 64 && slice.bits == 64
        ));
        assert!(matches!(
            packed("660f1300").effects.as_slice(),
            [Effect::Write {
                destination: Location::Memory { bits: 64, .. },
                value: Value::Read { location },
                ..
            }] if matches!(location.as_ref(), Location::Register { slice }
                if slice.root == "xmm0" && slice.low_bit == 0 && slice.bits == 64)
        ));
        // paddb is packed integer arithmetic over byte lanes.
        assert!(matches!(
            packed("660ffcc1").effects.as_slice(),
            [Effect::Write {
                value: Value::PackedBinary {
                    op: PackedBinaryOp::Add,
                    bits: 128,
                    lane_bits: 8,
                    ..
                },
                ..
            }]
        ));
        // The packed conversions and arithmetic are one X86Float over
        // the whole register; the two-operand forms read the register,
        // the conversions and SQRTPS do not.
        for (bytes, op, bits, integer_bits, source_bits, reads) in [
            ("f30fe6c1", PackedFromSigned, 64, Some(32), 64, false),
            ("660f5ac1", PackedNarrow, 32, None, 128, false),
            ("660f58c1", PackedAdd, 64, None, 128, true),
            ("0f59c1", PackedMultiply, 32, None, 128, true),
            ("660f5dc1", PackedMinimum, 64, None, 128, true),
            ("0f51c1", PackedSquareRoot, 32, None, 128, false),
        ] {
            assert_eq!(
                packed(bytes).effects,
                vec![Effect::X86Float {
                    op,
                    bits,
                    integer_bits,
                    register: xmm_slice(Register::XMM0, 128),
                    source: read(Location::Register {
                        slice: xmm_slice(Register::XMM1, source_bits),
                    }),
                }],
                "{bytes}"
            );
            assert!(op.is_packed(), "{bytes}");
            assert_eq!(op.reads_destination(), reads, "{bytes}");
            assert_eq!(
                op.source_bits(bits, integer_bits),
                Some(u16::from(source_bits))
            );
        }
        // pextrw eax, xmm0, 3: lane 3 zero-extended into EAX.
        assert!(matches!(
            packed("660fc5c003").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Extend { bits: 32, signed: false, value },
                ..
            }] if slice.root == "eax" && slice.bits == 32
                && matches!(value.as_ref(), Value::Read { location }
                    if matches!(location.as_ref(), Location::Register { slice }
                        if slice.root == "xmm0" && slice.low_bit == 48 && slice.bits == 16))
        ));
    }

    /// The stored form of a packed arithmetic effect: the operation by
    /// name, so a reader of an older schema never sees a field it
    /// cannot name.
    #[test]
    fn sse_packed_effect_serializes_by_operation_name() {
        let add = lift_hex_for_schema("660f58c1", I386_SSE_PACKED_IR_SCHEMA_VERSION);
        let json = serde_json::to_value(&add.effects[0]).unwrap();
        assert_eq!(json["kind"], "x86_float");
        assert_eq!(json["op"], "packed_add");
        assert_eq!(json["bits"], 64);
        let round: Effect = serde_json::from_value(json).unwrap();
        assert_eq!(round, add.effects[0]);
    }

    /// One-operand multiply/divide, string instructions, LOCK forms,
    /// CLD/STD and LAHF lift exact at schema 65 and stay opaque at
    /// schema 64. Encodings verified with objdump (i386).
    #[test]
    fn wide_string_lifts_at_schema_65_and_stays_opaque_before_it() {
        let wide = |bytes: &str| lift_hex_for_schema(bytes, I386_WIDE_STRING_IR_SCHEMA_VERSION);
        for (bytes, bits, signed) in [
            ("f6e1", 8, false),    // mul cl
            ("f628", 8, true),     // imul byte ptr [eax]
            ("66f7e2", 16, false), // mul dx
            ("f7e8", 32, true),    // imul eax
        ] {
            let lifted = wide(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert!(
                matches!(
                    lifted.effects.as_slice(),
                    [Effect::X86WideMultiply { bits: b, signed: s, address_bits: 32, .. }]
                        if *b == bits && *s == signed
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
            assert_eq!(
                lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        for (bytes, bits, signed) in [
            ("f630", 8, false),   // div byte ptr [eax]
            ("66f7f9", 16, true), // idiv cx
            ("f731", 32, false),  // div dword ptr [ecx]
            ("f7f9", 32, true),   // idiv ecx
        ] {
            let lifted = wide(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert!(
                matches!(
                    lifted.effects.as_slice(),
                    [Effect::X86Divide { bits: b, signed: s, address_bits: 32, .. }]
                        if *b == bits && *s == signed
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
            assert_eq!(
                lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        // The two-operand IMUL keeps its earlier lift, not this one.
        assert_eq!(wide("0fafc1").status, LiftStatus::Exact); // imul eax, ecx
        for (bytes, op, element_bits, repeat) in [
            ("a4", X86StringOp::Move, 8, X86Repeat::None),
            ("66a5", X86StringOp::Move, 16, X86Repeat::None),
            ("a5", X86StringOp::Move, 32, X86Repeat::None),
            ("aa", X86StringOp::Store, 8, X86Repeat::None),
            ("66ab", X86StringOp::Store, 16, X86Repeat::None),
            ("ab", X86StringOp::Store, 32, X86Repeat::None),
            ("ac", X86StringOp::Load, 8, X86Repeat::None),
            ("66ad", X86StringOp::Load, 16, X86Repeat::None),
            ("ad", X86StringOp::Load, 32, X86Repeat::None),
            ("a6", X86StringOp::Compare, 8, X86Repeat::None),
            ("66a7", X86StringOp::Compare, 16, X86Repeat::None),
            ("a7", X86StringOp::Compare, 32, X86Repeat::None),
            ("ae", X86StringOp::Scan, 8, X86Repeat::None),
            ("66af", X86StringOp::Scan, 16, X86Repeat::None),
            ("af", X86StringOp::Scan, 32, X86Repeat::None),
            ("f3a4", X86StringOp::Move, 8, X86Repeat::Count),
            ("f3ab", X86StringOp::Store, 32, X86Repeat::Count),
            ("f3a7", X86StringOp::Compare, 32, X86Repeat::WhileEqual),
            ("f2ae", X86StringOp::Scan, 8, X86Repeat::WhileNotEqual),
        ] {
            let lifted = wide(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert!(
                matches!(
                    lifted.effects.as_slice(),
                    [Effect::X86String { op: o, element_bits: b, repeat: r, address_bits: 32 }]
                        if *o == op && *b == element_bits && *r == repeat
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
            assert_eq!(
                lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        assert!(matches!(
            wide("9f").effects.as_slice(), // lahf
            [Effect::X86LoadAh { address_bits: 32 }]
        ));
        assert!(matches!(
            wide("fc").effects.as_slice(), // cld
            [Effect::X86FlagUpdate {
                flag: X86Flag::Direction,
                update: X86BitUpdate::Reset
            }]
        ));
        assert!(matches!(
            wide("fd").effects.as_slice(), // std
            [Effect::X86FlagUpdate {
                flag: X86Flag::Direction,
                update: X86BitUpdate::Set
            }]
        ));
        for bytes in ["f00108", "f0ff00", "f08708", "f01108"] {
            // lock add/inc/xchg/adc with a memory destination
            let lifted = wide(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert!(
                matches!(lifted.effects.first(), Some(Effect::X86Lock)),
                "{bytes}"
            );
            assert_eq!(
                lift_hex_for_schema(bytes, I386_SSE_PACKED_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        // The forms outside the model stay opaque at schema 65 too:
        // pushfd, popfd, an FS source, 16-bit addressing, REPNE on a
        // move, and LOCK on a register destination.
        for bytes in ["9c", "9d", "64f3a4", "67f3a4", "f2a4", "f001c8"] {
            assert_eq!(wide(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    /// The stored form of a schema 65 effect names its address width;
    /// the 64-bit form omits it, so sealed rows keep their bytes.
    #[test]
    fn wide_string_effect_serializes_address_bits_only_when_32() {
        let divide = lift_hex_for_schema("f7f9", I386_WIDE_STRING_IR_SCHEMA_VERSION);
        let json = serde_json::to_value(&divide.effects[0]).unwrap();
        assert_eq!(json["kind"], "x86_divide");
        assert_eq!(json["address_bits"], 32);
        let round: Effect = serde_json::from_value(json).unwrap();
        assert_eq!(round, divide.effects[0]);
        let wide64 = Effect::X86Divide {
            divisor: read(Location::Register {
                slice: full_register("ecx"),
            }),
            bits: 32,
            signed: true,
            address_bits: 64,
        };
        let json = serde_json::to_value(&wide64).unwrap();
        assert!(json.get("address_bits").is_none(), "{json}");
        let round: Effect = serde_json::from_value(json).unwrap();
        assert_eq!(round, wide64);
    }
    /// The remaining packed SSE forms of IR schema 66 lift exact there
    /// and stay opaque at schema 65, which is what selects row 90 for a
    /// graph with one. Encodings verified with objdump (i386).
    #[test]
    fn sse_packed_remainder_lifts_at_schema_66_and_stays_opaque_before_it() {
        for bytes in [
            "0f14c1",       // unpcklps xmm0, xmm1
            "0f15c1",       // unpckhps xmm0, xmm1
            "660f14c1",     // unpcklpd xmm0, xmm1
            "660f15c1",     // unpckhpd xmm0, xmm1
            "660f60c1",     // punpcklbw xmm0, xmm1
            "660f61c1",     // punpcklwd xmm0, xmm1
            "660f62c1",     // punpckldq xmm0, xmm1
            "660f6cc1",     // punpcklqdq xmm0, xmm1
            "660f68c1",     // punpckhbw xmm0, xmm1
            "660f69c1",     // punpckhwd xmm0, xmm1
            "660f6ac1",     // punpckhdq xmm0, xmm1
            "660f6dc1",     // punpckhqdq xmm0, xmm1
            "660f6000",     // punpcklbw xmm0, [eax]
            "660f3a20c103", // pinsrb xmm0, ecx, 3
            "660fc4c103",   // pinsrw xmm0, ecx, 3
            "660f3a22c103", // pinsrd xmm0, ecx, 3
            "660f3a200003", // pinsrb xmm0, [eax], 3
            "660f3a14c003", // pextrb eax, xmm0, 3
            "660f3a140003", // pextrb [eax], xmm0, 3
            "660f3a16c003", // pextrd eax, xmm0, 3
            "660fd7c1",     // pmovmskb eax, xmm1
            "0f50c1",       // movmskps eax, xmm1
            "660f50c1",     // movmskpd eax, xmm1
            "660f3a0fc104", // palignr xmm0, xmm1, 4
            "660f3a0f0020", // palignr xmm0, [eax], 32
            "660f74c1",     // pcmpeqb xmm0, xmm1
            "660f75c1",     // pcmpeqw xmm0, xmm1
            "660f76c1",     // pcmpeqd xmm0, xmm1
            "660f3829c1",   // pcmpeqq xmm0, xmm1
            "660f64c1",     // pcmpgtb xmm0, xmm1
            "660f65c1",     // pcmpgtw xmm0, xmm1
            "660f66c1",     // pcmpgtd xmm0, xmm1
            "660f3837c1",   // pcmpgtq xmm0, xmm1
            "660f383cc1",   // pmaxsb xmm0, xmm1
            "660feec1",     // pmaxsw xmm0, xmm1
            "660f383dc1",   // pmaxsd xmm0, xmm1
            "660fdec1",     // pmaxub xmm0, xmm1
            "660f383ec1",   // pmaxuw xmm0, xmm1
            "660f383fc1",   // pmaxud xmm0, xmm1
            "660f3838c1",   // pminsb xmm0, xmm1
            "660feac1",     // pminsw xmm0, xmm1
            "660f3839c1",   // pminsd xmm0, xmm1
            "660fdac1",     // pminub xmm0, xmm1
            "660f383ac1",   // pminuw xmm0, xmm1
            "660f383bc1",   // pminud xmm0, xmm1
            "660fecc1",     // paddsb xmm0, xmm1
            "660fedc1",     // paddsw xmm0, xmm1
            "660fdcc1",     // paddusb xmm0, xmm1
            "660fddc1",     // paddusw xmm0, xmm1
            "660fe8c1",     // psubsb xmm0, xmm1
            "660fe9c1",     // psubsw xmm0, xmm1
            "660fd8c1",     // psubusb xmm0, xmm1
            "660fd9c1",     // psubusw xmm0, xmm1
            "0fae18",       // stmxcsr [eax]
            "0fae10",       // ldmxcsr [eax]
            "660ff1c1",     // psllw xmm0, xmm1
            "660ff2c1",     // pslld xmm0, xmm1
            "660ff3c1",     // psllq xmm0, xmm1
            "660fd1c1",     // psrlw xmm0, xmm1
            "660fd2c1",     // psrld xmm0, xmm1
            "660fd3c1",     // psrlq xmm0, xmm1
            "660fe1c1",     // psraw xmm0, xmm1
            "660fe2c1",     // psrad xmm0, xmm1
            "660ff100",     // psllw xmm0, [eax]
            "0f2b00",       // movntps [eax], xmm0
            "660f2b00",     // movntpd [eax], xmm0
            "660fe700",     // movntdq [eax], xmm0
            "660f63c1",     // packsswb xmm0, xmm1
            "660f6bc1",     // packssdw xmm0, xmm1
            "660f67c1",     // packuswb xmm0, xmm1
            "660f382bc1",   // packusdw xmm0, xmm1
            "660fe5c1",     // pmulhw xmm0, xmm1
            "660fe4c1",     // pmulhuw xmm0, xmm1
            "660ff5c1",     // pmaddwd xmm0, xmm1
            "660ff6c1",     // psadbw xmm0, xmm1
            "660fe0c1",     // pavgb xmm0, xmm1
            "660fe3c1",     // pavgw xmm0, xmm1
            "660f3800c1",   // pshufb xmm0, xmm1
            "0fc2c100",     // cmpeqps xmm0, xmm1
            "0fc2c101",     // cmpltps xmm0, xmm1
            "0fc2c102",     // cmpleps xmm0, xmm1
            "0fc2c103",     // cmpunordps xmm0, xmm1
            "0fc2c104",     // cmpneqps xmm0, xmm1
            "0fc2c105",     // cmpnltps xmm0, xmm1
            "0fc2c106",     // cmpnleps xmm0, xmm1
            "0fc2c107",     // cmpordps xmm0, xmm1
            "660fc2c101",   // cmpltpd xmm0, xmm1
            "660fc2c107",   // cmpordpd xmm0, xmm1
            "f30fc2c102",   // cmpless xmm0, xmm1
            "f20fc2c100",   // cmpeqsd xmm0, xmm1
            "f30fc20003",   // cmpunordss xmm0, [eax]
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_PACKED_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Exact, "{bytes}");
            let old = lift_hex_for_schema(bytes, I386_WIDE_STRING_IR_SCHEMA_VERSION);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
        // Outside this lift: the MMX forms (their registers alias the
        // x87 stack), the VEX encoding, and the SSSE3/SSE4.1 forms not
        // named here.
        for bytes in [
            "0f60c1",       // punpcklbw mm0, mm1
            "0f74c1",       // pcmpeqb mm0, mm1
            "0fd7c1",       // pmovmskb eax, mm1
            "0f3800c1",     // pshufb mm0, mm1
            "0fe700",       // movntq [eax], mm0
            "c5f96cc1",     // vpunpcklqdq xmm0, xmm0, xmm1
            "660f3a0cc104", // blendps xmm0, xmm1, 4
            "660ff4c1",     // pmuludq xmm0, xmm1
            "660f3a63c101", // pcmpistri xmm0, xmm1, 1
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_PACKED_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn sse_packed_remainder_effects_name_their_lanes_and_widths() {
        use X86FloatOp::*;
        let remainder =
            |bytes: &str| lift_hex_for_schema(bytes, I386_PACKED_REMAINDER_IR_SCHEMA_VERSION);
        // pcmpeqb is packed integer arithmetic over byte lanes; psllw by
        // a register count reads the count's low quadword.
        assert!(matches!(
            remainder("660f74c1").effects.as_slice(),
            [Effect::Write {
                value: Value::PackedBinary {
                    op: PackedBinaryOp::CompareEqual,
                    bits: 128,
                    lane_bits: 8,
                    ..
                },
                ..
            }]
        ));
        assert!(matches!(
            remainder("660ff1c1").effects.as_slice(),
            [Effect::Write {
                value: Value::PackedBinary {
                    op: PackedBinaryOp::ShiftLeftByCount,
                    bits: 128,
                    lane_bits: 16,
                    right,
                    ..
                },
                ..
            }] if matches!(right.as_ref(), Value::Extend { bits: 128, signed: false, value }
                if matches!(value.as_ref(), Value::Read { location }
                    if matches!(location.as_ref(), Location::Register { slice }
                        if slice.root == "xmm1" && slice.bits == 64)))
        ));
        // pinsrw xmm0, ecx, 3 writes word lane 3 from CX; pextrb eax,
        // xmm0, 3 reads byte lane 3 zero-extended into EAX.
        assert!(matches!(
            remainder("660fc4c103").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Read { location },
                ..
            }] if slice.root == "xmm0" && slice.low_bit == 48 && slice.bits == 16
                && matches!(location.as_ref(), Location::Register { slice }
                    if slice.root == "ecx" && slice.low_bit == 0 && slice.bits == 16)
        ));
        assert!(matches!(
            remainder("660f3a14c003").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Extend { bits: 32, signed: false, value },
                ..
            }] if slice.root == "eax" && slice.bits == 32
                && matches!(value.as_ref(), Value::Read { location }
                    if matches!(location.as_ref(), Location::Register { slice }
                        if slice.root == "xmm0" && slice.low_bit == 24 && slice.bits == 8))
        ));
        // stmxcsr stores the control and status pseudo-registers;
        // ldmxcsr splits the loaded word between them.
        assert!(matches!(
            remainder("0fae18").effects.as_slice(),
            [Effect::Write {
                destination: Location::Memory { bits: 32, .. },
                value: Value::Binary {
                    op: BinaryOp::Or,
                    bits: 32,
                    ..
                },
                ..
            }]
        ));
        let load = remainder("0fae10");
        assert_eq!(load.effects.len(), 2);
        for (effect, root) in load.effects.iter().zip(["mxcsr", "mxcsr_status"]) {
            assert!(
                matches!(
                    effect,
                    Effect::Write {
                        destination: Location::Register { slice },
                        zero_extend_upper: true,
                        ..
                    } if slice.root == root && slice.bits == 32
                ),
                "{effect:?}"
            );
        }
        // The compare masks are one X86Float over the whole register
        // (packed) or its low lane (scalar), reading the register and
        // writing no flags.
        for (bytes, op, bits, source_bits) in [
            ("0fc2c100", PackedCompareEqual, 32, 128),
            ("660fc2c101", PackedCompareLessThan, 64, 128),
            ("0fc2c107", PackedCompareOrdered, 32, 128),
            ("f30fc2c102", CompareLessOrEqualMask, 32, 32),
            ("f20fc2c100", CompareEqualMask, 64, 64),
        ] {
            assert_eq!(
                remainder(bytes).effects,
                vec![Effect::X86Float {
                    op,
                    bits,
                    integer_bits: None,
                    register: xmm_slice(Register::XMM0, 128),
                    source: read(Location::Register {
                        slice: xmm_slice(Register::XMM1, source_bits),
                    }),
                }],
                "{bytes}"
            );
            assert!(op.is_compare_mask() && !op.is_comparison(), "{bytes}");
            assert_eq!(op.is_packed(), source_bits == 128, "{bytes}");
            assert!(op.reads_destination(), "{bytes}");
            assert_eq!(op.source_bits(bits, None), Some(u16::from(source_bits)));
        }
        // movntdq is a plain 128-bit store.
        assert!(matches!(
            remainder("660fe700").effects.as_slice(),
            [Effect::Write {
                destination: Location::Memory { bits: 128, .. },
                value: Value::Read { location },
                ..
            }] if matches!(location.as_ref(), Location::Register { slice }
                if slice.root == "xmm0" && slice.bits == 128)
        ));
    }

    /// The stored form of a schema 66 effect: the operation by name, so
    /// a reader of an older schema never sees a field it cannot name.
    #[test]
    fn sse_packed_remainder_effect_serializes_by_operation_name() {
        let compare = lift_hex_for_schema("0fc2c100", I386_PACKED_REMAINDER_IR_SCHEMA_VERSION);
        let json = serde_json::to_value(&compare.effects[0]).unwrap();
        assert_eq!(json["kind"], "x86_float");
        assert_eq!(json["op"], "packed_compare_equal");
        let round: Effect = serde_json::from_value(json).unwrap();
        assert_eq!(round, compare.effects[0]);
        let shuffle = lift_hex_for_schema("660f3800c1", I386_PACKED_REMAINDER_IR_SCHEMA_VERSION);
        let json = serde_json::to_value(&shuffle.effects[0]).unwrap();
        assert_eq!(json["value"]["op"], "shuffle_bytes");
        let round: Effect = serde_json::from_value(json).unwrap();
        assert_eq!(round, shuffle.effects[0]);
    }
    /// The integer and legacy forms of IR schema 67 lift exact there
    /// and stay opaque at schema 66, which is what selects row 91 for
    /// a graph with one. Encodings verified with objdump (i386).
    #[test]
    fn integer_remainder_lifts_at_schema_67_and_stays_opaque_before_it() {
        for bytes in [
            "c1c003",     // rol eax, 3
            "c1c803",     // ror eax, 3
            "d1d0",       // rcl eax, 1
            "d2c8",       // ror al, cl
            "66c1c003",   // rol ax, 3
            "c00003",     // rol byte ptr [eax], 3
            "c10003",     // rol dword ptr [eax], 3
            "c11003",     // rcl dword ptr [eax], 3
            "c1d003",     // rcl eax, 3
            "c1d803",     // rcr eax, 3
            "d1d8",       // rcr eax, 1
            "d3d0",       // rcl eax, cl
            "0fa4c803",   // shld eax, ecx, 3
            "0fa5c8",     // shld eax, ecx, cl
            "0facd003",   // shrd eax, edx, 3
            "0fadd0",     // shrd eax, edx, cl
            "660fa4c803", // shld ax, cx, 3
            "0fa40003",   // shld dword ptr [eax], eax, 3
            "0fa3c8",     // bt eax, ecx
            "0fabd0",     // bts eax, edx
            "0fb3c8",     // btr eax, ecx
            "0fbbc8",     // btc eax, ecx
            "0fba2003",   // bt dword ptr [eax], 3
            "0fbae803",   // bts eax, 3
            "0fbaf003",   // btr eax, 3
            "0fbaf803",   // btc eax, 3
            "f00fba2803", // lock bts dword ptr [eax], 3
            "0fc8",       // bswap eax
            "0fc9",       // bswap ecx
            "0fc108",     // xadd dword ptr [eax], ecx
            "0fc1c8",     // xadd eax, ecx
            "0fc008",     // xadd byte ptr [eax], cl
            "f00fc108",   // lock xadd dword ptr [eax], ecx
            "660fc108",   // xadd word ptr [eax], cx
            "0fb108",     // cmpxchg dword ptr [eax], ecx
            "0fb1c8",     // cmpxchg eax, ecx
            "f00fb108",   // lock cmpxchg dword ptr [eax], ecx
            "0fb008",     // cmpxchg byte ptr [eax], cl
            "0fb0e0",     // cmpxchg al, ah
            "8cd8",       // mov eax, ds
            "8c18",       // mov word ptr [eax], ds
            "668cd8",     // mov ax, ds
            "8ce0",       // mov eax, fs
            "8c28",       // mov word ptr [eax], gs
            "8ed8",       // mov ds, eax
            "8e18",       // mov ds, word ptr [eax]
            "06",         // push es
            "0e",         // push cs
            "16",         // push ss
            "1e",         // push ds
            "0fa0",       // push fs
            "0fa8",       // push gs
            "6606",       // pushw es
            "07",         // pop es
            "17",         // pop ss
            "1f",         // pop ds
            "c400",       // les eax, [eax]
            "c500",       // lds eax, [eax]
            "0fb200",     // lss eax, [eax]
            "66c400",     // les ax, [eax]
            "d930",       // fnstenv [eax]
            "d920",       // fldenv [eax]
            "dd30",       // fnsave [eax]
            "dd20",       // frstor [eax]
            "66d930",     // fnstenvw [eax]
            "66dd30",     // fnsavew [eax]
            "669c",       // pushfw
            "669d",       // popfw
            "f8",         // clc
            "f9",         // stc
            "f5",         // cmc
            "d7",         // xlatb
            "67d7",       // xlatb with bx
            "64d7",       // xlatb with fs override
            "0fa2",       // cpuid
            "0f31",       // rdtsc
            "cc",         // int3
            "cd29",       // int 0x29
            "cd03",       // int 3
            "cd80",       // int 0x80
            "f1",         // int1
            "0f0b",       // ud2
            "e2fe",       // loop $
            "e1fe",       // loope $
            "e0fe",       // loopne $
            "e3fe",       // jecxz $
            "67e3fe",     // jcxz $
            "67e2fe",     // loop $ (cx counter)
            "67e1fe",     // loope $ (cx counter)
            "67e0fe",     // loopne $ (cx counter)
            "6660",       // pushaw
            "6661",       // popaw
            "c8100000",   // enter 0x10, 0
            "f390",       // pause
            "0faee8",     // lfence
            "0faef0",     // mfence
            "0faef8",     // sfence
            "0f1800",     // prefetchnta [eax]
            "0f1808",     // prefetcht0 [eax]
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Exact, "{bytes}");
            let old = lift_hex_for_schema(bytes, I386_PACKED_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
        // Outside this lift, documented in `lift_integer_remainder`:
        // the bit-string memory form, the FS/GS base reloads, the
        // undefined and BCD forms, the wide atomic and state forms,
        // the privileged and far forms, and prefixes the forms do not
        // take.
        for bytes in [
            "0fa308",     // bt dword ptr [eax], ecx (bit string)
            "f00fab00",   // lock bts dword ptr [eax], eax (bit string)
            "8ee0",       // mov fs, eax
            "8ee8",       // mov gs, eax
            "0fa1",       // pop fs
            "0fa9",       // pop gs
            "0fb400",     // lfs eax, [eax]
            "0fb500",     // lgs eax, [eax]
            "660fc8",     // bswap ax (undefined)
            "0fb0c4",     // cmpxchg ah, al
            "d300",       // rol dword ptr [eax], cl
            "c10000",     // rol dword ptr [eax], 0
            "0fa500",     // shld dword ptr [eax], eax, cl
            "0fc708",     // cmpxchg8b [eax]
            "0fae00",     // fxsave [eax]
            "0fae08",     // fxrstor [eax]
            "0f77",       // emms
            "37",         // aaa
            "3f",         // aas
            "27",         // daa
            "2f",         // das
            "ce",         // into
            "d6",         // salc
            "f4",         // hlt
            "ec",         // in al, dx
            "fa",         // cli
            "fb",         // sti
            "c8100001",   // enter 0x10, 1
            "66c8100000", // enterw 0x10, 0
            "f00fba2003", // lock bt dword ptr [eax], 3
            "f0c1c003",   // lock rol eax, 3
            "f00fc1c8",   // lock xadd eax, ecx
            "f30fb1c8",   // rep cmpxchg eax, ecx
        ] {
            let instruction = lift_hex_for_schema(bytes, I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Opaque, "{bytes}");
        }
    }

    /// The schema 67 effects name their roots and widths: the LOCK
    /// marker first, segment selectors as pseudo-registers, the
    /// accumulator at 32 bits, the environment image widths and the
    /// interrupt vector.
    #[test]
    fn integer_remainder_effects_name_their_roots_and_widths() {
        let remainder =
            |bytes: &str| lift_hex_for_schema(bytes, I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION);
        // lock xadd dword ptr [eax], ecx
        assert!(matches!(
            remainder("f00fc108").effects.as_slice(),
            [
                Effect::X86Lock,
                Effect::Write {
                    destination: Location::Memory { bits: 32, .. },
                    ..
                },
                Effect::Write {
                    destination: Location::Register { slice },
                    ..
                },
                Effect::Flags { bits: 32, .. },
            ] if slice.root == "ecx"
        ));
        // cmpxchg dword ptr [eax], ecx carries the 32-bit accumulator.
        assert!(matches!(
            remainder("0fb108").effects.as_slice(),
            [Effect::X86CompareExchange {
                bits: 32,
                address_bits: 32,
                ..
            }]
        ));
        // mov eax, ds zero-extends the selector pseudo-register; the
        // memory store is the selector word alone.
        assert!(matches!(
            remainder("8cd8").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Extend {
                    bits: 32,
                    signed: false,
                    ..
                },
                ..
            }] if slice.root == "eax" && slice.bits == 32
        ));
        assert!(matches!(
            remainder("8c18").effects.as_slice(),
            [Effect::Write {
                destination: Location::Memory { bits: 16, .. },
                value: Value::Read { location },
                ..
            }] if matches!(location.as_ref(), Location::Register { slice }
                if slice.root == "seg_ds" && slice.bits == 16)
        ));
        // push gs stores the zero-extended selector below esp.
        assert!(matches!(
            remainder("0fa8").effects.as_slice(),
            [
                Effect::Write {
                    destination: Location::Memory { bits: 32, .. },
                    value: Value::Extend { bits: 32, .. },
                    ..
                },
                Effect::Write {
                    destination: Location::Register { slice },
                    ..
                },
            ] if slice.root == "esp"
        ));
        // les eax, [eax] loads the offset and the selector above it.
        assert!(matches!(
            remainder("c400").effects.as_slice(),
            [
                Effect::Write {
                    destination: Location::Register { slice: offset },
                    ..
                },
                Effect::Write {
                    destination: Location::Register { slice: selector },
                    value: Value::Read { location },
                    ..
                },
            ] if offset.root == "eax"
                && selector.root == "seg_es"
                && matches!(location.as_ref(), Location::Memory { address, bits: 16 }
                    if address.displacement == 4)
        ));
        // The x87 environment and state image widths.
        for (bytes, op, bits) in [
            ("d930", X87Op::StoreEnvironment, 224),
            ("66d930", X87Op::StoreEnvironment, 112),
            ("d920", X87Op::LoadEnvironment, 224),
            ("dd30", X87Op::StoreState, 864),
            ("66dd30", X87Op::StoreState, 752),
            ("dd20", X87Op::RestoreState, 864),
        ] {
            assert!(
                matches!(
                    remainder(bytes).effects.as_slice(),
                    [Effect::X87 {
                        op: actual,
                        bits: actual_bits,
                        pops: 0,
                        ..
                    }] if *actual == op && *actual_bits == bits
                ),
                "{bytes}"
            );
        }
        // pushfw and popfw are flags transfers of their widths; the
        // 32-bit forms lift at schema 68.
        assert!(matches!(
            remainder("669c").effects.as_slice(),
            [Effect::X86FlagsTransfer {
                push: true,
                bits: 16
            }]
        ));
        assert!(matches!(
            remainder("669d").effects.as_slice(),
            [Effect::X86FlagsTransfer {
                push: false,
                bits: 16
            }]
        ));
        // int 0x80 names its vector; int 0x29 is the fast-fail trap.
        assert!(matches!(
            remainder("cd80").effects.as_slice(),
            [Effect::X86System {
                op: X86SystemOp::Interrupt { vector: 0x80 },
                address_bits: 32,
            }]
        ));
        assert!(matches!(
            remainder("cd29").effects.as_slice(),
            [Effect::X86System {
                op: X86SystemOp::FastFail,
                address_bits: 32,
            }]
        ));
        // loop $ decrements ecx before the count branch; jcxz tests cx.
        assert!(matches!(
            remainder("e2fe").effects.as_slice(),
            [
                Effect::Write {
                    destination: Location::Register { slice: written },
                    ..
                },
                Effect::X86CountBranch {
                    counter,
                    decrement: true,
                    zero_flag: None,
                    ..
                },
            ] if written.root == "ecx" && written.bits == 32
                && counter.root == "ecx" && counter.bits == 32
        ));
        assert!(matches!(
            remainder("67e3fe").effects.as_slice(),
            [Effect::X86CountBranch {
                counter,
                decrement: false,
                ..
            }] if counter.root == "ecx" && counter.bits == 16
        ));
        // rol eax, 32 writes the register and records no flag effect:
        // the masked count is zero.
        assert!(matches!(
            remainder("c1c020").effects.as_slice(),
            [Effect::Write { .. }]
        ));
        // The stored form of a schema 67 compare-exchange names the
        // 32-bit accumulator width; the 64-bit form omits it, so the
        // sealed bytes of the earlier rows do not move.
        let exchange = remainder("0fb108");
        let json = serde_json::to_value(&exchange.effects[0]).unwrap();
        assert_eq!(json["kind"], "x86_compare_exchange");
        assert_eq!(json["address_bits"], 32);
        let round: Effect = serde_json::from_value(json).unwrap();
        assert_eq!(round, exchange.effects[0]);
    }

    /// The extension remainder (IR schema 68): exact at 68, opaque at
    /// 67. Encodings objdump-verified.
    #[test]
    fn extension_remainder_lifts_at_schema_68_only() {
        for bytes in [
            "c5f1efc9",     // vpxor xmm1, xmm1, xmm1
            "c5f1ef01",     // vpxor xmm0, xmm1, [ecx]
            "c5f9dbc1",     // vpand xmm0, xmm0, xmm1
            "c5f1ebc1",     // vpor xmm0, xmm1, xmm1
            "c5f1dfc1",     // vpandn xmm0, xmm1, xmm1
            "c5f1fcc1",     // vpaddb xmm0, xmm1, xmm1
            "c5f1fdc1",     // vpaddw xmm0, xmm1, xmm1
            "c5f1fec1",     // vpaddd xmm0, xmm1, xmm1
            "c5f1d4c1",     // vpaddq xmm0, xmm1, xmm1
            "c5f1f8c1",     // vpsubb xmm0, xmm1, xmm1
            "c5f1f9c1",     // vpsubw xmm0, xmm1, xmm1
            "c5f1fac1",     // vpsubd xmm0, xmm1, xmm1
            "c5f1fbc1",     // vpsubq xmm0, xmm1, xmm1
            "c5f174c1",     // vpcmpeqb xmm0, xmm1, xmm1
            "c5f175c1",     // vpcmpeqw xmm0, xmm1, xmm1
            "c5f176c1",     // vpcmpeqd xmm0, xmm1, xmm1
            "c4e27129c1",   // vpcmpeqq xmm0, xmm1, xmm1
            "c5f9d7c0",     // vpmovmskb eax, xmm0
            "c5f96f01",     // vmovdqa xmm0, [ecx]
            "c5f97f01",     // vmovdqa [ecx], xmm0
            "c5fa6f01",     // vmovdqu xmm0, [ecx]
            "c5fa7f01",     // vmovdqu [ecx], xmm0
            "c5f82801",     // vmovaps xmm0, [ecx]
            "c5f82901",     // vmovaps [ecx], xmm0
            "c5f81001",     // vmovups xmm0, [ecx]
            "c5f81101",     // vmovups [ecx], xmm0
            "c5f877",       // vzeroupper
            "0f01d0",       // xgetbv
            "660f3a63c140", // pcmpistri xmm0, xmm1, 0x40
            "660f3a62c140", // pcmpistrm xmm0, xmm1, 0x40
            "660f3a61c140", // pcmpestri xmm0, xmm1, 0x40
            "660f3a60c140", // pcmpestrm xmm0, xmm1, 0x40
            "8701",         // xchg [ecx], eax
            "8602",         // xchg [edx], al
            "668701",       // xchg [ecx], ax
            "9c",           // pushfd
            "9d",           // popfd
            "60",           // pushad
            "61",           // popad
            "f30310",       // rep add edx, [eax]
            "f20210",       // repnz add dl, [eax]
        ] {
            let instruction =
                lift_hex_for_schema(bytes, I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Exact, "{bytes}");
            let old = lift_hex_for_schema(bytes, I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
        }
        // A BND or REPZ prefix on a transfer lifts as the plain
        // transfer at schema 67 already, so it does not select row
        // 92; the call keeps its partial shape.
        for bytes in [
            "f2c3",           // bnd ret
            "f3c3",           // repz ret
            "f20f8501000000", // bnd jne +1
            "f2ffe0",         // bnd jmp eax
            "f3ffe0",         // repz jmp eax
        ] {
            for schema in [
                I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION,
                I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION,
            ] {
                assert_eq!(
                    lift_hex_for_schema(bytes, schema).status,
                    LiftStatus::Exact,
                    "{bytes} at {schema}"
                );
            }
        }
        assert_eq!(
            lift_hex_for_schema(
                "f2e801000000", // bnd call +1
                I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION
            )
            .status,
            LiftStatus::Partial
        );
        // Before schema 67 a prefixed transfer is opaque, as the
        // sealed legacy schemas record it, and a LOCK transfer stays
        // opaque at every schema.
        for bytes in ["f2c3", "f3c3", "f20f8501000000", "f2ffe0", "f2e801000000"] {
            assert_eq!(
                lift_hex_for_schema(bytes, I386_PACKED_REMAINDER_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque,
                "{bytes} at 66"
            );
        }
        assert_eq!(
            lift_hex_for_schema("f0c3", I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION).status,
            LiftStatus::Opaque,
            "lock ret at 68"
        );
        // LOOPE/LOOPNE are opaque at 62..66 so row 91 selects them,
        // but the sealed legacy schemas keep the plain branch.
        for bytes in ["e0fe", "e1fe"] {
            assert_eq!(
                lift_hex_for_schema(bytes, 31).status,
                LiftStatus::Exact,
                "{bytes} at 31"
            );
            assert_eq!(
                lift_hex_for_schema(bytes, I386_SSE_SCALAR_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque,
                "{bytes} at 62"
            );
        }
        // Outside this lift, documented in
        // `lift_extension_remainder`: the 256-bit and EVEX forms,
        // the mandatory-prefix forms, the privileged and BCD forms,
        // the bit-string and memory-by-CL forms.
        for bytes in [
            "c5f57401",     // vpcmpeqb ymm0, ymm1, [ecx]
            "c5fdd7c0",     // vpmovmskb eax, ymm0
            "c5f5efc9",     // vpxor ymm1, ymm1, ymm1
            "62f17e0878c0", // vcvttss2usi eax, xmm0 (EVEX)
            "f20f38f1c6",   // crc32 eax, esi
            "f30fb8c6",     // popcnt eax, esi
            "f30f1efb",     // endbr32
            "f4",           // hlt
            "ec",           // in al, dx
            "37",           // aaa
            "0fa308",       // bt [eax], ecx (bit string)
            "d300",         // rol [eax], cl
        ] {
            let instruction =
                lift_hex_for_schema(bytes, I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION);
            assert_eq!(instruction.status, LiftStatus::Opaque, "{bytes}");
        }
    }

    /// The schema 68 effects name their roots and widths: the VEX
    /// destination is the tracked XMM root, XGETBV is a 32-bit system
    /// effect, the string compare names its mode, and memory XCHG
    /// records its implicit LOCK first.
    #[test]
    fn extension_remainder_effects_name_their_roots_and_widths() {
        let extension =
            |bytes: &str| lift_hex_for_schema(bytes, I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION);
        // vpxor xmm1, xmm1, xmm1 writes the 128-bit xmm1 root.
        assert!(matches!(
            extension("c5f1efc9").effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Binary {
                    op: BinaryOp::Xor,
                    bits: 128,
                    ..
                },
                ..
            }] if slice.root == "xmm1" && slice.bits == 128
        ));
        // vpaddd is packed arithmetic over 32-bit lanes.
        assert!(matches!(
            extension("c5f1fec1").effects.as_slice(),
            [Effect::Write {
                value: Value::PackedBinary {
                    op: PackedBinaryOp::Add,
                    bits: 128,
                    lane_bits: 32,
                    ..
                },
                ..
            }]
        ));
        // vzeroupper clears only the untracked upper lanes.
        assert!(matches!(
            extension("c5f877").effects.as_slice(),
            [Effect::Nop]
        ));
        // xgetbv is a system effect at 32-bit roots.
        assert!(matches!(
            extension("0f01d0").effects.as_slice(),
            [Effect::X86System {
                op: X86SystemOp::Xgetbv,
                address_bits: 32,
            }]
        ));
        // pcmpistri and pcmpestrm name their explicit/mask mode and
        // the imm8.
        assert!(matches!(
            extension("660f3a63c140").effects.as_slice(),
            [Effect::X86PackedStringCompare {
                explicit: false,
                mask: false,
                imm8: 0x40,
                ..
            }]
        ));
        assert!(matches!(
            extension("660f3a60c140").effects.as_slice(),
            [Effect::X86PackedStringCompare {
                explicit: true,
                mask: true,
                imm8: 0x40,
                ..
            }]
        ));
        // xchg [ecx], eax records the implicit LOCK, then both
        // writes from the pre-instruction values.
        assert!(matches!(
            extension("8701").effects.as_slice(),
            [
                Effect::X86Lock,
                Effect::Write {
                    destination: Location::Memory { bits: 32, .. },
                    ..
                },
                Effect::Write {
                    destination: Location::Register { slice },
                    ..
                },
            ] if slice.root == "eax"
        ));
        // pushfd is the schema 67 flags transfer of 32 bits.
        assert!(matches!(
            extension("9c").effects.as_slice(),
            [Effect::X86FlagsTransfer {
                push: true,
                bits: 32
            }]
        ));
        // rep add edx, [eax] is the plain add, flags included.
        assert_eq!(
            extension("f30310").effects,
            lift_hex_for_schema("0310", I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION).effects
        );
    }
}
