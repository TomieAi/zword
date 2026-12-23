//! Scalar effects for 32-bit x86, including explicit FS and GS memory
//! operands and, from IR schema 62, legacy SSE scalar floating point.

use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind,
    Register,
};

use super::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, FlagRule,
    I386_ABI_IR_SCHEMA_VERSION, I386_INTEGER_IR_SCHEMA_VERSION, I386_SEGMENT_IR_SCHEMA_VERSION,
    I386_SSE_SCALAR_IR_SCHEMA_VERSION, InstructionIr, LiftStatus, Location, RegisterSlice,
    SelectCondition, Value, X86BitCountOp, X86FloatOp, binary, binary_constant, decode_hex_into,
    location_bits, opaque, operand_immediate, read, unsupported, x86_core,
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
    if instruction.has_lock_prefix()
        || instruction.has_rep_prefix()
        || instruction.has_repne_prefix()
    {
        return unsupported("atomic or repeat prefix semantics are not modeled");
    }
    let operands = Operands {
        instruction,
        model_segments: schema_version >= I386_SEGMENT_IR_SCHEMA_VERSION,
    };
    match instruction.flow_control() {
        FlowControl::ConditionalBranch
            if instruction.condition_code() != ConditionCode::None
                && instruction.op0_kind() == OpKind::NearBranch32 =>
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

    // Legacy SSE scalar floating point, from IR schema 62 only.
    if schema_version >= I386_SSE_SCALAR_IR_SCHEMA_VERSION
        && let Some(effects) = lift_sse_scalar(operands)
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

/// Legacy SSE scalar floating point (IR schema 62), mirroring the x86-64
/// lift in `x86_simd`: MOVSS/MOVSD moves, one [`Effect::X86Float`] for the
/// arithmetic, comparison and conversion forms, and the register-zeroing
/// XORPS/XORPD form. The packed forms, the MMX forms and the VEX and EVEX
/// encodings stay opaque, as do the 64-bit integer conversion forms,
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
}
