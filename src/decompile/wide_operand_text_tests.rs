//! The printed form of the x86 one-operand multiplies and divides (MUL,
//! IMUL, DIV, IDIV; IR `X86WideMultiply`, `X86Divide`) under the
//! explicit-operands layer (`PassSet::EXPLICIT_OPERANDS`, issue #15). The
//! instruction reads RAX (and RDX:RAX for a divide) implicitly and its
//! explicit operand (Intel SDM, each instruction's Operation section). The
//! text names the implicit registers and gives the operand as `src=`, the
//! value it reads, so that an operand that is itself RAX or RDX, or one in
//! memory, is in the text; `include/zword.h` computes the results from
//! exactly these.

use crate::decompile::emit::tests::{check_citations, run_profile, side, text};
use crate::decompile::profile;
use crate::decompile::ssa_build::tests::{
    absolute, based, block, constant, function, location, memory, read, read_bits, store, write,
};
use crate::ir::{Effect, EffectiveAddress, EffectiveAddressParts, Value};

fn multiply(multiplier: Value, bits: u16, signed: bool) -> Effect {
    Effect::X86WideMultiply {
        multiplier,
        bits,
        signed,
        address_bits: 64,
    }
}

fn divide(divisor: Value, bits: u16, signed: bool) -> Effect {
    Effect::X86Divide {
        divisor,
        bits,
        signed,
        address_bits: 64,
    }
}

fn multiply32(multiplier: Value, bits: u16, signed: bool) -> Effect {
    Effect::X86WideMultiply {
        multiplier,
        bits,
        signed,
        address_bits: 32,
    }
}

fn divide32(divisor: Value, bits: u16, signed: bool) -> Effect {
    Effect::X86Divide {
        divisor,
        bits,
        signed,
        address_bits: 32,
    }
}

fn write32(root: &str, value: Value) -> Effect {
    Effect::Write {
        destination: location(root, 0, 32),
        value,
        zero_extend_upper: false,
    }
}

fn store32(address: u64, root: &str) -> Effect {
    Effect::Write {
        destination: memory(
            EffectiveAddress::from(EffectiveAddressParts {
                segment: None,
                linear_bits: None,
                base: None,
                index: None,
                index_signed: false,
                scale: 1,
                displacement: 0,
                address_bits: 32,
                absolute: Some(address),
            }),
            32,
        ),
        value: read_bits(root, 32),
        zero_extend_upper: false,
    }
}

/// `mov rax, rcx` (and whatever `before` sets), the effect, and both
/// halves stored, so that each is printed as a result of the call.
fn emitted(
    before: Vec<Effect>,
    effect: Effect,
    profile: &'static profile::SemanticProfile,
) -> String {
    let mut body = vec![write("rax", read("rcx"))];
    body.extend(before);
    body.push(effect);
    body.push(store(absolute(0x2000), read("rax")));
    body.push(store(absolute(0x2008), read("rdx")));
    body.push(Effect::Return { stack_pop_bytes: 0 });
    let ir = function(vec![block(0, &[], body)]);
    let output = run_profile(&ir, Some(side("pe", "x86_64")), profile);
    check_citations("wide operands", &output);
    text(&output)
}

/// The 32-bit-address form: `mov eax, ecx`, the effect, and both halves
/// stored, so that each is printed as a result of the call.
fn emitted32(
    before: Vec<Effect>,
    effect: Effect,
    profile: &'static profile::SemanticProfile,
) -> String {
    let mut body = vec![write32("eax", read_bits("ecx", 32))];
    body.extend(before);
    body.push(effect);
    body.push(store32(0x2000, "eax"));
    body.push(store32(0x2004, "edx"));
    body.push(Effect::Return { stack_pop_bytes: 0 });
    let ir = function(vec![block(0, &[], body)]);
    let output = run_profile(&ir, Some(side("pe", "i386")), profile);
    check_citations("wide operands 32", &output);
    text(&output)
}

fn layer() -> &'static profile::SemanticProfile {
    profile::with_explicit_operands(profile::native())
}

/// The call's inputs are `expected`, followed by the results it writes.
fn has(text: &str, expected: &str) {
    let expected = format!("{expected}, &");
    assert!(text.contains(&expected), "missing {expected:?} in\n{text}");
}

/// `mul rdx` and `mul qword ptr [rdx]` printed alike before the layer, as
/// the registers each reads; with it the operand is `src=`: RDX's value,
/// or the memory read at RDX.
#[test]
fn an_operand_in_rdx_and_one_at_rdx_print_apart() {
    let in_rdx = multiply(read("rdx"), 64, false);
    let at_rdx = multiply(
        Value::Read {
            location: Box::new(memory(based("rdx", 0), 64)),
        },
        64,
        false,
    );
    for effect in [&in_rdx, &at_rdx] {
        has(
            &emitted(Vec::new(), effect.clone(), profile::native()),
            "__x86_wide_multiply_bits64(rax=rcx, rdx=rdx",
        );
    }
    has(
        &emitted(Vec::new(), in_rdx, layer()),
        "__x86_wide_multiply_bits64(rax=rcx, src=rdx",
    );
    has(
        &emitted(Vec::new(), at_rdx, layer()),
        "__x86_wide_multiply_bits64(rax=rcx, src=*(uint64_t*)(rdx)",
    );
}

/// `mul rax` squares RAX: the operand is RAX's value before. `imul edx`
/// reads the low half of RDX, printed narrowed to the width.
#[test]
fn an_operand_in_rax_or_a_narrow_rdx_is_its_value_read() {
    has(
        &emitted(Vec::new(), multiply(read("rax"), 64, false), layer()),
        "__x86_wide_multiply_bits64(rax=rcx, src=rcx",
    );
    has(
        &emitted(
            Vec::new(),
            multiply(read_bits("rdx", 32), 32, true),
            layer(),
        ),
        "__x86_wide_multiply_bits32_signed(rax=rcx, src=(uint32_t)rdx",
    );
}

/// A divide reads RDX:RAX and its divisor: `div rax` names both halves of
/// the dividend and gives RAX's value again as `src`, where the text before
/// the layer gave no register of the divisor's own; `idiv rcx` gives RCX.
#[test]
fn a_divide_names_its_dividend_and_gives_its_divisor() {
    let zero_high = || vec![write("rdx", constant(0))];
    has(
        &emitted(zero_high(), divide(read("rax"), 64, false), layer()),
        "__x86_divide_bits64(rax=rcx, rdx=0, src=rcx",
    );
    has(
        &emitted(
            zero_high(),
            divide(read("rax"), 64, false),
            profile::native(),
        ),
        "__x86_divide_bits64(rax=rcx, rdx=0",
    );
    has(
        &emitted(Vec::new(), divide(read("rcx"), 64, true), layer()),
        "__x86_divide_bits64_signed(rax=rcx, rdx=rdx, src=rcx",
    );
}

/// At address width 32 the implicit roots are EAX and EDX: an `idiv ecx`
/// with EDX zeroed names both halves of EDX:EAX, and a `mul edx` names
/// EAX with EDX only as `src` (a 32-bit multiply does not read the high
/// root). Filtering the reads by the 64-bit names dropped both.
#[test]
fn a_32_bit_divide_and_multiply_name_eax_and_edx() {
    has(
        &emitted32(
            vec![write32("edx", Value::Constant { value: 0, bits: 32 })],
            divide32(read_bits("ecx", 32), 32, true),
            layer(),
        ),
        "__x86_divide_address_bits32_bits32_signed(eax=ecx, edx=0, src=(uint32_t)ecx",
    );
    has(
        &emitted32(
            Vec::new(),
            multiply32(read_bits("edx", 32), 32, false),
            layer(),
        ),
        "__x86_wide_multiply_address_bits32_bits32(eax=ecx, src=(uint32_t)edx",
    );
}
