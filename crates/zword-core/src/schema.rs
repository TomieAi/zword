//! IR schema versions and the pseudo-register names schemas define.
//!
//! Moved from `crate::ir` in the zword-core extraction (decoupling
//! Phase 1); `crate::ir` re-exports every name here, so call sites and
//! the values themselves are unchanged. A schema version is part of
//! stored artifact identity: never renumber.

pub const LEGACY_IR_SCHEMA_VERSION: u32 = 7;
pub const PREVIOUS_IR_SCHEMA_VERSION: u32 = 8;
pub const BITFIELD_IR_SCHEMA_VERSION: u32 = 9;
pub const RETURN_IR_SCHEMA_VERSION: u32 = 10;
pub const VECTOR_IR_SCHEMA_VERSION: u32 = 11;
pub const WIDE_INTEGER_IR_SCHEMA_VERSION: u32 = 12;
pub const GO_CALL_IR_SCHEMA_VERSION: u32 = 13;
pub const PE_IMPORT_IR_SCHEMA_VERSION: u32 = 14;
pub const AARCH64_VECTOR_IR_SCHEMA_VERSION: u32 = 15;
pub const AARCH64_MULTI_VECTOR_IR_SCHEMA_VERSION: u32 = 16;
pub const PACKED_INTEGER_IR_SCHEMA_VERSION: u32 = 17;
pub const I386_IR_SCHEMA_VERSION: u32 = 18;
pub const I386_INTEGER_IR_SCHEMA_VERSION: u32 = 19;
pub const I386_GO_CALL_IR_SCHEMA_VERSION: u32 = 20;
pub const I386_SEGMENT_IR_SCHEMA_VERSION: u32 = 21;
pub const ARM32_IR_SCHEMA_VERSION: u32 = 22;
pub const ARM32_CONTROL_IR_SCHEMA_VERSION: u32 = 23;
pub const THUMB_IT_IR_SCHEMA_VERSION: u32 = 24;
pub const ARM32_TRANSFERS_IR_SCHEMA_VERSION: u32 = 25;
pub const ARM32_WIDE_IR_SCHEMA_VERSION: u32 = 26;
pub const ARM32_PARALLEL_IR_SCHEMA_VERSION: u32 = 27;
pub const AARCH64_SCALAR_FP_IR_SCHEMA_VERSION: u32 = 28;
pub const AARCH64_ROUNDING_IR_SCHEMA_VERSION: u32 = 29;
pub const AARCH64_ARITHMETIC_IR_SCHEMA_VERSION: u32 = 30;
pub const AARCH64_PACKED_FP_IR_SCHEMA_VERSION: u32 = 31;
/// x86-64 carry, rotate, exchange, BMI, string, system and flag instructions,
/// atomic and repeat prefixes, and decoder-bounded opaque effects.
pub const X86_CORE_IR_SCHEMA_VERSION: u32 = 32;
/// The newest schema of the legacy pipeline (semantic profiles up to 35).
pub const IR_SCHEMA_VERSION: u32 = X86_CORE_IR_SCHEMA_VERSION;
/// Displacement-only x86-64 memory operands in every integer instruction,
/// Windows fail-fast, and A64 pointer authentication, traps, division,
/// conditional compares, multiply-long, register-offset stores,
/// acquire/release and LSE atomics, exclusive stores and bit reversal.
/// Only native semantic profiles lift with it.
pub const NATIVE_COVERAGE_IR_SCHEMA_VERSION: u32 = 33;
/// A64 instructions that explicitly use the FEAT_PAuth_LR second modifier.
pub const AARCH64_PAC_LR_IR_SCHEMA_VERSION: u32 = 34;
/// MIPS-I integer, control-flow and memory effects.
pub const MIPS_I_IR_SCHEMA_VERSION: u32 = 35;
/// Local MIPS-I calls with explicit O32 effects after the delay slot.
pub const MIPS_O32_IR_SCHEMA_VERSION: u32 = 36;
/// Successful AArch64 reads and writes of PSTATE.DIT.
pub const AARCH64_DIT_IR_SCHEMA_VERSION: u32 = 37;
pub const AARCH64_DIT_BIT_MASK: u64 = 1 << 24;
/// MIPS-I multiplication and the defined domain of division in HI and LO.
pub const MIPS_HI_LO_IR_SCHEMA_VERSION: u32 = 38;
pub const NATIVE_IR_SCHEMA_VERSION: u32 = MIPS_HI_LO_IR_SCHEMA_VERSION;
pub const PPU_CONDITION_IR_SCHEMA_VERSION: u32 = 39;
pub const SPU_LOCAL_STORE_IR_SCHEMA_VERSION: u32 = 40;
pub const R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION: u32 = 41;
pub const R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION: u32 = 42;
pub const R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION: u32 = 43;
/// A64 AdvSIMD integer lane equality, pairwise addition, and unsigned lane moves.
pub const AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION: u32 = 44;
/// A64 Advanced SIMD AES register transformations.
pub const AARCH64_AES_IR_SCHEMA_VERSION: u32 = 45;
/// VEX VMOVD and VMOVQ from the low XMM lane to a general register.
pub const X86_VEX_EXTRACT_IR_SCHEMA_VERSION: u32 = 46;
/// A64 system register reads and writes, PSTATE field writes, SYS and SYSL,
/// barriers, hints, SVC, HVC and SMC (`Effect::Aarch64System`).
pub const AARCH64_SYSTEM_IR_SCHEMA_VERSION: u32 = 47;
/// Legacy SSE2 packed conversions between doubleword integers, single and
/// double precision in XMM registers: CVTDQ2PD, CVTDQ2PS, CVTPS2PD, CVTPD2PS,
/// CVTPS2DQ, CVTPD2DQ, CVTTPS2DQ and CVTTPD2DQ (PE32+ x86-64 graphs).
pub const X86_PACKED_CONVERT_IR_SCHEMA_VERSION: u32 = 48;
/// A64 instructions of Windows ARM64 code that schema 47 leaves opaque
/// (`aarch64_pe_gaps_ir`), semantic row 80 and sweep profile v121. The
/// number leaves 49 to 59 to schemas of other landings.
pub const AARCH64_PE_GAPS_IR_SCHEMA_VERSION: u32 = 60;
/// 32-bit x86 Windows calls (PE i386 graphs): indirect calls, and calls
/// modeled under `__cdecl`, `__stdcall`, `__fastcall` or `__thiscall` from
/// the evidence `crate::x86_32_abi` reads (`CallConvention::I386`).
pub const I386_ABI_IR_SCHEMA_VERSION: u32 = 49;
/// ARM32 register calls (`BLX Rm`), register branches other than returns
/// (`BX Rm`), Thumb table branches (`TBB`, `TBH`), loads of PC from a jump
/// table (`LDR PC, [Rn, Rm, LSL #n]`, `LDR PC, [Rn, #imm]`) and 16-bit
/// Thumb `ADR`, which earlier schemas leave opaque (`arm32_indirect_ir`),
/// and 16-bit Thumb `LSLS`, `LSRS`, `ASRS` by an immediate, `NEGS`, `MULS`,
/// `BICS` and `MVNS` outside an IT block (`arm32_narrow_ir`), system
/// instructions as `Effect::Arm32System` (`arm32_system_ir`), and bitfields
/// and extends (`arm32_bitfield_ir`), and VFP loads, stores, register
/// transfers and arithmetic (`arm32_float_ir`); semantic row 85. Every
/// other architecture lifts as under schema 60.
pub const ARM32_INDIRECT_IR_SCHEMA_VERSION: u32 = 61;
/// Legacy SSE scalar floating point in 32-bit x86 code (`x86_32_ir`):
/// MOVSS/MOVSD, the scalar arithmetic, comparison and conversion forms
/// `Effect::X86Float` already models for x86-64, and the register-zeroing
/// XORPS/XORPD form. Every other architecture lifts as under schema 61,
/// and 32-bit x86 as under schema 61 apart from these instructions. The
/// number follows 61 rather than taking a reserved 50 to 59 slot: schemas
/// 60 and 61 already lift 32-bit x86 graphs, so a lower number gated with
/// `>=` would change the sealed rows that select them.
pub const I386_SSE_SCALAR_IR_SCHEMA_VERSION: u32 = 62;
/// The x87 floating-point stack in 32-bit x86 code (`x86_32_ir`): the
/// stack, arithmetic, comparison, conversion and control forms
/// `Effect::X87` models, and SAHF, which the status-word compare pattern
/// (`fnstsw ax` / `sahf`) needs. Every other architecture lifts as under
/// schema 62, and 32-bit x86 as under schema 62 apart from these
/// instructions. The number follows 62 for the reason 62 follows 61: a
/// lower number gated with `>=` would change the sealed rows that select
/// schemas 60 to 62.
pub const I386_X87_IR_SCHEMA_VERSION: u32 = 63;
/// Legacy SSE packed operations in 32-bit x86 code (`x86_32_ir`): the
/// 128-bit moves and logic, MOVD/MOVQ, the half moves and shuffles, the
/// packed integer arithmetic, the packed conversions of IR schema 48 and
/// the packed floating-point arithmetic `Effect::X86Float` models. The
/// MMX forms and the VEX and EVEX encodings stay opaque. Every other
/// architecture lifts as under schema 63, and 32-bit x86 as under schema
/// 63 apart from these instructions. The number follows 63 for the reason
/// 63 follows 62: a lower number gated with `>=` would change the sealed
/// rows that select schemas 60 to 63.
pub const I386_SSE_PACKED_IR_SCHEMA_VERSION: u32 = 64;
/// One-operand multiply and divide, the string instructions and LAHF in
/// 32-bit x86 code (`x86_32_ir`): MUL/IMUL/DIV/IDIV at 8, 16 and 32 bits
/// as `Effect::X86WideMultiply`/`Effect::X86Divide` with 32-bit roots,
/// MOVS/STOS/LODS/CMPS/SCAS with REP/REPE/REPNE as `Effect::X86String`
/// with 32-bit addressing, LOCK on the memory read-modify-write forms,
/// CLD/STD and LAHF. PUSHFD/POPFD stay opaque. Every other architecture
/// lifts as under schema 64, and 32-bit x86 as under schema 64 apart
/// from these instructions. The number follows 64 for the reason 64
/// follows 63: a lower number gated with `>=` would change the sealed
/// rows that select schemas 60 to 64.
pub const I386_WIDE_STRING_IR_SCHEMA_VERSION: u32 = 65;
/// The remaining legacy packed SSE operations in 32-bit x86 code
/// (`x86_32_ir`): the unpacks, PINSRB/W/D and PEXTRB/D, PMOVMSKB and
/// MOVMSKPS/PD, PALIGNR, the packed integer compares, minima and maxima,
/// saturating arithmetic, packs, PMULHW/PMULHUW, PMADDWD, PSADBW,
/// PAVGB/W, PSHUFB and the register-count lane shifts as
/// `Value::PackedBinary` or lane expressions, MOVNTPS/PD/DQ as plain
/// stores, STMXCSR/LDMXCSR on the `mxcsr`/`mxcsr_status`
/// pseudo-registers, and CMPPS/PD/SS/SD with all eight imm8 predicates
/// as `Effect::X86Float` compare masks. The MMX forms (whose registers
/// alias the x87 stack and its tag word), the SSSE3/SSE4.1 forms not
/// named here and the VEX and EVEX encodings stay opaque. Every other
/// architecture lifts as under schema 65, and 32-bit x86 as under schema
/// 65 apart from these instructions. The number follows 65 for the reason
/// 65 follows 64: a lower number gated with `>=` would change the sealed
/// rows that select schemas 60 to 65.
pub const I386_PACKED_REMAINDER_IR_SCHEMA_VERSION: u32 = 66;
/// The integer and legacy remainder in 32-bit x86 code (`x86_32_ir`):
/// ROL/ROR/RCL/RCR and SHLD/SHRD, BT/BTS/BTR/BTC (a register bit index
/// only with a register target; the memory bit-string form stays
/// opaque), BSWAP, XADD and CMPXCHG with and without LOCK (CMPXCHG8B
/// stays opaque), segment selector moves, pushes and pops on the
/// `seg_es`/`seg_cs`/`seg_ss`/`seg_ds`/`seg_fs`/`seg_gs`
/// pseudo-registers (loading FS or GS stays opaque: it reloads a
/// segment base the IR tracks), LES/LDS/LSS, the x87 environment and
/// state save/restore forms (FXSAVE/FXRSTOR stay opaque: they also
/// save the XMM registers and MXCSR), PUSHFD/POPFD and PUSHFW/POPFW as
/// `Effect::X86FlagsTransfer`, CLC/STC/CMC, XLAT, CPUID and RDTSC,
/// INT3, INT imm8 (INT 29h as the Windows fast-fail) and UD2 as trap
/// effects, LOOP/LOOPE/LOOPNE/JECXZ/JCXZ, PUSHAD/POPAD, ENTER with
/// nesting level zero, and the PAUSE/fence/prefetch hints. The BCD
/// adjusts (AAA/AAS/DAA/DAS), the privileged and far-transfer forms
/// (HLT, IN/OUT, CLI/STI, LJMP/LCALL/RETF, LES's FS/GS kin LFS/LGS,
/// ARPL, BOUND, LAR/LSL, control and debug register moves) and
/// INTO stay opaque. Every other architecture lifts as under schema
/// 66, and 32-bit x86 as under schema 66 apart from these
/// instructions. The number follows 66 for the reason 66 follows 65:
/// a lower number gated with `>=` would change the sealed rows that
/// select schemas 60 to 66.
pub const I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION: u32 = 67;
/// The extension remainder in 32-bit x86 code (`x86_32_ir`): the
/// 128-bit VEX forms of the packed logic, add, subtract and compare
/// operations, VPMOVMSKB, the VMOVDQA/VMOVDQU/VMOVAPS/VMOVUPS moves
/// and VZEROUPPER (the 256-bit YMM forms and the EVEX encodings stay
/// opaque: no root here names the upper lanes), XGETBV as
/// `X86SystemOp::Xgetbv`, the SSE4.2 packed string compares
/// PCMPISTRI/PCMPISTRM/PCMPESTRI/PCMPESTRM as
/// `Effect::X86PackedStringCompare`, memory XCHG with its implicit
/// LOCK, PUSHFD/POPFD and PUSHAD/POPAD (schema 67 matched the 16-bit
/// mnemonic names only, so the 32-bit forms stayed opaque there; the
/// repair is gated here so the sealed schema 67 rows keep their
/// bytes), and a REP/REPNE prefix on a form that takes no repeat,
/// which the processor ignores (BND and REPZ on transfers already
/// lift as the plain transfer at every schema). The privileged and
/// far forms, the BCD adjusts, the memory bit-string BT forms and
/// the memory rotate/shift by CL stay opaque. Every other
/// architecture lifts as under schema 67, and 32-bit x86 as under
/// schema 67 apart from these instructions. The number follows 67
/// for the reason 67 follows 66: a lower number gated with `>=`
/// would change the sealed rows that select schemas 60 to 67.
pub const I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION: u32 = 68;

/// The pseudo-register holding the whole x87 register stack (IR schema
/// 63): the eight 80-bit registers, the TOP pointer and the tag word as
/// one abstract state, since `st(i)` names a register relative to TOP
/// and no per-instruction lift can name the physical register it is.
pub const X87_STACK: &str = "x87_stack";
/// The pseudo-register holding the x87 control word (IR schema 63):
/// precision and rounding control and the exception masks.
pub const X87_CONTROL: &str = "x87_control";
/// The pseudo-register holding the x87 status word (IR schema 63): the
/// condition codes, TOP and the cumulative exception flags.
pub const X87_STATUS: &str = "x87_status";

/// The ARM32 pseudo-register holding FPSCR's control fields and reserved
/// bits (IR schema 61, `arm32_float_ir`).
pub const ARM32_FPSCR: &str = "arm_fpscr";
/// The ARM32 pseudo-register holding FPSCR.NZCV in bits 31:28.
pub const ARM32_FPSCR_NZCV: &str = "arm_fpscr_nzcv";
/// The ARM32 pseudo-register holding FPSCR's QC bit and cumulative
/// exception flags.
pub const ARM32_FPSCR_STATUS: &str = "arm_fpscr_status";
/// The ARM32 pseudo-register read for the word a store of the PC writes
/// (semantic profile bit 97, `arm32_apcs_ir`): the address of the
/// instruction plus 8 or plus 12, as the core defines. No instruction
/// writes it, and its value is not the function's to know: the HIR builder
/// reads it as an unknown of the reading instruction (`ssa_build`).
pub const ARM32_PC_STORE: &str = "arm_pc_store";
/// The reason of the bounded effect a profiling call of ARM32 code
/// compiled with `-pg` has besides its writes (semantic profile bit 97,
/// `arm32_apcs_ir`): the registers the entry may change are unknown after
/// it, and nothing else is. It names a rule, not a gap, so the HIR builder
/// leaves those registers unknown without an opaque statement.
pub const ARM32_PROFILING_CLOBBER: &str = "registers a profiling entry may change";

pub const fn supports_schema(version: u32) -> bool {
    matches!(
        version,
        LEGACY_IR_SCHEMA_VERSION
            | PREVIOUS_IR_SCHEMA_VERSION
            | BITFIELD_IR_SCHEMA_VERSION
            | RETURN_IR_SCHEMA_VERSION
            | VECTOR_IR_SCHEMA_VERSION
            | WIDE_INTEGER_IR_SCHEMA_VERSION
            | GO_CALL_IR_SCHEMA_VERSION
            | PE_IMPORT_IR_SCHEMA_VERSION
            | AARCH64_VECTOR_IR_SCHEMA_VERSION
            | AARCH64_MULTI_VECTOR_IR_SCHEMA_VERSION
            | PACKED_INTEGER_IR_SCHEMA_VERSION
            | I386_IR_SCHEMA_VERSION
            | I386_INTEGER_IR_SCHEMA_VERSION
            | I386_GO_CALL_IR_SCHEMA_VERSION
            | I386_SEGMENT_IR_SCHEMA_VERSION
            | ARM32_IR_SCHEMA_VERSION
            | ARM32_CONTROL_IR_SCHEMA_VERSION
            | THUMB_IT_IR_SCHEMA_VERSION
            | ARM32_TRANSFERS_IR_SCHEMA_VERSION
            | ARM32_WIDE_IR_SCHEMA_VERSION
            | ARM32_PARALLEL_IR_SCHEMA_VERSION
            | AARCH64_SCALAR_FP_IR_SCHEMA_VERSION
            | AARCH64_ROUNDING_IR_SCHEMA_VERSION
            | AARCH64_ARITHMETIC_IR_SCHEMA_VERSION
            | AARCH64_PACKED_FP_IR_SCHEMA_VERSION
            | IR_SCHEMA_VERSION
            | NATIVE_COVERAGE_IR_SCHEMA_VERSION
            | AARCH64_PAC_LR_IR_SCHEMA_VERSION
            | MIPS_I_IR_SCHEMA_VERSION
            | MIPS_O32_IR_SCHEMA_VERSION
            | AARCH64_DIT_IR_SCHEMA_VERSION
            | MIPS_HI_LO_IR_SCHEMA_VERSION
            | PPU_CONDITION_IR_SCHEMA_VERSION
            | SPU_LOCAL_STORE_IR_SCHEMA_VERSION
            | R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION
            | R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION
            | R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION
            | AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION
            | AARCH64_AES_IR_SCHEMA_VERSION
            | X86_VEX_EXTRACT_IR_SCHEMA_VERSION
            | AARCH64_SYSTEM_IR_SCHEMA_VERSION
            | X86_PACKED_CONVERT_IR_SCHEMA_VERSION
            | I386_ABI_IR_SCHEMA_VERSION
            | AARCH64_PE_GAPS_IR_SCHEMA_VERSION
            | ARM32_INDIRECT_IR_SCHEMA_VERSION
            | I386_SSE_SCALAR_IR_SCHEMA_VERSION
            | I386_X87_IR_SCHEMA_VERSION
            | I386_SSE_PACKED_IR_SCHEMA_VERSION
            | I386_WIDE_STRING_IR_SCHEMA_VERSION
            | I386_PACKED_REMAINDER_IR_SCHEMA_VERSION
            | I386_INTEGER_REMAINDER_IR_SCHEMA_VERSION
            | I386_EXTENSION_REMAINDER_IR_SCHEMA_VERSION
    )
}
