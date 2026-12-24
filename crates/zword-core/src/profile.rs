//! The semantic profile type and its frozen constants: pass bits,
//! profile ids, twin offsets and the id arithmetic selection uses.
//!
//! Moved from `crate::decompile::profile` in the zword-core extraction
//! (decoupling Phase 1); that module re-exports every name here and
//! keeps the profile tables and graph selection. Profile ids and pass
//! bits are part of stored artifact identity: never renumber.

use serde::{Deserialize, Serialize};

/// Pass bits frozen per profile id. Pass bits are not stored or printed
/// (a profile is written as its id), so the set widens as layers need bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassSet(pub u128);

impl PassSet {
    /// `ssa::build_ssa` followed by `decompile::render`.
    pub const LEGACY: Self = Self(1);
    /// Pruned SSA and HIR construction (`ssa_build`).
    pub const PRUNED_SSA: Self = Self(1 << 1);
    /// The flat HIR listing used until the C-like emitter lands.
    pub const FLAT_LISTING: Self = Self(1 << 2);
    /// Constant propagation, algebraic simplification, value numbering and
    /// dead-code elimination (`simplify`).
    pub const SIMPLIFY: Self = Self(1 << 3);
    /// Branch conditions recovered from flag rules (`conditions`).
    pub const CONDITIONS: Self = Self(1 << 4);
    /// Call results named, tail calls and arguments recovered (`calls`),
    /// and the function's own interface summarised (`summary`).
    pub const CALLS: Self = Self(1 << 5);
    /// The C-like emitter with per-token provenance (`emit`).
    pub const EMIT: Self = Self(1 << 6);
    /// The readability layer (`docs`: batch 10b, track `readable`): the
    /// structurer joins paths that only meet inside a cycle with more than
    /// one entry or whose every exit leaves the function. The text stays
    /// a translation of the same tree; only the layout changes.
    pub const READABLE: Self = Self(1 << 7);
    /// Unknown call operands and heuristic arity are visible in the pseudocode.
    pub const EXPLICIT_CALL_ARGUMENTS: Self = Self(1 << 8);
    /// Recover signed AArch64 comparisons from flag-setting addition by a constant.
    pub const AARCH64_SIGNED_ADD: Self = Self(1 << 9);
    /// Give a call with no recorded fallthrough its own synthetic terminator.
    pub const PRECISE_NORETURN: Self = Self(1 << 10);
    /// Fixed ARC runtime signatures from an exact libobjc import binding.
    pub const OBJC_ARC_CONTRACTS: Self = Self(1 << 11);
    /// Discharge the unused ABI state of a terminal, verified zero-argument
    /// no-return import call.
    pub const TERMINAL_NORETURN_ABI: Self = Self(1 << 12);
    /// Print only the calls whose ABI assumption remains after qualification
    /// in the pseudocode header. Archived profiles keep their old text.
    pub const QUALIFIED_ABI_HEADER: Self = Self(1 << 13);
    /// Print each Objective-C message send with its selector and what is
    /// known of the receiver's class as a comment on the call's line, and
    /// the method a function implements above its definition
    /// (`objc_messages`). Archived profiles keep their old text.
    pub const OBJC_MESSAGES: Self = Self(1 << 14);
    /// Print a constant address read as a pointer as the read-only string
    /// or the named data it points at (`literals`).
    pub const CONSTANT_LITERALS: Self = Self(1 << 15);
    /// Print the types known prototypes give the values that flow into and
    /// out of their calls (`library_types`). Archived profiles keep their
    /// old text.
    pub const LIBRARY_TYPES: Self = Self(1 << 16);
    /// Shorter text over library types (`readable_text`): the function's
    /// own parameters joined to the typed values they flow into, its return
    /// type from the typed values it returns, named stack buffers, implicit
    /// conversions and exact idioms printed as plain C. Archived profiles
    /// keep their old text.
    pub const READABLE_TEXT: Self = Self(1 << 17);
    /// Types inferred from use over the readable-text layer
    /// (`inferred_types`): casts C makes implicit are not printed,
    /// variables and parameters read only at a narrower width are declared
    /// at it, and pointers read at one width are declared as pointers to
    /// it. Archived profiles keep their old text.
    pub const INFERRED_TYPES: Self = Self(1 << 18);
    /// Shorter control flow (`readable_structure`): a tail that several
    /// places would print again is printed once and jumped to, the arms of a
    /// copied tail meet again where they do, known function starts print as
    /// their names, and exact flag tests as C comparisons. Archived profiles
    /// keep their old text. Applied over `INFERRED_TYPES`.
    pub const READABLE_STRUCTURE: Self = Self(1 << 19);
    /// Fewer and typed declarations (`readable_declarations`): a value
    /// read once is printed at its reader where nothing between can change
    /// it, a function whose every exit leaves no value or what a `void`
    /// callee left is declared `void`, and the function's own documented
    /// prototype, found by its symbol, types its parameters. Archived
    /// profiles keep their old text. Applied over `READABLE_STRUCTURE`.
    pub const READABLE_DECLARATIONS: Self = Self(1 << 20);
    /// Library type names wherever they are exact (`library_types`): a
    /// signed type a documented prototype gives (`LRESULT`, `BOOL`,
    /// `HRESULT`) types a value every reader of which reads its bits alike
    /// as signed or unsigned, and a parameter the inferred-types layer
    /// declares narrower is spelled with the unsigned library type of that
    /// width its reads are given (`DWORD rcx`). Archived profiles keep
    /// their old text. Applied over `READABLE_DECLARATIONS`.
    pub const NAMED_TYPES: Self = Self(1 << 21);
    /// Casts C makes implicit printed only where they change a value
    /// (`exact casts`): a frame slot reused at several widths is named per
    /// width when every load reads the store of its own width, and a cast
    /// that C's implicit conversions (integer promotions, the usual
    /// arithmetic conversions, assignment, argument and return conversion)
    /// make exact is not printed. Archived profiles keep their old text.
    /// Applied over `NAMED_TYPES`.
    pub const EXACT_CASTS: Self = Self(1 << 22);
    /// Structures recovered from use (`struct_types`): a pointer accessed
    /// at several constant offsets with one width each, and read otherwise
    /// only as a pointer, is declared a pointer to a structure of the
    /// function laid out from those accesses (`struct s_<entry>_<n>`), and
    /// its accesses print as fields (`p->field_10`). Archived profiles keep
    /// their old text. Applied last, over `EXACT_CASTS` and any layer
    /// between.
    pub const STRUCT_TYPES: Self = Self(1 << 23);
    /// Types propagated to what holds a value (`propagated_types`): a frame
    /// slot reused at several widths whose narrower loads are only given to
    /// destinations of their own width is one declaration of the widest; a
    /// variable or a frame slot given only strings and read only as a
    /// pointer is `const char *`; a frame slot or a global that only holds
    /// values of one library type is declared with it; and a choice between
    /// two strings passed to a call is passed as the strings. Archived
    /// profiles keep their old text. Applied last, over `STRUCT_TYPES`.
    pub const PROPAGATED_TYPES: Self = Self(1 << 24);
    /// Types read from the image's own callees (`library_types`, callee
    /// bodies): a direct call to a function of the image that no prototype
    /// types takes the library types that function's own text gives its
    /// parameters and its result, and a callee whose own text is declared
    /// `void` leaves no result. Each callee is read under the profile
    /// without this layer, so the reading is bounded and no answer depends
    /// on another's. Archived profiles keep their old text. Applied last,
    /// over `PROPAGATED_TYPES`.
    pub const CALLEE_TYPES: Self = Self(1 << 25);
    /// Arrays and documented layouts (`array_types`): an access at a
    /// pointer plus an index scaled by exactly the access's width prints as
    /// `p[i]`, and a fixed address only so indexed is an array global
    /// (`g_<address>[i]`); a pointer a documented prototype gives as a
    /// pointer to a libc or Win32 structure whose layout zword holds for
    /// the target prints its fields by name; an internal function's
    /// parameter takes the type every one of its call sites agrees on; and
    /// a size whose every use is signed is no unsigned `size_t`. Archived
    /// profiles keep their old text. Applied last, over `CALLEE_TYPES`.
    pub const ARRAY_TYPES: Self = Self(1 << 26);
    /// Types that make casts exact (`cast_types`): a zero extension an
    /// idiom spells (`(0 & m) | field`) reads as the value it extends; an
    /// inserted field keeps no cast C's conversions make; the sign
    /// extension idiom given to an unsigned destination is the narrower
    /// signed value; a narrow unsigned operand of a signed comparison is
    /// compared as the `int` C promotes it to; a 64-bit variable read as a
    /// signed number is `int64_t`; and a named frame slot or global that
    /// holds only one inferred pointer type is declared with it. Archived
    /// profiles keep their old text. Applied last, over `ARRAY_TYPES`.
    pub const CAST_TYPES: Self = Self(1 << 27);
    /// Names for addresses (`names`): a constant address the code reads as
    /// a pointer prints as what the image says is there when no earlier
    /// rule names it: an import thunk as the import's name, a code address
    /// whose bytes are an indirect-branch landing (`endbr64`, `bti c`) as
    /// `sub_<address>` marked inferred, a Mach-O constant `CFString` as
    /// `CFSTR("...")`, a one-character or empty string a prototype's
    /// `char *` parameter takes as its literal, and an address of a mapped
    /// data section as `&g_<address>`. Archived profiles keep their old
    /// text. Applied last, over `CAST_TYPES`.
    pub const NAMES: Self = Self(1 << 28);
    /// Return types read from the callers (`return_uses`): a function every
    /// caller of which in the image overwrites the result registers before
    /// reading them, whose address nothing in the image may take and to
    /// whose entry nothing but its own code jumps, is declared `void` and
    /// its returns show no value. Archived profiles keep their old text.
    /// Applied last, over `NAMES` (profile bit 36).
    pub const RETURN_TYPES: Self = Self(1 << 29);
    /// Types read from how values are used (`use_types`): a parameter
    /// whose every read is signed is `int32_t` (`int64_t`), and a bit
    /// field or arithmetic shift the text prints with an unsigned cast is
    /// of that type, so an unsigned widening of it prints no second cast;
    /// an arithmetic shift is a signed read, a pointer may point to 128-bit
    /// elements, a named datum's address is a pointer as it is, and a
    /// double negation, a repeated constant lane, a cut of an extension
    /// and a shifted 64-bit literal print folded.
    /// Archived profiles keep their old text. Applied last, over
    /// `RETURN_TYPES` (profile bit 37).
    pub const USE_TYPES: Self = Self(1 << 30);
    /// Mixed Boolean-arithmetic in the simplifier: `(x & y) + (x | y)`
    /// is `x + y` when both bitwise operations read the same two values
    /// at the addition's width. Archived profiles keep their old text.
    /// Applied last, over `USE_TYPES` (profile bit 38).
    pub const MBA_ADD: Self = Self(1 << 31);
    /// The second integer return register (X1 under AAPCS64, RDX under
    /// System V AMD64): a function that leaves a value it wrote there at a
    /// return shows it as the second half of a pair result where the
    /// evidence says it is returned, and is partial otherwise
    /// (`pair_results`). Archived profiles keep their old text. Applied
    /// last, over `MBA_ADD` (profile bit 39).
    pub const PAIR_RESULTS: Self = Self(1 << 32);
    /// Valid C where the meaning is known (`valid_c`): a call shows the
    /// argument count the callee's own body or a format string gives it, an
    /// argument list nothing gives prints a comment instead of `?`, an x86
    /// division, wide multiplication or arithmetic shift whose C form is
    /// exact prints as `/`, `%`, `*` or `>>`, another multi-register
    /// intrinsic prints as a call without member access, a call through an
    /// integer is cast to a function pointer, and the x87 clearing sequence
    /// is modeled. Archived profiles keep their old text. Applied last, over
    /// `PAIR_RESULTS` (profile bit 40).
    pub const VALID_C: Self = Self(1 << 33);
    /// Control flow as source code writes it (`emit`, `structure_loops`,
    /// docs/pseudocode-semantics.md "Source structure"): a loop whose guard
    /// before it and test at its end are one condition is a `while`, an
    /// error path that ends in a call that does not return is nested under
    /// its test while the path that returns goes on after it, a loop left
    /// through a block that only jumps on is left by `break`, a joined
    /// return value is returned where it is set, and a result a caller
    /// only hands on to callers that ignore it is no result
    /// (`return_uses`). Archived profiles keep their old text. Applied last,
    /// over `VALID_C` (profile bit 41).
    pub const SOURCE_STRUCTURE: Self = Self(1 << 34);
    /// Returns where the binary has them in a frame built without
    /// optimization (`emit::source_returns`): only the bare epilogue is
    /// printed again at each return, a block that sets the return value or
    /// a void return's `nop` block is a `return`, a block with statements
    /// is never copied, and a branch nests the arm it falls through to.
    /// Archived profiles keep their old text. Applied last, over
    /// `SOURCE_STRUCTURE` (profile bit 42).
    pub const SOURCE_RETURNS: Self = Self(1 << 35);
    /// `switch` statements of unoptimized code (`switch`,
    /// docs/pseudocode-semantics.md "Switch statements"): a jump table whose
    /// dispatch reads its selector again from the memory the guard compared
    /// is a `switch` on that selector. Archived profiles keep their old
    /// text. Applied last, over `SOURCE_RETURNS` (profile bit 43).
    pub const UNOPTIMIZED_SWITCHES: Self = Self(1 << 36);
    /// Addition recovered from XOR and carry terms in the simplifier:
    /// `(x ^ y) + 2 * (x & y)` is `x + y` when the XOR and the AND read the
    /// same two values and every value has the addition's width, with the
    /// doubling written `<< 1`, `* 2` or as the AND added to itself. The
    /// XOR is the sum without carries and the doubled AND the carries.
    /// Archived profiles keep their old text. Applied last, over
    /// `UNOPTIMIZED_SWITCHES` (profile bit 44).
    pub const MBA_CARRY_ADD: Self = Self(1 << 37);
    /// A load is read once (`condense_loads`, issue #46): a load whose
    /// reader is written out to a temporary before a memory write keeps a
    /// variable of its own when the text would read it again at another
    /// reader. Archived profiles keep their old text. Applied last, over
    /// `MBA_CARRY_ADD` (profile bit 45).
    pub const LOADS_READ_ONCE: Self = Self(1 << 38);
    /// The explicit operand of an x86 one-operand multiply or divide (MUL,
    /// IMUL, DIV, IDIV) is printed as `src=`, the value it reads, and the
    /// registers the instruction reads implicitly by name (issue #15):
    /// `__x86_wide_multiply_bits64(rax=v1, src=rdx)`, where the text
    /// before named every register the instruction reads, so that `mul rdx`
    /// and `mul qword ptr [rdx]` printed alike. Archived profiles keep their
    /// old text. Applied last, over `LOADS_READ_ONCE` (profile bit 46).
    pub const EXPLICIT_OPERANDS: Self = Self(1 << 39);
    /// Starts that a direct call enters (`tailcall`, `arm32_calls`): an
    /// ARM32 function's jump to a start no table names, that a `BL` or
    /// `BLX` of the image enters in the function's own instruction set, is
    /// a tail call where it is in tail position, as a jump to a named start
    /// is. Archived profiles keep their old text. Applied last, over
    /// `EXPLICIT_OPERANDS` (profile bit 47).
    pub const CALLED_STARTS: Self = Self(1 << 40);
    /// Types through the spill slots of unoptimized code
    /// (`library_types`, `entry_spill_types`): a frame slot whose one store
    /// at entry holds the entry value of an argument register, and that
    /// nothing else may write, joins its reloads to that value, so the
    /// parameter takes the type a prototype gives a reload (`const char
    /// *rdi` for a reload passed to `fopen`); and the argument of a `%s`
    /// conversion of a printf-style call's constant format string is a
    /// `char *` where nothing documented types it. Archived profiles keep
    /// their old text. Applied last, over `CALLED_STARTS` (profile bit 48).
    pub const ENTRY_SPILL_TYPES: Self = Self(1 << 41);
    /// Expressions as source code writes them (`emit_text`): an `if`/`else`
    /// whose arms only set one join variable prints as one assignment from
    /// a conditional expression (`v = (c) ? a : b;`, `v = (c);` when the
    /// arms set 1 and 0), and the System V x86-64 variadic prologue's save
    /// of xmm0-xmm7 under its `al` test prints as one statement. Archived
    /// profiles keep their old text. Applied over `ENTRY_SPILL_TYPES`
    /// (profile bit 50), below `UNWIND_PARTS`.
    pub const SOURCE_EXPRESSIONS: Self = Self(1 << 43);
    /// Parts the unwind tables describe (`unwind_parts`): an x86-64 ELF
    /// function whose exception table names landing pads the text does not
    /// show, and a part of another function (a GCC or LLVM `.cold` part, an
    /// x64 PE chained unwind part) decompiled from its own start, are
    /// partial, with the reason and the observed unwind evidence in the
    /// text; landing pads print after the body as routines of their own,
    /// and an x86-64 ELF function that returns a `long double` in st(0) says
    /// so. Archived profiles keep their old text. Applied over
    /// `SOURCE_EXPRESSIONS` (profile bit 49, although its bit is below that
    /// layer's), below `CALL_BOUNDARIES`.
    pub const UNWIND_PARTS: Self = Self(1 << 42);
    /// What crosses a call (`stack_arguments`): a function a table the
    /// loader reads exports to other modules keeps its result, since
    /// callers outside the image may read it; an x86-64 call whose callee
    /// reads stack parameters shows the stores the caller made to its
    /// outgoing-argument area right before the call as those arguments;
    /// and an x86-64 function reads its incoming stack parameters under the
    /// names and the width its header declares. Archived profiles keep
    /// their old text. Applied over `UNWIND_PARTS` (profile bit 52), below
    /// `CURRENT_SIGNATURE_READS`.
    pub const CALL_BOUNDARIES: Self = Self(1 << 45);
    /// Callee signatures read as new plans analyze their own functions
    /// (`callee_reads`): the callee-types layer reads a callee from its
    /// graph under the sweep plan's own analyzer (`Current` for one-function
    /// commands), which is the graph the plan makes of it, so a swept callee
    /// answers the read from its own run. Archived
    /// profiles keep their old text. Applied over `CALL_BOUNDARIES` (profile
    /// bit 51, although its bit is below that layer's), below
    /// `FLOATS_AND_SAVES`.
    pub const CURRENT_SIGNATURE_READS: Self = Self(1 << 44);
    /// Floating-point values at calls and the saves a frame only keeps
    /// (`float_calls`): a System V AMD64 call shows the XMM arguments its
    /// callee's evidence (a prototype, or its own reads of XMM0-XMM7) says
    /// it takes where the caller set them before the call; a push whose
    /// slot nothing reads back, which only realigns the stack, prints no
    /// store; and a Microsoft x64 save of XMM6-XMM15 in the prologue is
    /// hidden like the saves of the integer preserved registers. Archived
    /// profiles keep their old text. Applied over `CURRENT_SIGNATURE_READS`
    /// (profile bit 55), below `SOURCE_CONDITIONS`.
    pub const FLOATS_AND_SAVES: Self = Self(1 << 48);
    /// Tests as source code writes them (`structure_loops::entry_tests`,
    /// `emit_text`): a `do`/`while` loop of an optimized frame whose test
    /// holds where the loop is entered (a counted loop from a constant
    /// start) prints as the `while` it runs as, and an `if` nested in the
    /// arm of another whose statement before its test only computes a value
    /// that test reads joins the outer test by `&&` or `||`. Archived
    /// profiles keep their old text. Applied over `FLOATS_AND_SAVES`
    /// (profile bit 54, although its bit is below that layer's), below
    /// `SAME_CALLEE_ANSWERS`.
    pub const SOURCE_CONDITIONS: Self = Self(1 << 47);
    /// The callee answers of one-function commands in recorded runs
    /// (`decomp_store::Recording`): a sweep's run is told what a
    /// one-function command is told of its callees, so the two make the
    /// same text of a function: the documented `void` result of a Mach-O
    /// `objc_release` stub (`CalleeSource::returns_void`), the string or
    /// data object a call argument points at (`CalleeSource::string_at`,
    /// `CalleeSource::data_name`), a result callers ignore where one hands
    /// it on (`CalleeSource::unread_result_handed_on`) and an ARM32 image's
    /// hard-float AAPCS32 (`CalleeSource::arm32_vfp_arguments`), which a
    /// recorded run was never told. Archived profiles keep their old text.
    /// Applied over `SOURCE_CONDITIONS` (profile bit 56).
    pub const SAME_CALLEE_ANSWERS: Self = Self(1 << 49);
    /// ARM32 ELF tail jumps can use an entry from reachable discovery or
    /// from the link spill of a separate frame. Profile bit 57.
    pub const ARM32_TAIL_ENTRIES: Self = Self(1 << 50);
    /// Print a final shared bare ARM32 void return once (profile bit 58).
    pub const ARM_SHARED_VOID_EXIT: Self = Self(1 << 51);
    /// Fold complementary integer predicated writes in ARM32 ELF. Profile bit 61.
    pub const ARM_PREDICATED_SELECTS: Self = Self(1 << 54);
    /// Resolve an ARM32 ELF integer subtraction proven zero by an equality
    /// comparison of its own operand with its own constant. Profile bit 62.
    pub const ARM_SUBTRACT_ZERO_SELECTS: Self = Self(1 << 65);
    /// The 16-bit x86 LEAVE operand. Profile bit 53.
    pub const LEAVEW: Self = Self(1 << 46);
    /// A Linux system call the graph ends as a call that does not return
    /// (`analysis::LINUX_EXIT_WARNING_PREFIX`: `exit`, `exit_group`,
    /// `rt_sigreturn` in ELF AArch64) is lifted as `linux_<name>` and ends
    /// its block without a continuation. Profile bit 59, applied over the
    /// ARM32 subtract-to-zero layer although its bit is lower.
    pub const LINUX_EXIT: Self = Self(1 << 64);
    /// Lift the arm64e.x1 instructions of `crate::aarch64_ext` (FEAT_CSSC,
    /// FEAT_CPA, FEAT_CMPBR) and the FEAT_PAuth_LR register, no-branch and
    /// X17 forms. Profile bit 63.
    pub const ARM64E_X1: Self = Self(1 << 57);
    /// A Darwin `exit` system call the graph ends as a call that does not
    /// return (`analysis::DARWIN_EXIT_WARNING_PREFIX`) is lifted as
    /// `darwin_exit` and ends its block without a continuation. Profile
    /// bit 64.
    pub const DARWIN_EXIT: Self = Self(1 << 58);
    /// A TCHANGEF or TCHANGEB record the graph continues after
    /// (`ir::graph_has_tindex_changes`) is lifted as a read and a write of
    /// TIndex (`aarch64_system_ir::tindex_change`), not left opaque.
    /// Profile bit 65.
    pub const TINDEX_CHANGES: Self = Self(1 << 59);
    /// An A64 scalar floating-point operation demands only the operand
    /// slices of its source registers, and of the register its result
    /// merges into only the bits above its width that the result's readers
    /// demand (`condense_demand`). Selected only by a Mach-O arm64 graph
    /// with such an instruction (`ir::graph_has_aarch64_scalar_floats`).
    /// Profile bit 66.
    pub const FLOAT_SLICES: Self = Self(1 << 60);
    /// A read of X1 by a caller past the conditional branches after its
    /// `bl` (`pair_results::SecondResult::ReadPastBranch`) is evidence of a
    /// two-register result where every return of the function holds an X1
    /// it wrote (`pair_results::every_return_written`). Selected only by a
    /// Mach-O arm64 graph that may write X1 (`ir::graph_may_write_aarch64_x1`).
    /// Profile bit 67.
    pub const X1_PAST_BRANCHES: Self = Self(1 << 61);
    /// A Mach-O arm64 call through a pointer slot whose chained fixup
    /// rebases it to the image's own code (the graph's `slot call:`
    /// evidence, `analysis::slot_targets`) is a direct call of that code,
    /// with that callee's summary. Selected only by a graph with such a
    /// call (`slot_calls_of`). Profile bit 68.
    pub const SLOT_CALLS: Self = Self(1 << 62);
    /// A64 gaps of Mach-O arm64 code: FCCMP and FCCMPE are lifted
    /// (`ir::graph_has_aarch64_conditional_compares`), and the AArch64
    /// caller index reads FEAT_CPA's `addpt`, `subpt`, `maddpt` and
    /// `msubpt` (`pair_results::SecondResult::ReadThroughExtension`).
    /// Selected by a graph with an FCCMP or FCCMPE, or one that may write
    /// X1. Profile bit 69.
    pub const A64_GAPS: Self = Self(1 << 63);
    /// Indirect tail jumps of Mach-O arm64 code through loaded pointers
    /// (`structure_tail::IndexWalk`): a target is no table entry for a
    /// call's result, an object's method slot or a join no loop steps,
    /// and the stack pointer may reach the jump through a join of paths at
    /// one offset. Selected by a graph with an indirect branch that has no
    /// table (`ir::graph_has_aarch64_open_jumps`). Profile bit 70; the
    /// pass bit is one the former table-dispatch layers left unused.
    pub const TAIL_POINTERS: Self = Self(1 << 52);
    /// Cleanup landing pads of Mach-O arm64 code rendered as routines after
    /// the body (`pe_catch::pad_sections`), entered with the registers the
    /// Itanium C++ ABI and libunwind define there. Selected by a graph whose
    /// LSDA names cleanup pads (`pe_catch::has_landing_pads`). Profile bit
    /// 71.
    pub const LANDING_PADS: Self = Self(1 << 53);
    /// AArch64 callers' later calls and overwrites as evidence about X1 at
    /// a return (`pair_results::SecondResult::CallReaches` and
    /// `SecondResult::Overwritten`). Selected by an AArch64 graph that may
    /// write X1 (`ir::graph_may_write_aarch64_x1`). Profile bit 72.
    pub const CALL_READS: Self = Self(1 << 55);
    /// A guarded AArch64 jump table whose dispatch also clamps its row
    /// (`cmp x16, #N; csel x16, x16, xzr, ls` after the guard) is shown as
    /// a switch, the clamp evaluated for each value the guard admits
    /// (`switch::recover_with`). Selected by an AArch64 graph with a jump
    /// table that has a default destination. Profile bit 73.
    pub const GUARDED_CLAMPS: Self = Self(1 << 56);
    /// Mach-O AArch64 SIMD scalar and vector SCVTF, UCVTF, FCVTZS and
    /// FCVTZU (vector, integer) and FABD lift exactly
    /// (`aarch64_ir::lift_simd_conversion`). Selected by a graph with such
    /// an instruction. Profile bit 74.
    pub const SIMD_CONVERSIONS: Self = Self(1 << 66);
    /// Bit 75. Exclude incoming x86-64 argument slots covered by the
    /// interior of a wide store from direct and forwarded callee reads.
    pub const STACK_STORE_COVERAGE: Self = Self(1 << 67);
    /// Bit 76. Use stack argument widths and the revised ELF unwind
    /// evidence for x86-64 calls and their exception paths.
    pub const X64_CALL_EVIDENCE: Self = Self(1 << 68);
    /// Keep the value of a named code address independent of its display name.
    pub const CODE_ADDRESSES: Self = Self(1 << 69);
    /// A typed reload and its stores use the same frame slot.
    pub const FRAME_POINTER_LOADS: Self = Self(1 << 70);
    /// Emit width-correct AArch64 division with ordered operands.
    pub const EXACT_DIVISION: Self = Self(1 << 71);
    /// Bit 80. Name x86-64 frame locals by established RBP displacement.
    pub const FRAME_TYPES: Self = Self(1 << 72);
    /// Bit 81. Infer x86-64 pointer parameters through frame spills.
    pub const SPILL_POINTERS: Self = Self(1 << 73);
    /// Print the operands of an AArch64 floating-point comparison in the
    /// instruction's order, at its precision, with a zero operand shown.
    pub const FLOAT_COMPARE_OPERANDS: Self = Self(1 << 74);
    /// Treat an AArch64 vector lane load as the memory read it is when folding expressions and hiding overwritten stores.
    pub const LANE_LOADS: Self = Self(1 << 75);
    /// Print the operands of an ARM effect whose roles the registers read do not show by role, in the instruction's order.
    pub const OPERAND_ROLES: Self = Self(1 << 76);
    /// Lift a Thumb coprocessor transfer as the coprocessor effect it is, and no coprocessor or Advanced SIMD word as a shifted-register operation.
    pub const THUMB_COPROCESSORS: Self = Self(1 << 77);
    /// Take an ARM32 supervisor call to read R4 to R7 and R12 as well as R0 to R3: the registers a Linux, Darwin or RTOS handler takes its number and arguments from.
    pub const SVC_REGISTERS: Self = Self(1 << 78);
    /// Show an AArch64 or ARM32 return whose target provably is not the caller's link as the indirect jump it is, with partial status.
    pub const RETURN_TARGETS: Self = Self(1 << 79);
    /// Bit 90. A frame address plus an index may reach any byte of the frame.
    pub const FRAME_INDEX_ALIASES: Self = Self(1 << 82);
    /// Bit 91. A result register that reaches a later call may be its argument.
    pub const FLOAT_RESULT_CALLS: Self = Self(1 << 83);
    /// Bit 92. RDX that reaches a later call may be its third argument.
    pub const PAIR_RESULT_CALLS: Self = Self(1 << 84);
    /// Bit 100. Judge every tail jump of a function against the function as built.
    pub const REPEATED_TAIL_JUMPS: Self = Self(1 << 92);
    /// Bit 101. Judge an indirect tail jump against the function as built, after a direct one was converted.
    pub const MIXED_TAIL_JUMPS: Self = Self(1 << 93);
    /// Bit 102. A floating-point argument register a tail call passes on as received is no value of the function's.
    pub const FORWARDED_FLOATS: Self = Self(1 << 94);
    /// Bit 110. Who owns an x86-64 ELF unwind part: a jump to the first
    /// instruction of another unwind row is a tail call and names no
    /// owner, the one function whose direct jumps enter the part does, and
    /// the lazy-binding header of a procedure linkage table is a part of
    /// no function.
    pub const UNWIND_OWNERS: Self = Self(1 << 102);
    /// Bit 120. Infer the element type of a byte cursor advanced in a frame slot.
    pub const FRAME_CURSORS: Self = Self(1 << 112);
    /// Bit 121. Use fixed prototype parameters as evidence of an integer's width.
    pub const PROTOTYPE_WIDTHS: Self = Self(1 << 113);
    /// Bit 122. ARM32 pointers read as consecutive unsigned bytes.
    pub const BYTE_RUNS: Self = Self(1 << 114);
    /// Bit 114. The incoming stack arguments of PE i386 and ARM32
    /// functions: each is declared at the width its uses take and read
    /// and written under its name.
    pub const ARGUMENT_SLOTS: Self = Self(1 << 106);
    /// Bit 115. A frame object whose address known prototypes take as one
    /// structure is declared with that type.
    pub const NAMED_OBJECTS: Self = Self(1 << 107);
    /// Bit 123. Pointer argument evidence across x86-64 calls.
    pub const CALL_POINTERS: Self = Self(1 << 115);
    /// Bit 124. The width an x86-64 callee reads of a register it is
    /// handed unchanged bounds the parameter that arrived in it.
    pub const CALL_WIDTHS: Self = Self(1 << 116);
    /// Bit 125. x86-64 stack buffers and reused slots named in the frame
    /// locals' own convention.
    pub const FRAME_LOCAL_NAMES: Self = Self(1 << 117);
    /// Bit 126. The memory operand of an x86-64 divide, one-operand
    /// multiply or SSE scalar operation at a frame offset reads the named
    /// frame slot there.
    pub const FRAME_EFFECT_OPERANDS: Self = Self(1 << 118);
    /// Bit 127. The width of an x86-64 argument register's entry spill
    /// bounds its type when every other whole read is a stale register
    /// that a call with an inferred argument list was given.
    pub const SPILL_WIDTHS: Self = Self(1 << 119);
    /// Bit 111. Prototype pointer types of the values a frame slot holds,
    /// for the slot, its loads and the parameter spilled to it alike, and
    /// through byte steps of a `char *`.
    pub const SLOT_TYPES: Self = Self(1 << 120);
    /// Bit 112. `uint8_t *` for a slot or parameter every access through
    /// which reads or writes one byte.
    pub const BYTE_ACCESS: Self = Self(1 << 121);
    /// Bit 116. What the functions an ARM32 parameter is handed to do with
    /// it types the parameter, as bits 123 and 124 do on x86-64.
    pub const ARM32_CALL_ARGUMENTS: Self = Self(1 << 122);
    /// Bit 117. The same of AArch64 parameters.
    pub const AARCH64_CALL_ARGUMENTS: Self = Self(1 << 123);
    /// Bit 118. Scalar XMM arguments and arithmetic in an x86-64 leaf.
    pub const SCALAR_FLOATS: Self = Self(1 << 124);
    /// Bit 119. Exclude self-zeroed PE x64 registers from closed callee reads.
    pub const PE_ZEROED_ARGUMENTS: Self = Self(1 << 125);
    /// Semantic bit 113. An argument that holds a byte-string pointer.
    pub const STRING_SLOTS: Self = Self(1 << 126);
    /// Bit 103. Agreed arguments of an ELF export jumping to the PLT.
    pub const PLT_ARGUMENTS: Self = Self(1 << 127);
    /// Bit 104. Incoming words read from the entry stack of an ELF i386 leaf.
    pub const ELF_I386_STACK_WORDS: Self = Self(1 << 96);
    /// Bit 105. Propagate uncertain parameter order to SSA provenance and
    /// retain literal answers on selected ELF, PE and Mach-O profiles.
    pub const SSA_PROVENANCE: Self = Self(1 << 97);
    /// Bit 106. Declare each inferred ELF x86-64 scalar frame slot on its own line.
    pub const INDIVIDUAL_FRAME_DECLARATIONS: Self = Self(1 << 98);
    /// AArch64 allocation-tag reads in a Mach-O graph, semantic bit 109.
    pub const AARCH64_LDG: Self = Self(1 << 101);
    /// Bit 107. A callee's own signature keeps a parameter or result typed
    /// as a pointer to a built-in structure layout (`struct timespec *`),
    /// so the callers of an ELF x86-64 wrapper receive it as they receive
    /// an opaque `FILE *` (`library_types::SharedType`).
    pub const WRAPPER_STRUCT_POINTERS: Self = Self(1 << 99);
    /// Bit 108. Type an ELF x86-64 register parameter as a pointer to the
    /// structure its uses or all of its callers agree on.
    pub const CALLER_STRUCTS: Self = Self(1 << 100);
    /// Bit 93. Name the counters of ELF x86-64 counting loops `i`, `j`, `k`.
    pub const LOOP_COUNTER_NAMES: Self = Self(1 << 103);
    /// Bit 94. Pointer types an ELF x86-64 value takes from a comparison
    /// with a typed pointer and from the `%s` conversions of a format
    /// string handed to a call no prototype types (PassSet bit 104).
    pub const POINTER_EVIDENCE: Self = Self(1 << 104);
    /// Bit 95. Type an ARM32 Thumb parameter as the byte or halfword every
    /// direct caller of an executable's function extends to a word.
    pub const ARM32_CALLER_WIDTHS: Self = Self(1 << 105);
    /// Bit 96. Type an ELF x86-64 register parameter as the pointer the
    /// prototypes it is handed on to take it as, through any number of local
    /// functions, or as every possible caller hands it.
    pub const FORWARDED_POINTERS: Self = Self(1 << 108);
    /// Bit 97. Lift the frame words of the ARM Procedure Call Standard in
    /// A32 code (a `PUSH` with the PC, the frame return `LDM sp, {..., fp,
    /// sp, pc}` and its `LDMDB fp` form, the frame restore before a tail
    /// call) and the profiling call of `-pg` (`arm32_apcs_ir`). Selected by
    /// an ARM32 ELF graph with such a word or call.
    pub const ARM32_APCS_FRAMES: Self = Self(1 << 109);
    /// Bit 98. Print the Itanium C++ names the name-only decoder leaves
    /// mangled (templates, operators, substitutions, ABI tags, special
    /// names) as identifiers of their decoded qualified names (PassSet bit
    /// 110).
    pub const ITANIUM_NAMES: Self = Self(1 << 110);
    /// Bit 99. Every return of a function declared with a result states
    /// what the integer return register holds: the parameter it still
    /// holds, the entry register, or the unknown (`explicit_returns`).
    /// Selected, over bit 105, by a graph with two return instructions.
    pub const EXPLICIT_RETURNS: Self = Self(1 << 111);

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A semantic profile id.
///
/// Ids were `u32` until every bit from 0x200000 to 0x80000000 became a lazy
/// twin offset (the propagated-types layer took the last one). The id is
/// now a `u64` whose low 32 bits mean exactly what they meant before, so
/// every id ever written is the same number with the same profile. Each
/// persisted form of an id is a decimal number, never a fixed-width field:
/// the decompilation manifest's `semantic_profile` (JSON), the sweep
/// profile key's `semantic_profile` (JSON, and the `serde_json` bytes its
/// sweep id digests), the semantic cache file name (`{id}`) and the stale
/// artifact message. `serde_json` writes a `u64` and a `u32` of the same
/// value as the same digits, so manifests, sweep ids, cache names and pins
/// written before the change load and replay byte for byte. Later layers
/// take bits 32 and up (`NEXT_LAYER_OFFSETS`), one per layer, the same
/// way as the lazy offsets below them: 32 more layers before the next
/// change of scheme. This was chosen over freezing `u32` ids and moving new
/// profiles to a layer list or version number because it keeps one lookup
/// (`profile`), one twin rule and one persisted form for every profile.
///
/// Bit 63 (arm64e.x1) was the last bit of the `u64` id, so the id is now a
/// `u128` whose low 64 bits mean exactly what they meant before; layers
/// after it take bits 64 and up (`NEXT_LAYER_OFFSETS`). An id below 2^64
/// is written exactly as before, as a JSON number, so every manifest,
/// sweep key, sweep id, cache name and pin keeps its bytes. A wider id is
/// written as a JSON string of its decimal digits ([`id_serde`]): a
/// `serde_json::Value`, which every MCP reply passes through, holds no
/// number above `u64::MAX`, and neither does a JavaScript number. A build
/// that reads ids as `u64` refuses such a string ("invalid type: string")
/// instead of reading part of the id, and a wide id never names a cache
/// file, sweep or pin an older build computes for itself.
pub type ProfileId = u128;

/// The serde form of a persisted or reported [`ProfileId`]: a JSON number
/// below 2^64, as a `u64` was written, and above it a string of decimal
/// digits. Reading accepts exactly these two forms, so each id has one
/// form and a digest over it one value: a narrow id written as a string,
/// a wide id written as a number, a sign, a leading zero or anything that
/// is not an integer is refused.
pub mod id_serde {
    use super::ProfileId;
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &ProfileId, serializer: S) -> Result<S::Ok, S::Error> {
        match u64::try_from(*id) {
            Ok(narrow) => serializer.serialize_u64(narrow),
            Err(_) => serializer.collect_str(id),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ProfileId, D::Error> {
        deserializer.deserialize_any(IdVisitor)
    }

    /// `id` as its serde form, for a key whose bytes are digested.
    pub struct Json(pub ProfileId);

    impl serde::Serialize for Json {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serialize(&self.0, serializer)
        }
    }

    struct IdVisitor;

    impl<'de> Visitor<'de> for IdVisitor {
        type Value = ProfileId;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str(
                "a semantic profile id: a number below 2^64 or a string of the decimal \
                 digits of a larger one",
            )
        }

        fn visit_u64<E: de::Error>(self, id: u64) -> Result<ProfileId, E> {
            Ok(ProfileId::from(id))
        }

        fn visit_i64<E: de::Error>(self, id: i64) -> Result<ProfileId, E> {
            u64::try_from(id)
                .map(ProfileId::from)
                .map_err(|_| E::invalid_value(de::Unexpected::Signed(id), &self))
        }

        fn visit_str<E: de::Error>(self, digits: &str) -> Result<ProfileId, E> {
            let canonical = !digits.is_empty()
                && !digits.starts_with('0')
                && digits.bytes().all(|byte| byte.is_ascii_digit());
            match digits.parse::<ProfileId>() {
                Ok(id) if canonical && id > ProfileId::from(u64::MAX) => Ok(id),
                _ => Err(E::invalid_value(de::Unexpected::Str(digits), &self)),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticProfile {
    pub id: ProfileId,
    pub ir_schema: u32,
    pub ssa_schema: u32,
    pub decompilation_schema: u32,
    pub passes: PassSet,
    /// Digest of the embedded prototype database, once a profile uses one.
    pub proto_db: Option<[u8; 32]>,
}

impl SemanticProfile {
    /// Whether this profile runs exactly the legacy lift, SSA and render calls.
    pub const fn is_legacy(&self) -> bool {
        self.passes.contains(PassSet::LEGACY)
    }

    pub const fn has_call_site_evidence(&self) -> bool {
        self.decompilation_schema == CALL_SITE_DECOMPILATION_SCHEMA_VERSION
    }

    /// Whether this profile reports a floating-point return value or call
    /// argument that its pseudocode does not show (`xmm_results`): rows 72
    /// to 75 and 81, and row 83, for the conventions each selects.
    pub const fn reports_unrendered_xmm_results(&self) -> bool {
        matches!(
            base_profile_id(self.id),
            X86_PACKED_CONVERT_PROFILE
                | PE_CATCH_CONTINUATION_PROFILE
                | X86_FLOAT_VALUES_PROFILE
                | X86_CARRIED_LOAD_PROFILE
                | X86_GUARD_DISPATCH_PROFILE
                | PE_RESOURCE_CALLS_PROFILE
                | SYSTEM_FLOAT_VALUES_PROFILE
        )
    }

    /// Whether this profile shows the floating-point values a Microsoft
    /// x64 function passes in XMM0 to XMM3 and returns in XMM0, and reports
    /// only those its text still leaves out: rows 74 and 75 and their twins
    /// (row 75 is layered over row 74).
    pub const fn renders_xmm_values(&self) -> bool {
        matches!(
            base_profile_id(self.id),
            X86_FLOAT_VALUES_PROFILE
                | X86_CARRIED_LOAD_PROFILE
                | X86_GUARD_DISPATCH_PROFILE
                | PE_RESOURCE_CALLS_PROFILE
        )
    }

    /// Whether this profile shows the floating-point value a function of
    /// the System V AMD64 or AAPCS64 convention leaves in its return
    /// register (`xmm_results`): row 83, and the Microsoft x64 rows, which
    /// also show arguments.
    pub const fn renders_float_returns(&self) -> bool {
        self.renders_xmm_values() || base_profile_id(self.id) == SYSTEM_FLOAT_VALUES_PROFILE
    }

    /// Whether this profile lists a floating-point parameter, read from an
    /// argument register the body does not also read as the integer
    /// register of its position.
    pub const fn renders_float_parameters(&self) -> bool {
        self.renders_float_returns()
    }

    /// Whether the library-types layer may type a pointer the text steps
    /// by a constant, with the emitter printing the step in the pointer's
    /// elements (or through `char*`) because C scales it: row 83 and the
    /// rows after it. An earlier row leaves such a pointer an integer, so
    /// an artifact stored under it keeps its text.
    pub const fn scales_typed_pointer_steps(&self) -> bool {
        base_profile_id(self.id) >= SYSTEM_FLOAT_VALUES_PROFILE
    }

    /// Whether this profile shows a direct call of a PE32 i386 import thunk
    /// under the import's name and prototype (`pe32_thunks`): rows 84, 86,
    /// 87, 88, 89, 90, 91 and 92 and their twins, which only PE32 i386
    /// graphs select.
    pub const fn names_pe32_import_thunks(&self) -> bool {
        matches!(
            base_profile_id(self.id),
            PE_I386_IMPORT_THUNKS_PROFILE
                | I386_SSE_SCALAR_PROFILE
                | I386_X87_PROFILE
                | I386_SSE_PACKED_PROFILE
                | I386_WIDE_STRING_PROFILE
                | I386_PACKED_REMAINDER_PROFILE
                | I386_INTEGER_REMAINDER_PROFILE
                | I386_EXTENSION_REMAINDER_PROFILE
        )
    }

    /// Whether this profile names the frame slots of an ARM32 function by
    /// their offset from the stack pointer at entry (`arm_r13`), as the
    /// frame of an x86 or AArch64 function is named: row 85 and its twins,
    /// which only ARM32 graphs select.
    pub const fn names_arm32_frame(&self) -> bool {
        base_profile_id(self.id) == ARM32_INDIRECT_PROFILE
    }

    /// Whether this profile renders the continuations of a PE32+ x86-64
    /// function that only an exception reaches (a catch continuation, an
    /// `__except` body) as routines after the ordinary body (`pe_catch`):
    /// rows 73 to 75 and their twins (74 is layered over 73, 75 over 74).
    pub const fn renders_pe_catch_continuations(&self) -> bool {
        matches!(
            base_profile_id(self.id),
            PE_CATCH_CONTINUATION_PROFILE
                | X86_FLOAT_VALUES_PROFILE
                | X86_CARRIED_LOAD_PROFILE
                | X86_GUARD_DISPATCH_PROFILE
                | PE_RESOURCE_CALLS_PROFILE
        )
    }

    /// Whether this profile shows the return register a call finds set for
    /// it alone (`rax=` at a control-flow guard dispatch) however long the
    /// history of the memory its loads read (`calls::carry_return_registers`):
    /// row 75 and its twins, which only PE32+ x86-64 graphs select.
    pub const fn carries_registers_through_loads(&self) -> bool {
        matches!(
            base_profile_id(self.id),
            X86_CARRIED_LOAD_PROFILE | X86_GUARD_DISPATCH_PROFILE | PE_RESOURCE_CALLS_PROFILE
        )
    }

    /// Whether this profile shows a Control Flow Guard dispatch whose
    /// target no table names as a call through that target, recognises a
    /// dispatch the load configuration does not name by its `jmp rax`
    /// routine, and shows `_guard_check_icall` with its one argument
    /// (`calls::describe`): row 81 and its twins, which only PE32+ x86-64
    /// graphs select. Such a dispatch is then not also shown with its
    /// carried `rax=` (row 75's rendering).
    pub const fn dispatches_guard_targets(&self) -> bool {
        matches!(
            base_profile_id(self.id),
            X86_GUARD_DISPATCH_PROFILE | PE_RESOURCE_CALLS_PROFILE
        )
    }

    /// Whether this profile names the image resource a resource-loading
    /// call with constant arguments loads, in a comment on the call's line
    /// (`resource_calls`): row 82 and its twins.
    pub const fn annotates_pe_resource_calls(&self) -> bool {
        base_profile_id(self.id) == PE_RESOURCE_CALLS_PROFILE
    }

    /// Whether this profile runs the readability layer.
    pub const fn is_readable(&self) -> bool {
        self.passes.contains(PassSet::READABLE)
    }

    pub const fn has_explicit_call_arguments(&self) -> bool {
        self.passes.contains(PassSet::EXPLICIT_CALL_ARGUMENTS)
    }

    pub const fn has_aarch64_signed_add(&self) -> bool {
        self.passes.contains(PassSet::AARCH64_SIGNED_ADD)
    }

    pub const fn has_precise_noreturn(&self) -> bool {
        self.passes.contains(PassSet::PRECISE_NORETURN)
    }

    pub const fn has_objc_arc_contracts(&self) -> bool {
        self.passes.contains(PassSet::OBJC_ARC_CONTRACTS)
    }

    pub const fn has_terminal_noreturn_abi(&self) -> bool {
        self.passes.contains(PassSet::TERMINAL_NORETURN_ABI)
    }

    pub const fn has_qualified_abi_header(&self) -> bool {
        self.passes.contains(PassSet::QUALIFIED_ABI_HEADER)
    }

    /// Whether Objective-C message sends are annotated: the Objective-C
    /// message twin (offset 0x200000) of a native row.
    pub const fn renders_objc_messages(&self) -> bool {
        self.passes.contains(PassSet::OBJC_MESSAGES)
    }

    /// Whether constant addresses print as the strings and data names they
    /// point at: the constant-literal twin (offset 0x400000) of a native row.
    pub const fn renders_constant_literals(&self) -> bool {
        self.passes.contains(PassSet::CONSTANT_LITERALS)
    }

    /// Whether this profile prints library types (`library_types`): the
    /// library-types twins (offset 0x800000).
    pub const fn has_library_types(&self) -> bool {
        self.passes.contains(PassSet::LIBRARY_TYPES)
    }

    /// Whether this profile prints the readable-text layer
    /// (`readable_text`): the readable-text twins (offset 0x1000000).
    pub const fn has_readable_text(&self) -> bool {
        self.passes.contains(PassSet::READABLE_TEXT)
    }

    /// Whether this profile prints types inferred from use
    /// (`inferred_types`): the inferred-types twins (offset 0x2000000).
    pub const fn has_inferred_types(&self) -> bool {
        self.passes.contains(PassSet::INFERRED_TYPES)
    }

    /// Whether this profile prints the readable-structure layer
    /// (`readable_structure`): the readable-structure twins (offset
    /// 0x4000000).
    pub const fn has_readable_structure(&self) -> bool {
        self.passes.contains(PassSet::READABLE_STRUCTURE)
    }

    /// Whether this profile prints the readable-declarations layer
    /// (`readable_declarations`): the readable-declarations twins (offset
    /// 0x8000000).
    pub const fn has_readable_declarations(&self) -> bool {
        self.passes.contains(PassSet::READABLE_DECLARATIONS)
    }

    /// Whether this profile prints the named-types layer: the named-types
    /// twins (offset 0x10000000).
    pub const fn has_named_types(&self) -> bool {
        self.passes.contains(PassSet::NAMED_TYPES)
    }

    /// Whether this profile prints the exact-casts layer: the exact-casts
    /// twins (offset 0x20000000).
    pub const fn has_exact_casts(&self) -> bool {
        self.passes.contains(PassSet::EXACT_CASTS)
    }

    /// Whether this profile prints the struct-types layer: the
    /// struct-types twins (offset 0x40000000).
    pub const fn has_struct_types(&self) -> bool {
        self.passes.contains(PassSet::STRUCT_TYPES)
    }

    /// Whether this profile prints the propagated-types layer: the
    /// propagated-types twins (offset 0x80000000).
    pub const fn has_propagated_types(&self) -> bool {
        self.passes.contains(PassSet::PROPAGATED_TYPES)
    }

    /// Whether this profile prints the callee-types layer: the
    /// callee-types twins (offset `1 << 32`, the first layer above the
    /// former `u32` id).
    pub const fn has_callee_types(&self) -> bool {
        self.passes.contains(PassSet::CALLEE_TYPES)
    }

    /// Whether this profile prints the array-types layer: the array-types
    /// twins (offset `1 << 33`).
    pub const fn has_array_types(&self) -> bool {
        self.passes.contains(PassSet::ARRAY_TYPES)
    }

    /// Whether this profile prints the cast-types layer: the cast-types
    /// twins (offset `1 << 34`).
    pub const fn has_cast_types(&self) -> bool {
        self.passes.contains(PassSet::CAST_TYPES)
    }

    /// Whether this profile prints the names layer: the names twins
    /// (offset `1 << 35`).
    pub const fn has_names(&self) -> bool {
        self.passes.contains(PassSet::NAMES)
    }

    /// Whether this profile prints the return-types layer: the
    /// return-types twins (offset `1 << 36`).
    pub const fn has_return_types(&self) -> bool {
        self.passes.contains(PassSet::RETURN_TYPES)
    }

    /// Whether this profile prints the use-types layer: the use-types
    /// twins (offset `1 << 37`).
    pub const fn has_use_types(&self) -> bool {
        self.passes.contains(PassSet::USE_TYPES)
    }

    /// Whether this profile recovers additions from mixed
    /// Boolean-arithmetic: the twins at offset `1 << 38`.
    pub const fn has_mba_add(&self) -> bool {
        self.passes.contains(PassSet::MBA_ADD)
    }

    /// Whether this profile shows a value left in the second integer
    /// return register as the second half of a pair result: the twins at
    /// offset `1 << 39`.
    pub const fn has_pair_results(&self) -> bool {
        self.passes.contains(PassSet::PAIR_RESULTS)
    }

    /// Whether this profile prints valid C where the meaning is known: the
    /// twins at offset `1 << 40`.
    pub const fn has_valid_c(&self) -> bool {
        self.passes.contains(PassSet::VALID_C)
    }

    /// Whether this profile lays control flow out as source code writes it:
    /// the twins at offset `1 << 41`.
    pub const fn has_source_structure(&self) -> bool {
        self.passes.contains(PassSet::SOURCE_STRUCTURE)
    }

    /// Whether this profile prints returns where an unoptimized frame has
    /// them: the twins at offset `1 << 42`.
    pub const fn has_source_returns(&self) -> bool {
        self.passes.contains(PassSet::SOURCE_RETURNS)
    }

    /// Whether this profile prints the switches of unoptimized code: the
    /// twins at offset `1 << 43`.
    pub const fn has_unoptimized_switches(&self) -> bool {
        self.passes.contains(PassSet::UNOPTIMIZED_SWITCHES)
    }

    /// Whether this profile recovers additions from XOR and carry terms:
    /// the twins at offset `1 << 44`.
    pub const fn has_mba_carry_add(&self) -> bool {
        self.passes.contains(PassSet::MBA_CARRY_ADD)
    }

    /// Whether this profile reads a load once where a reader is written
    /// out to a temporary: the twins at offset `1 << 45`.
    pub const fn has_loads_read_once(&self) -> bool {
        self.passes.contains(PassSet::LOADS_READ_ONCE)
    }

    /// Whether this profile prints the explicit operand of an x86 wide
    /// multiply or divide as `src=`: the twins at offset `1 << 46`.
    pub const fn has_explicit_operands(&self) -> bool {
        self.passes.contains(PassSet::EXPLICIT_OPERANDS)
    }

    /// Whether an ARM32 function of this profile leaves a jump for a start
    /// a direct call of the image enters: the twins at offset `1 << 47`.
    pub const fn has_called_starts(&self) -> bool {
        self.passes.contains(PassSet::CALLED_STARTS)
    }

    /// Whether this profile types parameters through their spill slots and
    /// `%s` arguments through format strings: the twins at offset
    /// `1 << 48`.
    pub const fn has_entry_spill_types(&self) -> bool {
        self.passes.contains(PassSet::ENTRY_SPILL_TYPES)
    }

    /// Whether this profile prints expressions as source code writes them
    /// (a conditional expression for an `if`/`else` that only sets one
    /// variable): the twins at offset `1 << 50`.
    pub const fn has_source_expressions(&self) -> bool {
        self.passes.contains(PassSet::SOURCE_EXPRESSIONS)
    }

    /// Whether this profile reports the landing pads and unwind parts the
    /// text does not show: the twins at offset `1 << 49`.
    pub const fn has_unwind_parts(&self) -> bool {
        self.passes.contains(PassSet::UNWIND_PARTS)
    }

    /// Whether this profile keeps an exported function's result, takes the
    /// stack arguments a callee reads and names incoming stack parameters:
    /// the twins at offset `1 << 52`.
    pub const fn has_call_boundaries(&self) -> bool {
        self.passes.contains(PassSet::CALL_BOUNDARIES)
    }

    /// Whether the callee-types layer of this profile reads callee
    /// signatures from the graphs of the analyzer the read runs under (a
    /// sweep plan's own, `Current` for one-function commands; see
    /// `callee_reads::signature_analysis_profile`): the twins at offset
    /// `1 << 51`.
    pub const fn has_current_signature_reads(&self) -> bool {
        self.passes.contains(PassSet::CURRENT_SIGNATURE_READS)
    }

    /// Whether this profile shows System V floating-point call arguments,
    /// hides alignment pushes and hides Microsoft x64 XMM6-XMM15 saves:
    /// the twins at offset `1 << 55`.
    pub const fn has_floats_and_saves(&self) -> bool {
        self.passes.contains(PassSet::FLOATS_AND_SAVES)
    }

    /// Whether this profile prints tests as source code writes them (a
    /// `while` for a rotated loop whose test holds on entry, `&&` and `||`
    /// over a value computed for the inner test): the twins at offset
    /// `1 << 54`.
    pub const fn has_source_conditions(&self) -> bool {
        self.passes.contains(PassSet::SOURCE_CONDITIONS)
    }

    /// Whether a recorded run of this profile is told what a one-function
    /// command is told of its callees (`objc_release`'s documented `void`
    /// result, the strings and data objects call arguments point at, results
    /// handed on to callers that ignore them, the hard-float AAPCS32): the
    /// twins at offset `1 << 56`.
    pub const fn has_same_callee_answers(&self) -> bool {
        self.passes.contains(PassSet::SAME_CALLEE_ANSWERS)
    }

    pub const fn has_arm32_tail_entries(&self) -> bool {
        self.passes.contains(PassSet::ARM32_TAIL_ENTRIES)
    }

    pub const fn has_arm_shared_void_exit(&self) -> bool {
        self.passes.contains(PassSet::ARM_SHARED_VOID_EXIT)
    }

    pub const fn has_arm_predicated_selects(&self) -> bool {
        self.passes.contains(PassSet::ARM_PREDICATED_SELECTS)
    }

    pub const fn has_arm_subtract_zero_selects(&self) -> bool {
        self.passes.contains(PassSet::ARM_SUBTRACT_ZERO_SELECTS)
    }

    pub const fn has_leavew(&self) -> bool {
        self.passes.contains(PassSet::LEAVEW)
    }

    pub const fn has_linux_exit(&self) -> bool {
        self.passes.contains(PassSet::LINUX_EXIT)
    }

    pub const fn has_arm64e_x1(&self) -> bool {
        self.passes.contains(PassSet::ARM64E_X1)
    }

    pub const fn has_darwin_exit(&self) -> bool {
        self.passes.contains(PassSet::DARWIN_EXIT)
    }

    pub const fn has_tindex_changes(&self) -> bool {
        self.passes.contains(PassSet::TINDEX_CHANGES)
    }

    pub const fn has_float_slices(&self) -> bool {
        self.passes.contains(PassSet::FLOAT_SLICES)
    }

    pub const fn has_x1_past_branches(&self) -> bool {
        self.passes.contains(PassSet::X1_PAST_BRANCHES)
    }

    pub const fn has_slot_calls(&self) -> bool {
        self.passes.contains(PassSet::SLOT_CALLS)
    }

    pub const fn has_a64_gaps(&self) -> bool {
        self.passes.contains(PassSet::A64_GAPS)
    }

    pub const fn has_tail_pointers(&self) -> bool {
        self.passes.contains(PassSet::TAIL_POINTERS)
    }

    pub const fn has_landing_pads(&self) -> bool {
        self.passes.contains(PassSet::LANDING_PADS)
    }

    pub const fn has_call_reads(&self) -> bool {
        self.passes.contains(PassSet::CALL_READS)
    }

    pub const fn has_guarded_clamps(&self) -> bool {
        self.passes.contains(PassSet::GUARDED_CLAMPS)
    }

    pub const fn has_stack_store_coverage(&self) -> bool {
        self.passes.contains(PassSet::STACK_STORE_COVERAGE)
    }

    pub const fn has_frame_pointer_loads(&self) -> bool {
        self.passes.contains(PassSet::FRAME_POINTER_LOADS)
    }

    pub const fn has_exact_division(&self) -> bool {
        self.passes.contains(PassSet::EXACT_DIVISION)
    }

    pub const fn has_frame_types(&self) -> bool {
        self.passes.contains(PassSet::FRAME_TYPES)
    }

    pub const fn has_spill_pointers(&self) -> bool {
        self.passes.contains(PassSet::SPILL_POINTERS)
    }

    pub const fn has_frame_index_aliases(&self) -> bool {
        self.passes.contains(PassSet::FRAME_INDEX_ALIASES)
    }

    pub const fn has_float_result_calls(&self) -> bool {
        self.passes.contains(PassSet::FLOAT_RESULT_CALLS)
    }

    pub const fn has_pair_result_calls(&self) -> bool {
        self.passes.contains(PassSet::PAIR_RESULT_CALLS)
    }

    /// What the profile reads of the callers' unread-result evidence
    /// (`UnreadView`).
    pub const fn unread_view(&self) -> UnreadView {
        UnreadView {
            float_calls: self.has_float_result_calls(),
            second_calls: self.has_pair_result_calls(),
        }
    }

    pub const fn has_float_compare_operands(&self) -> bool {
        self.passes.contains(PassSet::FLOAT_COMPARE_OPERANDS)
    }

    pub const fn has_lane_loads(&self) -> bool {
        self.passes.contains(PassSet::LANE_LOADS)
    }

    pub const fn has_operand_roles(&self) -> bool {
        self.passes.contains(PassSet::OPERAND_ROLES)
    }

    pub const fn has_thumb_coprocessors(&self) -> bool {
        self.passes.contains(PassSet::THUMB_COPROCESSORS)
    }

    pub const fn has_svc_registers(&self) -> bool {
        self.passes.contains(PassSet::SVC_REGISTERS)
    }

    pub const fn has_return_targets(&self) -> bool {
        self.passes.contains(PassSet::RETURN_TARGETS)
    }

    pub const fn has_repeated_tail_jumps(&self) -> bool {
        self.passes.contains(PassSet::REPEATED_TAIL_JUMPS)
    }

    pub const fn has_mixed_tail_jumps(&self) -> bool {
        self.passes.contains(PassSet::MIXED_TAIL_JUMPS)
    }

    pub const fn has_forwarded_floats(&self) -> bool {
        self.passes.contains(PassSet::FORWARDED_FLOATS)
    }

    pub const fn has_unwind_owners(&self) -> bool {
        self.passes.contains(PassSet::UNWIND_OWNERS)
    }

    pub const fn infers_frame_cursors(&self) -> bool {
        self.passes.contains(PassSet::FRAME_CURSORS)
    }

    pub const fn has_prototype_widths(&self) -> bool {
        self.passes.contains(PassSet::PROTOTYPE_WIDTHS)
    }

    pub const fn has_byte_runs(&self) -> bool {
        self.passes.contains(PassSet::BYTE_RUNS)
    }

    pub const fn has_argument_slots(&self) -> bool {
        self.passes.contains(PassSet::ARGUMENT_SLOTS)
    }

    pub const fn has_pe_zeroed_arguments(&self) -> bool {
        self.passes.contains(PassSet::PE_ZEROED_ARGUMENTS)
    }

    pub const fn has_string_slots(&self) -> bool {
        self.passes.contains(PassSet::STRING_SLOTS)
    }

    pub const fn has_plt_arguments(&self) -> bool {
        self.passes.contains(PassSet::PLT_ARGUMENTS)
    }

    pub const fn has_elf_i386_stack_words(&self) -> bool {
        self.passes.contains(PassSet::ELF_I386_STACK_WORDS)
    }

    pub const fn has_ssa_provenance(&self) -> bool {
        self.passes.contains(PassSet::SSA_PROVENANCE)
    }

    pub const fn has_individual_frame_declarations(&self) -> bool {
        self.passes.contains(PassSet::INDIVIDUAL_FRAME_DECLARATIONS)
    }

    pub const fn has_aarch64_ldg(&self) -> bool {
        self.passes.contains(PassSet::AARCH64_LDG)
    }

    pub const fn has_wrapper_struct_pointers(&self) -> bool {
        self.passes.contains(PassSet::WRAPPER_STRUCT_POINTERS)
    }

    pub const fn has_arm32_caller_widths(&self) -> bool {
        self.passes.contains(PassSet::ARM32_CALLER_WIDTHS)
    }

    pub const fn has_caller_structs(&self) -> bool {
        self.passes.contains(PassSet::CALLER_STRUCTS)
    }

    pub const fn has_loop_counter_names(&self) -> bool {
        self.passes.contains(PassSet::LOOP_COUNTER_NAMES)
    }

    pub const fn has_pointer_evidence(&self) -> bool {
        self.passes.contains(PassSet::POINTER_EVIDENCE)
    }

    pub const fn has_forwarded_pointers(&self) -> bool {
        self.passes.contains(PassSet::FORWARDED_POINTERS)
    }

    pub const fn has_arm32_apcs_frames(&self) -> bool {
        self.passes.contains(PassSet::ARM32_APCS_FRAMES)
    }

    pub const fn has_itanium_names(&self) -> bool {
        self.passes.contains(PassSet::ITANIUM_NAMES)
    }

    pub const fn has_explicit_returns(&self) -> bool {
        self.passes.contains(PassSet::EXPLICIT_RETURNS)
    }

    pub const fn has_scalar_floats(&self) -> bool {
        self.passes.contains(PassSet::SCALAR_FLOATS)
    }

    pub const fn has_named_objects(&self) -> bool {
        self.passes.contains(PassSet::NAMED_OBJECTS)
    }

    pub const fn has_call_pointers(&self) -> bool {
        self.passes.contains(PassSet::CALL_POINTERS) || self.has_arm_call_arguments()
    }

    pub const fn has_call_widths(&self) -> bool {
        self.passes.contains(PassSet::CALL_WIDTHS) || self.has_arm_call_arguments()
    }

    /// Both answers of the calls, made from ARM32 or AArch64 code.
    pub const fn has_arm_call_arguments(&self) -> bool {
        self.passes.contains(PassSet::ARM32_CALL_ARGUMENTS)
            || self.passes.contains(PassSet::AARCH64_CALL_ARGUMENTS)
    }

    pub const fn has_frame_local_names(&self) -> bool {
        self.passes.contains(PassSet::FRAME_LOCAL_NAMES)
    }

    pub const fn has_frame_effect_operands(&self) -> bool {
        self.passes.contains(PassSet::FRAME_EFFECT_OPERANDS)
    }

    pub const fn has_spill_widths(&self) -> bool {
        self.passes.contains(PassSet::SPILL_WIDTHS)
    }

    pub const fn has_slot_types(&self) -> bool {
        self.passes.contains(PassSet::SLOT_TYPES)
    }

    pub const fn has_byte_access(&self) -> bool {
        self.passes.contains(PassSet::BYTE_ACCESS)
    }

    pub const fn has_code_addresses(&self) -> bool {
        self.passes.contains(PassSet::CODE_ADDRESSES)
    }

    pub const fn has_x64_call_evidence(&self) -> bool {
        self.passes.contains(PassSet::X64_CALL_EVIDENCE)
    }

    pub const fn has_simd_conversions(&self) -> bool {
        self.passes.contains(PassSet::SIMD_CONVERSIONS)
    }
}

/// Pruned SSA document schema stored in the manifest's `ssa` slot.
pub const PRUNED_SSA_SCHEMA_VERSION: u32 = 9;
/// Pseudocode schema of the native pipeline's listing.
pub const NATIVE_DECOMPILATION_SCHEMA_VERSION: u32 = 11;
pub const CALL_SITE_DECOMPILATION_SCHEMA_VERSION: u32 = 12;
/// First profile served by the native pipeline. Before its release it
/// shared IR schema 32 with legacy profile 35; it lifts with IR schema 33,
/// which no legacy profile uses.
pub const NATIVE_HIR_PROFILE: ProfileId = 36;
pub const AARCH64_PAC_LR_PROFILE: ProfileId = 37;
pub const MIPS_I_PROFILE: ProfileId = 38;
pub const MIPS_O32_PROFILE: ProfileId = 39;
pub const GO_PANIC_RECOVERY_PROFILE: ProfileId = 40;
pub const AARCH64_DIT_PROFILE: ProfileId = 41;
pub const MACHO_CLEANUP_PROFILE: ProfileId = 42;
pub const MACHO_CLEANUP_DIT_PROFILE: ProfileId = 43;
pub const MACHO_CLEANUP_MEMORY_PROFILE: ProfileId = 44;
pub const MACHO_CLEANUP_MEMORY_DIT_PROFILE: ProfileId = 45;
pub const MACHO_CLEANUP_BRANCH_PROFILE: ProfileId = 46;
pub const MACHO_CLEANUP_BRANCH_DIT_PROFILE: ProfileId = 47;
pub const MIPS_HI_LO_PROFILE: ProfileId = 48;
pub const PPU_CONDITION_PROFILE: ProfileId = 49;
pub const SPU_LOCAL_STORE_PROFILE: ProfileId = 50;
pub const R5900_CONDITIONAL_MOVE_PROFILE: ProfileId = 51;
pub const R5900_FLOAT_MEMORY_PROFILE: ProfileId = 52;
pub const R5900_QUADWORD_MEMORY_PROFILE: ProfileId = 53;
pub const MACHO_ARC_PROFILE: ProfileId = 54;
pub const MACHO_ARC_DIT_PROFILE: ProfileId = 55;
pub const MACHO_ARC_CLEANUP_PROFILE: ProfileId = 56;
pub const MACHO_ARC_CLEANUP_DIT_PROFILE: ProfileId = 57;
pub const AARCH64_VECTOR_COMPARE_ADD_PROFILE: ProfileId = 58;
pub const MACHO_VECTOR_COMPARE_ADD_PROFILE: ProfileId = 59;
pub const MACHO_DARWIN_STACK_CHECK_PROFILE: ProfileId = 60;
pub const MACHO_ARC_DARWIN_STACK_CHECK_PROFILE: ProfileId = 61;
pub const MACHO_DARWIN_STACK_CHECK_DISPATCH_PROFILE: ProfileId = 62;
pub const MACHO_DARWIN_STACK_CHECK_X12_PROFILE: ProfileId = 63;
pub const MACHO_ARC_DARWIN_STACK_CHECK_X12_PROFILE: ProfileId = 64;
pub const MACHO_DARWIN_STACK_CHECK_X12_DISPATCH_PROFILE: ProfileId = 65;
pub const AARCH64_AES_PROFILE: ProfileId = 66;
pub const MACHO_AARCH64_AES_PROFILE: ProfileId = 67;
pub const AARCH64_AES_DISPATCH_PROFILE: ProfileId = 68;
pub const X86_VEX_EXTRACT_PROFILE: ProfileId = 69;
/// The dispatcher of `current()` (readable, call-site evidence) from IR
/// schema 47: the profile the x86 VEX dispatcher selects, or its system twin
/// when the graph has an A64 instruction schema 47 lifts.
pub const AARCH64_SYSTEM_DISPATCH_PROFILE: ProfileId = 70;
/// The same over the Mach-O dispatcher of sweep profile v93 (sweep v96).
pub const MACHO_AARCH64_SYSTEM_DISPATCH_PROFILE: ProfileId = 71;
/// The dispatcher of `current()` from IR schema 48, and the profile it
/// selects for a PE32+ x86-64 graph with an SSE2 packed conversion that
/// schema 48 lifts: the selection of row 70 otherwise.
pub const X86_PACKED_CONVERT_PROFILE: ProfileId = 72;
/// The dispatcher of `current()` for sweep profile v114, and the profile
/// it selects for a PE32+ x86-64 graph with a continuation that only an
/// exception reaches (`pe_catch::has_continuations`): the selection of row
/// 72 otherwise. It lifts with IR schema 48 and reports floating-point
/// results like row 72.
pub const PE_CATCH_CONTINUATION_PROFILE: ProfileId = 73;
/// The dispatcher of sweep profile v115, and the profile it selects for the
/// PE32+ x86-64 graphs that row 72's rule picks (a packed conversion, or an
/// instruction that names XMM0 to XMM3 first) and that selected the plain
/// native row, the VEX row, row 72 or row 73: the selection of row 73
/// otherwise. It renders everything row 73 does, and shows the
/// floating-point arguments and return values (XMM0 to XMM3) a Microsoft
/// x64 function passes; only what is still left out is reported. Same IR
/// schema (48) as row 72.
pub const X86_FLOAT_VALUES_PROFILE: ProfileId = 74;
/// The dispatcher of `current()` from sweep profile v116, and the profile
/// it selects for a PE32+ x86-64 graph with a call (`graph_has_pe_x64_call`):
/// the selection of row 74 otherwise. It renders everything row 74 does
/// (exception continuations and floating-point values included), and a
/// carried return register whose value is a load is shown whatever came
/// before the load in memory. It lifts with IR schema 48.
pub const X86_CARRIED_LOAD_PROFILE: ProfileId = 75;
/// Ids 76 to 78 were never assigned: no landing claimed them. No profile
/// has them, and `twin_slot` refuses them and their twins.
pub const UNASSIGNED_ROWS: (ProfileId, ProfileId) = (76, 78);
/// The dispatcher of `current()` from sweep profile v120, and the profile
/// it selects for a PE32 i386 graph whose selection is the plain native
/// row: 32-bit x86 calls modeled under their conventions (IR schema 49,
/// `crate::x86_32_abi`). Every other graph keeps row 80's selection (rows
/// 73 to 75 and 80 never select an i386 graph).
pub const I386_ABI_PROFILE: ProfileId = 79;
/// The dispatcher of `current()` from sweep profile v121, and the profile
/// it selects for a PE or ELF AArch64 graph with an instruction IR schema 60
/// lifts (`crate::ir::graph_has_aarch64_pe_gaps`): row 75's selection
/// otherwise (rows 73 to 75 select only PE32+ x86-64 graphs, so an AArch64
/// graph's selection under them is row 72's).
pub const AARCH64_PE_GAPS_PROFILE: ProfileId = 80;
/// The dispatcher of `current()` from sweep profile v122, and the profile
/// it selects where row 75 is selected (a PE32+ x86-64 graph with a call):
/// row 79's selection otherwise. It renders everything row 75 does
/// (exception continuations, floating-point values, carried loads), and
/// shows a Control Flow Guard dispatch whose target no table names as a
/// call through the target, `(*target)(args)` with a note naming the
/// dispatcher, instead of a call of the dispatcher with `rax=target`. It
/// lifts with IR schema 48 like row 75.
pub const X86_GUARD_DISPATCH_PROFILE: ProfileId = 81;
/// The dispatcher of `current()` from sweep profile v123, and the profile
/// it selects for a PE32+ x86-64 graph that calls a resource loader through
/// an import slot (`resource_calls::graph_calls_resource_loader`): row 81's
/// selection otherwise. It does what rows 73 to 75 and 81 do and names the
/// resource a call with constant arguments loads.
pub const PE_RESOURCE_CALLS_PROFILE: ProfileId = 82;
/// The dispatcher of `current()` after row 82, and the profile it selects
/// for a System V AMD64 or AAPCS64 graph whose selection is a plain row of
/// its format and architecture: the selection of row 82 otherwise. It does
/// everything row 82 does (IR schema 60, which lifts everything the rows it
/// layers over do), shows the floating-point value such a function leaves
/// in its return register, and reports the floating-point call arguments it
/// does not place. The conventions number their floating-point argument
/// registers by value class, not by argument position, so the positional
/// argument rule of row 74 does not hold for them.
pub const SYSTEM_FLOAT_VALUES_PROFILE: ProfileId = 83;
/// The dispatcher of `current()` after row 83, and the profile it selects
/// for a PE32 i386 graph with a direct call whose selection is row 79: the
/// selection of row 83 otherwise. It does everything row 79 does (IR schema
/// 60 lifts a 32-bit x86 graph as schema 49 does) and shows a direct call of
/// an import thunk, a function that is one `jmp dword ptr [slot]` through a
/// slot of the image's 4-byte import address table, under the import's name
/// and with its declared prototype (`pe32_thunks`, tester report H6).
pub const PE_I386_IMPORT_THUNKS_PROFILE: ProfileId = 84;
/// The dispatcher of `current()` after row 84, and the profile it selects
/// for an ARM32 graph whose selection is the plain native row: the
/// selection of row 84 otherwise. IR schema 61 lifts ARM32 register calls
/// and branches and Thumb table branches (`arm32_indirect_ir`), and the
/// frame slots of the function are named by their offset from the stack
/// pointer at entry (`local_8`) as on x86 and AArch64. Every other
/// architecture lifts under schema 61 as under schema 60.
pub const ARM32_INDIRECT_PROFILE: ProfileId = 85;
/// The dispatcher of `current()` after row 85, and the profile it selects
/// for a PE32 i386 graph with an SSE scalar instruction IR schema 62 lifts
/// (`crate::ir::graph_has_i386_sse_scalar`) whose selection is row 79 or
/// row 84: the selection of row 85 otherwise. It does everything rows 79
/// and 84 do (IR schema 62 lifts a 32-bit x86 graph as schema 60 does,
/// apart from the SSE scalar forms) and lifts legacy SSE scalar floating
/// point. A PE32 i386 graph without one keeps row 79 or 84 and its bytes.
pub const I386_SSE_SCALAR_PROFILE: ProfileId = 86;
/// The dispatcher of `current()` after row 86, and the profile it selects
/// for a PE32 i386 graph with an x87 instruction IR schema 63 lifts
/// (`crate::ir::graph_has_i386_x87`) whose selection is row 79, row 84 or
/// row 86: the selection of row 86 otherwise. It does everything those
/// rows do (IR schema 63 lifts a 32-bit x86 graph as schema 62 does,
/// apart from the x87 forms and SAHF) and lifts the x87 stack. A PE32
/// i386 graph without one keeps its earlier selection and its bytes.
pub const I386_X87_PROFILE: ProfileId = 87;
/// The dispatcher of `current()` after row 87, and the profile it selects
/// for a PE32 i386 graph with a packed SSE instruction IR schema 64 lifts
/// (`crate::ir::graph_has_i386_sse_packed`) whose selection is row 79, row
/// 84, row 86 or row 87: the selection of row 87 otherwise. It does
/// everything those rows do (IR schema 64 lifts a 32-bit x86 graph as
/// schema 63 does, apart from the packed SSE forms) and lifts packed SSE.
/// A PE32 i386 graph without one keeps its earlier selection and its bytes.
pub const I386_SSE_PACKED_PROFILE: ProfileId = 88;
/// The dispatcher of `current()` after row 88, and the profile it selects
/// for a PE32 i386 graph with a one-operand multiply or divide, a string
/// instruction, a LOCK form, CLD/STD or LAHF IR schema 65 lifts
/// (`crate::ir::graph_has_i386_wide_string`) whose selection is row 79,
/// row 84, row 86, row 87 or row 88: the selection of row 88 otherwise.
/// It does everything those rows do (IR schema 65 lifts a 32-bit x86
/// graph as schema 64 does, apart from these forms) and lifts them. A
/// PE32 i386 graph without one keeps its earlier selection and its bytes.
pub const I386_WIDE_STRING_PROFILE: ProfileId = 89;
/// The dispatcher of `current()` after row 89, and the profile it selects
/// for a PE32 i386 graph with a remaining packed SSE instruction IR
/// schema 66 lifts (`crate::ir::graph_has_i386_packed_remainder`) whose
/// selection is row 79, row 84, row 86, row 87, row 88 or row 89: the
/// selection of row 89 otherwise. It does everything those rows do (IR
/// schema 66 lifts a 32-bit x86 graph as schema 65 does, apart from these
/// forms) and lifts them. A PE32 i386 graph without one keeps its earlier
/// selection and its bytes.
pub const I386_PACKED_REMAINDER_PROFILE: ProfileId = 90;
/// The dispatcher of `current()` after row 90, and the profile it selects
/// for a PE32 i386 graph with an integer or legacy instruction IR
/// schema 67 lifts (`crate::ir::graph_has_i386_integer_remainder`) whose
/// selection is row 79, row 84, row 86, row 87, row 88, row 89 or row
/// 90: the selection of row 90 otherwise. It does everything those rows
/// do (IR schema 67 lifts a 32-bit x86 graph as schema 66 does, apart
/// from these forms) and lifts them. A PE32 i386 graph without one keeps
/// its earlier selection and its bytes.
pub const I386_INTEGER_REMAINDER_PROFILE: ProfileId = 91;
/// The dispatcher of `current()` after row 91, and the profile it selects
/// for a PE32 i386 graph with an extension instruction IR schema 68
/// lifts (`crate::ir::graph_has_i386_extension_remainder`) whose
/// selection is row 79, row 84, row 86, row 87, row 88, row 89, row 90
/// or row 91: the selection of row 91 otherwise. It does everything
/// those rows do (IR schema 68 lifts a 32-bit x86 graph as schema 67
/// does, apart from these forms) and lifts them. A PE32 i386 graph
/// without one keeps its earlier selection and its bytes.
pub const I386_EXTENSION_REMAINDER_PROFILE: ProfileId = 92;
/// Native ids are below 0x1000; a twin's id is its native row's id plus the
/// offsets of what it adds. Call-site evidence (0x1000), readability
/// (0x2000), and explicit call arguments (0x8000) apply to all native rows.
/// System twins (0x4000) are available for rows 36 to 68. Signed AArch64
/// addition condition recovery (0x10000) excludes the x86-only row 69.
/// Precise no-return labels (0x20000) apply to all native rows.
pub const CALL_SITE_PROFILE_OFFSET: ProfileId = 0x1000;
pub const READABLE_PROFILE_OFFSET: ProfileId = 0x2000;
pub const SYSTEM_PROFILE_OFFSET: ProfileId = 0x4000;
pub const EXPLICIT_CALL_ARGUMENTS_PROFILE_OFFSET: ProfileId = 0x8000;
pub const AARCH64_SIGNED_ADD_PROFILE_OFFSET: ProfileId = 0x10000;
pub const PRECISE_NORETURN_PROFILE_OFFSET: ProfileId = 0x20000;
pub const OBJC_ARC_CONTRACTS_PROFILE_OFFSET: ProfileId = 0x40000;
pub const TERMINAL_NORETURN_ABI_PROFILE_OFFSET: ProfileId = 0x80000;
pub const QUALIFIED_ABI_HEADER_PROFILE_OFFSET: ProfileId = 0x100000;
/// Objective-C message annotations (`objc_messages`, sweep profile v117):
/// a twin of every row `twins` holds. `current()` adds it, and the
/// selection keeps it only for a Mach-O graph.
pub const OBJC_MESSAGES_PROFILE_OFFSET: ProfileId = 0x200000;
/// Constant addresses printed as strings and data names (`literals`), from
/// the sweep semantic key after the qualified-header key: a twin of every
/// row, for every format.
pub const CONSTANT_LITERALS_PROFILE_OFFSET: ProfileId = 0x400000;
/// Library types (`library_types`), from the sweep semantic key after the
/// constant-literal key: a twin of every row, for every format.
pub const LIBRARY_TYPES_PROFILE_OFFSET: ProfileId = 0x800000;
/// The readable-text layer (`readable_text`), from the sweep semantic key
/// after the library-types key: a twin of every row, for every format.
pub const READABLE_TEXT_PROFILE_OFFSET: ProfileId = 0x1000000;
/// Types inferred from use (`inferred_types`), from the sweep semantic key
/// after the readable-text key: a twin of every row, for every format.
pub const INFERRED_TYPES_PROFILE_OFFSET: ProfileId = 0x2000000;
/// The readable-structure layer (`readable_structure`), from the sweep
/// semantic key after the inferred-types key: a twin of every row, for every
/// format, applied over the inferred-types layer.
pub const READABLE_STRUCTURE_PROFILE_OFFSET: ProfileId = 0x4000000;
/// The readable-declarations layer (`readable_declarations`), from the
/// sweep semantic key after the readable-structure key: a twin of every
/// row, for every format, applied over the readable-structure layer.
pub const READABLE_DECLARATIONS_PROFILE_OFFSET: ProfileId = 0x8000000;
/// The named-types layer (`PassSet::NAMED_TYPES`), from the sweep semantic
/// key after the readable-declarations key: a twin of every row, for every
/// format, applied over the readable-declarations layer.
pub const NAMED_TYPES_PROFILE_OFFSET: ProfileId = 0x10000000;
/// The exact-casts layer (`PassSet::EXACT_CASTS`), from the sweep semantic
/// key after the named-types key: a twin of every row, for every format,
/// applied over the named-types layer.
pub const EXACT_CASTS_PROFILE_OFFSET: ProfileId = 0x20000000;
/// The struct-types layer (`PassSet::STRUCT_TYPES`), from the sweep semantic
/// key after the exact-casts key: a twin of every row, for every format,
/// applied last, over the exact-casts layer.
pub const STRUCT_TYPES_PROFILE_OFFSET: ProfileId = 0x40000000;
/// The propagated-types layer (`PassSet::PROPAGATED_TYPES`), from the sweep
/// semantic key after the struct-types key: a twin of every row, for every
/// format, applied last, over the struct-types layer.
///
/// This was the last free bit of the former `u32` id. Layers after it take
/// bits 32 and up of the `u64` id (`ProfileId`, `NEXT_LAYER_OFFSETS`).
pub const PROPAGATED_TYPES_PROFILE_OFFSET: ProfileId = 0x80000000;
/// The callee-types layer (`PassSet::CALLEE_TYPES`), from the sweep
/// semantic key after the propagated-types key: a twin of every row, for
/// every format, applied last, over the propagated-types layer. The first
/// layer above the former `u32` id (bit 32).
pub const CALLEE_TYPES_PROFILE_OFFSET: ProfileId = 1 << 32;
/// The array-types layer (`PassSet::ARRAY_TYPES`), from the sweep semantic
/// key after the callee-types key: a twin of every row, for every format,
/// applied last, over the callee-types layer (bit 33).
pub const ARRAY_TYPES_PROFILE_OFFSET: ProfileId = 1 << 33;
/// The cast-types layer (`PassSet::CAST_TYPES`), from the sweep semantic
/// key after the array-types key: a twin of every row, for every format,
/// applied last, over the array-types layer (bit 34).
pub const CAST_TYPES_PROFILE_OFFSET: ProfileId = 1 << 34;
/// The names layer (`PassSet::NAMES`), from the sweep semantic key after
/// the cast-types key: a twin of every row, for every format, applied
/// last, over the cast-types layer (bit 35).
pub const NAMES_PROFILE_OFFSET: ProfileId = 1 << 35;
/// The return-types layer (`PassSet::RETURN_TYPES`), from the sweep
/// semantic key after the names key: a twin of every row, for every
/// format, applied last, over the names layer (bit 36).
pub const RETURN_TYPES_PROFILE_OFFSET: ProfileId = 1 << 36;
/// The use-types layer (`PassSet::USE_TYPES`), from the sweep semantic
/// key after the return-types key: a twin of every row, for every format,
/// applied last, over the return-types layer (bit 37).
pub const USE_TYPES_PROFILE_OFFSET: ProfileId = 1 << 37;
/// The mixed Boolean-arithmetic layer (`PassSet::MBA_ADD`), from the sweep
/// semantic key after the use-types key: a twin of every row, for every
/// format, applied last, over the use-types layer (bit 38).
pub const MBA_ADD_PROFILE_OFFSET: ProfileId = 1 << 38;
/// The pair-results layer (`PassSet::PAIR_RESULTS`), from the sweep
/// semantic key after the mixed Boolean-arithmetic key: a twin of every
/// row, for every format, applied last, over the mixed Boolean-arithmetic
/// layer (bit 39).
pub const PAIR_RESULTS_PROFILE_OFFSET: ProfileId = 1 << 39;
/// The valid-C layer (`PassSet::VALID_C`), from the sweep semantic key
/// after the pair-results key: a twin of every row, for every format,
/// applied last, over the pair-results layer (bit 40).
pub const VALID_C_PROFILE_OFFSET: ProfileId = 1 << 40;
/// The source-structure layer (`PassSet::SOURCE_STRUCTURE`), from the
/// sweep semantic key after the valid-C key: a twin of every row, for
/// every format, applied last, over the valid-C layer (bit 41).
pub const SOURCE_STRUCTURE_PROFILE_OFFSET: ProfileId = 1 << 41;
/// The source-returns layer (`PassSet::SOURCE_RETURNS`), from the sweep
/// semantic key after the source-structure key: a twin of every row, for
/// every format, applied last, over the source-structure layer (bit 42).
pub const SOURCE_RETURNS_PROFILE_OFFSET: ProfileId = 1 << 42;
/// The unoptimized-switches layer (`PassSet::UNOPTIMIZED_SWITCHES`), from
/// the sweep semantic key after the source-returns key: a twin of every
/// row, for every format, applied last, over the source-returns layer (bit
/// 43).
pub const UNOPTIMIZED_SWITCHES_PROFILE_OFFSET: ProfileId = 1 << 43;
/// The XOR-and-carry addition layer (`PassSet::MBA_CARRY_ADD`), from the
/// sweep semantic key after the unoptimized-switches key: a twin of every
/// row, for every format, applied last, over the unoptimized-switches layer
/// (bit 44).
pub const MBA_CARRY_ADD_PROFILE_OFFSET: ProfileId = 1 << 44;
/// The loads-read-once layer (`PassSet::LOADS_READ_ONCE`), from the sweep
/// semantic key after the XOR-and-carry addition key: a twin of every row,
/// for every format, applied last, over the XOR-and-carry addition layer
/// (bit 45).
pub const LOADS_READ_ONCE_PROFILE_OFFSET: ProfileId = 1 << 45;
/// The explicit-operands layer (`PassSet::EXPLICIT_OPERANDS`), from the
/// sweep semantic key after the loads-read-once key: a twin of every row,
/// for every format, applied last, over the loads-read-once layer (bit 46).
pub const EXPLICIT_OPERANDS_PROFILE_OFFSET: ProfileId = 1 << 46;
/// The called-starts layer (`PassSet::CALLED_STARTS`), from the sweep
/// semantic key after the explicit-operands key: a twin of every row, for
/// every format, applied last, over the explicit-operands layer (bit 47).
pub const CALLED_STARTS_PROFILE_OFFSET: ProfileId = 1 << 47;
/// The entry-spill-types layer (`PassSet::ENTRY_SPILL_TYPES`), from the
/// sweep semantic key after the called-starts key: a twin of every row,
/// for every format, applied last, over the called-starts layer (bit 48).
pub const ENTRY_SPILL_TYPES_PROFILE_OFFSET: ProfileId = 1 << 48;
/// The source-expressions layer (`PassSet::SOURCE_EXPRESSIONS`), from the
/// sweep semantic key after the entry-spill-types key: a twin of every row,
/// for every format, applied over the entry-spill-types layer (bit 50).
pub const SOURCE_EXPRESSIONS_PROFILE_OFFSET: ProfileId = 1 << 50;
/// The unwind-parts layer (`PassSet::UNWIND_PARTS`), from the sweep
/// semantic key after the source-expressions key: a twin of every row, for
/// every format, applied over the source-expressions layer (bit 49, kept
/// for it while bit 50 was taken first).
pub const UNWIND_PARTS_PROFILE_OFFSET: ProfileId = 1 << 49;
/// The call-boundaries layer (`PassSet::CALL_BOUNDARIES`), from the sweep
/// semantic key after the unwind-parts key: a twin of every row, for every
/// format, applied over the unwind-parts layer (bit 52).
pub const CALL_BOUNDARIES_PROFILE_OFFSET: ProfileId = 1 << 52;
/// The current-signature-reads layer (`PassSet::CURRENT_SIGNATURE_READS`),
/// from the sweep semantic key after the call-boundaries key: a twin of
/// every row, for every format, applied over the call-boundaries layer
/// (bit 51, kept for it while bit 52 was taken first), below the
/// floats-and-saves layer.
pub const CURRENT_SIGNATURE_READS_PROFILE_OFFSET: ProfileId = 1 << 51;
/// The floats-and-saves layer (`PassSet::FLOATS_AND_SAVES`), from the
/// sweep semantic key after the current-signature-reads key: a twin of
/// every row, for every format, applied over the current-signature-reads
/// layer (bit 55), below the source-conditions layer.
pub const FLOATS_AND_SAVES_PROFILE_OFFSET: ProfileId = 1 << 55;
/// The source-conditions layer (`PassSet::SOURCE_CONDITIONS`), from the
/// sweep semantic key after the floats-and-saves key: a twin of every row,
/// for every format, applied over the floats-and-saves layer and below
/// the same-answers layer (bit 54).
pub const SOURCE_CONDITIONS_PROFILE_OFFSET: ProfileId = 1 << 54;
/// The same-answers layer (`PassSet::SAME_CALLEE_ANSWERS`), from the sweep
/// semantic key after the source-conditions key: a twin of every row, for
/// every format, applied over the source-conditions layer (bit 56).
pub const SAME_CALLEE_ANSWERS_PROFILE_OFFSET: ProfileId = 1 << 56;
/// The ARM32 tail-entry layer over the same-answers layer.
pub const ARM32_TAIL_ENTRIES_PROFILE_OFFSET: ProfileId = 1 << 57;
/// The shared ARM32 void-return layer over the tail-entry layer.
pub const ARM_SHARED_VOID_EXIT_PROFILE_OFFSET: ProfileId = 1 << 58;
/// The ARM32 ELF integer select layer over the shared void-return layer.
pub const ARM_PREDICATED_SELECTS_PROFILE_OFFSET: ProfileId = 1 << 61;
/// The ARM32 ELF conditional subtract-to-zero layer over the integer
/// select layer.
pub const ARM_SUBTRACT_ZERO_SELECTS_PROFILE_OFFSET: ProfileId = 1 << 62;
/// The instruction-local x86 LEAVEW layer.
pub const LEAVEW_PROFILE_OFFSET: ProfileId = 1 << 53;
/// The Linux `exit` layer, applied over ARM32 subtract-to-zero (62)
/// and guarded clamps (73), below SIMD conversions (74).
pub const LINUX_EXIT_PROFILE_OFFSET: ProfileId = 1 << 59;
/// The instruction-local arm64e.x1 layer, the last bit of the former `u64`
/// id. Layers after it take bits 64 and up (`ProfileId`).
pub const ARM64E_X1_PROFILE_OFFSET: ProfileId = 1 << 63;
/// The Darwin `exit` layer, the first bit above the former `u64` id.
pub const DARWIN_EXIT_PROFILE_OFFSET: ProfileId = 1 << 64;
/// The TCHANGEF and TCHANGEB layer over the Darwin `exit` layer.
pub const TINDEX_CHANGES_PROFILE_OFFSET: ProfileId = 1 << 65;
/// The A64 floating-point operand slice layer over the TCHANGE layer.
pub const FLOAT_SLICES_PROFILE_OFFSET: ProfileId = 1 << 66;
/// The layer of X1 reads past a caller's branches over the floating-point
/// operand slice layer.
pub const X1_PAST_BRANCHES_PROFILE_OFFSET: ProfileId = 1 << 67;
/// The layer of calls through rebased pointer slots over the layer of X1
/// reads past a caller's branches.
pub const SLOT_CALLS_PROFILE_OFFSET: ProfileId = 1 << 68;
/// The layer of A64 gaps (FCCMP, FEAT_CPA caller reads) over the layer of
/// calls through rebased pointer slots.
pub const A64_GAPS_PROFILE_OFFSET: ProfileId = 1 << 69;
/// The layer of indirect tail jumps through loaded pointers over the A64
/// gaps layer.
pub const TAIL_POINTERS_PROFILE_OFFSET: ProfileId = 1 << 70;
/// The layer of Mach-O landing pads over the tail-pointer layer.
pub const LANDING_PADS_PROFILE_OFFSET: ProfileId = 1 << 71;
/// The layer of callers' later calls and overwrites of X1 over the landing
/// pad layer.
pub const CALL_READS_PROFILE_OFFSET: ProfileId = 1 << 72;
/// The layer of guarded jump tables with a clamped row over the call-read
/// layer.
pub const GUARDED_CLAMPS_PROFILE_OFFSET: ProfileId = 1 << 73;
/// The SIMD conversion and FABD layer over the Linux exit dispatcher.
pub const SIMD_CONVERSIONS_PROFILE_OFFSET: ProfileId = 1 << 74;
pub const STACK_STORE_COVERAGE_PROFILE_OFFSET: ProfileId = 1 << 75;
pub const X64_CALL_EVIDENCE_PROFILE_OFFSET: ProfileId = 1 << 76;
pub const CODE_ADDRESSES_PROFILE_OFFSET: ProfileId = 1 << 77;
pub const FRAME_POINTER_LOADS_PROFILE_OFFSET: ProfileId = 1 << 78;
pub const EXACT_DIVISION_PROFILE_OFFSET: ProfileId = 1 << 79;
pub const FRAME_TYPES_PROFILE_OFFSET: ProfileId = 1 << 80;
pub const SPILL_POINTERS_PROFILE_OFFSET: ProfileId = 1 << 81;
pub const FLOAT_COMPARE_OPERANDS_PROFILE_OFFSET: ProfileId = 1 << 82;
pub const LANE_LOADS_PROFILE_OFFSET: ProfileId = 1 << 83;
pub const OPERAND_ROLES_PROFILE_OFFSET: ProfileId = 1 << 84;
pub const THUMB_COPROCESSORS_PROFILE_OFFSET: ProfileId = 1 << 85;
pub const SVC_REGISTERS_PROFILE_OFFSET: ProfileId = 1 << 86;
pub const RETURN_TARGETS_PROFILE_OFFSET: ProfileId = 1 << 87;
pub const FRAME_INDEX_ALIASES_PROFILE_OFFSET: ProfileId = 1 << 90;
pub const FLOAT_RESULT_CALLS_PROFILE_OFFSET: ProfileId = 1 << 91;
pub const PAIR_RESULT_CALLS_PROFILE_OFFSET: ProfileId = 1 << 92;
pub const REPEATED_TAIL_JUMPS_PROFILE_OFFSET: ProfileId = 1 << 100;
pub const MIXED_TAIL_JUMPS_PROFILE_OFFSET: ProfileId = 1 << 101;
pub const FORWARDED_FLOATS_PROFILE_OFFSET: ProfileId = 1 << 102;
pub const FRAME_CURSORS_PROFILE_OFFSET: ProfileId = 1 << 120;
pub const PROTOTYPE_WIDTHS_PROFILE_OFFSET: ProfileId = 1 << 121;
pub const BYTE_RUNS_PROFILE_OFFSET: ProfileId = 1 << 122;
/// Bit 123: pointer arguments across x86-64 calls.
pub const POINTER_USES_PROFILE_OFFSET: ProfileId = 1 << 123;
/// Bit 124: the width a callee reads of a forwarded x86-64 argument.
pub const CALL_WIDTHS_PROFILE_OFFSET: ProfileId = 1 << 124;
/// What x86-64 calls say of the parameters they are given. Both bits stand
/// over the local type layers below, and a sweep takes them as one key.
pub const CALL_POINTERS_PROFILE_OFFSET: ProfileId =
    POINTER_USES_PROFILE_OFFSET | CALL_WIDTHS_PROFILE_OFFSET;
/// Bit 125: the names of x86-64 frame locals.
pub const FRAME_LOCAL_NAMES_PROFILE_OFFSET: ProfileId = 1 << 125;
/// Bit 126: x86-64 frame slots read by an effect's memory operand.
pub const FRAME_EFFECT_OPERANDS_PROFILE_OFFSET: ProfileId = 1 << 126;
pub const SPILL_WIDTHS_PROFILE_OFFSET: ProfileId = 1 << 127;
pub const SLOT_TYPES_PROFILE_OFFSET: ProfileId = 1 << 111;
pub const BYTE_ACCESS_PROFILE_OFFSET: ProfileId = 1 << 112;
/// Bits 111 and 112: the types of frame slots and parameters. They stand
/// with the x86-64 type layers below and apply to AArch64, ARM32 and i386
/// graphs as well.
pub const POINTER_SLOT_OFFSETS: ProfileId = SLOT_TYPES_PROFILE_OFFSET | BYTE_ACCESS_PROFILE_OFFSET;
/// Bits 114 and 115 stand over the layers above, whatever their numbers.
pub const ARGUMENT_SLOTS_PROFILE_OFFSET: ProfileId = 1 << 114;
pub const NAMED_OBJECTS_PROFILE_OFFSET: ProfileId = 1 << 115;
/// Rendering only. Scalar arithmetic uses the same HIR and callee answers.
pub const SCALAR_FLOATS_PROFILE_OFFSET: ProfileId = 1 << 118;
/// PE x64 callee reads under the low-register zeroing rule.
pub const PE_ZEROED_ARGUMENTS_PROFILE_OFFSET: ProfileId = 1 << 119;
/// The inferred pointer stored in a SysV x86-64 register argument's slot.
pub const STRING_SLOTS_PROFILE_OFFSET: ProfileId = 1 << 113;
pub const PLT_ARGUMENTS_PROFILE_OFFSET: ProfileId = 1 << 103;
pub const ELF_I386_STACK_WORDS_PROFILE_OFFSET: ProfileId = 1 << 104;
pub const SSA_PROVENANCE_PROFILE_OFFSET: ProfileId = 1 << 105;
pub const INDIVIDUAL_FRAME_DECLARATIONS_PROFILE_OFFSET: ProfileId = 1 << 106;
pub const AARCH64_LDG_PROFILE_OFFSET: ProfileId = 1 << 109;
/// Bit 107: callee signatures that keep built-in structure pointers.
pub const WRAPPER_STRUCT_POINTERS_PROFILE_OFFSET: ProfileId = 1 << 107;
/// Bit 108: parameter structures that uses or callers agree on.
pub const CALLER_STRUCTS_PROFILE_OFFSET: ProfileId = 1 << 108;
/// Bit 93: names of the counters of ELF x86-64 counting loops.
pub const LOOP_COUNTER_NAMES_PROFILE_OFFSET: ProfileId = 1 << 93;
/// Bit 94: pointer types from comparisons and wrapped format strings.
pub const POINTER_EVIDENCE_PROFILE_OFFSET: ProfileId = 1 << 94;
/// Bit 95: the widths the direct callers of ARM32 ELF functions give their
/// arguments. It stands over bit 116, whose answers it adds to.
pub const ARM32_CALLER_WIDTHS_PROFILE_OFFSET: ProfileId = 1 << 95;
/// Bit 96: the pointer types ELF x86-64 parameters take across forwarding
/// calls. It stands over bits 123 and 108, whose index it reads.
pub const FORWARDED_POINTERS_PROFILE_OFFSET: ProfileId = 1 << 96;
/// Bit 97: the APCS frames and profiling calls of ARM32 ELF code. It
/// changes the lift of a graph that has them, which only the APCS analyzer
/// (`store::ARM32_ELF_APCS_ANALYZER`) makes whole.
pub const ARM32_APCS_FRAMES_PROFILE_OFFSET: ProfileId = 1 << 97;
/// Bit 98: Itanium C++ callee and data names decoded in full. It applies to
/// ELF x86-64 graphs and asks the callee source one new question,
/// `CalleeSource::itanium_name`, whose answers the callee log records. Each
/// decoded name belongs to one distinct table spelling (`itanium_names`).
pub const ITANIUM_NAMES_PROFILE_OFFSET: ProfileId = 1 << 98;
/// Bit 99: no `return;` in a function declared with a result. It stands
/// over bit 105 on the rows that take it, and changes only the text of a
/// function some of whose returns show a value and some none.
pub const EXPLICIT_RETURNS_PROFILE_OFFSET: ProfileId = 1 << 99;
pub const SLOT_TYPE_OFFSETS: ProfileId =
    ARGUMENT_SLOTS_PROFILE_OFFSET | NAMED_OBJECTS_PROFILE_OFFSET;
/// Bit 116: argument evidence across ARM32 calls, over every layer of an
/// ARM32 graph.
pub const ARM32_CALL_ARGUMENTS_PROFILE_OFFSET: ProfileId = 1 << 116;
/// Bit 117: the same across AArch64 calls, of ELF and Mach-O images.
pub const AARCH64_CALL_ARGUMENTS_PROFILE_OFFSET: ProfileId = 1 << 117;
pub const ARM_CALL_ARGUMENT_OFFSETS: ProfileId =
    ARM32_CALL_ARGUMENTS_PROFILE_OFFSET | AARCH64_CALL_ARGUMENTS_PROFILE_OFFSET;
/// The x86-64 type layers above the ARM32 byte runs. A sweep takes them as
/// one key.
pub const X64_LOCAL_TYPE_OFFSETS: ProfileId = FRAME_LOCAL_NAMES_PROFILE_OFFSET
    | FRAME_EFFECT_OPERANDS_PROFILE_OFFSET
    | SPILL_WIDTHS_PROFILE_OFFSET
    | POINTER_SLOT_OFFSETS;
pub const X64_ARGUMENT_OFFSETS: ProfileId =
    FRAME_CURSORS_PROFILE_OFFSET | PROTOTYPE_WIDTHS_PROFILE_OFFSET | CALL_POINTERS_PROFILE_OFFSET;

/// The rendering layers before the ARM operand layers, bits 77 to 79.
pub const EXPRESSION_OFFSETS: ProfileId = CODE_ADDRESSES_PROFILE_OFFSET
    | FRAME_POINTER_LOADS_PROFILE_OFFSET
    | EXACT_DIVISION_PROFILE_OFFSET;
pub const X64_TYPE_OFFSETS: ProfileId = FRAME_TYPES_PROFILE_OFFSET | SPILL_POINTERS_PROFILE_OFFSET;
/// The ARM operand layers in the order they were added, bit 82 and up.
pub const ARM_OPERAND_LAYERS: [ProfileId; 6] = [
    FLOAT_COMPARE_OPERANDS_PROFILE_OFFSET,
    LANE_LOADS_PROFILE_OFFSET,
    OPERAND_ROLES_PROFILE_OFFSET,
    THUMB_COPROCESSORS_PROFILE_OFFSET,
    SVC_REGISTERS_PROFILE_OFFSET,
    RETURN_TARGETS_PROFILE_OFFSET,
];
pub const ARM_OPERAND_OFFSETS: ProfileId = {
    let mut layers = 0;
    let mut index = 0;
    while index < ARM_OPERAND_LAYERS.len() {
        layers |= ARM_OPERAND_LAYERS[index];
        index += 1;
    }
    layers
};
/// Bits 90 to 92: what x86-64 code may reach through an indexed frame
/// address, and what a caller's next call may take of a result. They
/// apply to x86-64 graphs.
pub const X64_REACH_OFFSETS: ProfileId = FRAME_INDEX_ALIASES_PROFILE_OFFSET
    | FLOAT_RESULT_CALLS_PROFILE_OFFSET
    | PAIR_RESULT_CALLS_PROFILE_OFFSET;
// Bits 100 to 102 apply to every graph, as the expression bits do. No
// published plan carries them.
pub const TAIL_JUMP_OFFSETS: ProfileId = REPEATED_TAIL_JUMPS_PROFILE_OFFSET
    | MIXED_TAIL_JUMPS_PROFILE_OFFSET
    | FORWARDED_FLOATS_PROFILE_OFFSET;
/// Bit 110: the owner of an x86-64 ELF unwind part. It changes only the
/// header of a part and applies to ELF x86-64 graphs.
pub const UNWIND_OWNERS_PROFILE_OFFSET: ProfileId = 1 << 110;
pub const RENDERING_OFFSETS: ProfileId = EXPRESSION_OFFSETS
    | X64_TYPE_OFFSETS
    | ARM_OPERAND_OFFSETS
    | X64_REACH_OFFSETS
    | TAIL_JUMP_OFFSETS
    | UNWIND_OWNERS_PROFILE_OFFSET
    | X64_ARGUMENT_OFFSETS
    | BYTE_RUNS_PROFILE_OFFSET
    | X64_LOCAL_TYPE_OFFSETS
    | SLOT_TYPE_OFFSETS
    | ARM_CALL_ARGUMENT_OFFSETS
    | SCALAR_FLOATS_PROFILE_OFFSET
    | PE_ZEROED_ARGUMENTS_PROFILE_OFFSET
    | STRING_SLOTS_PROFILE_OFFSET
    | PLT_ARGUMENTS_PROFILE_OFFSET
    | ELF_I386_STACK_WORDS_PROFILE_OFFSET
    | SSA_PROVENANCE_PROFILE_OFFSET
    | INDIVIDUAL_FRAME_DECLARATIONS_PROFILE_OFFSET
    | AARCH64_LDG_PROFILE_OFFSET
    | WRAPPER_STRUCT_POINTERS_PROFILE_OFFSET
    | CALLER_STRUCTS_PROFILE_OFFSET
    | LOOP_COUNTER_NAMES_PROFILE_OFFSET
    | POINTER_EVIDENCE_PROFILE_OFFSET
    | ARM32_CALLER_WIDTHS_PROFILE_OFFSET
    | FORWARDED_POINTERS_PROFILE_OFFSET
    | ARM32_APCS_FRAMES_PROFILE_OFFSET
    | ITANIUM_NAMES_PROFILE_OFFSET
    | EXPLICIT_RETURNS_PROFILE_OFFSET;
/// The lazy offsets above the former `u32` id. A new layer adds its bit
/// here and its pass in `lazy_twin`.
pub const NEXT_LAYER_OFFSETS: ProfileId = CALLEE_TYPES_PROFILE_OFFSET
    | ARRAY_TYPES_PROFILE_OFFSET
    | CAST_TYPES_PROFILE_OFFSET
    | NAMES_PROFILE_OFFSET
    | RETURN_TYPES_PROFILE_OFFSET
    | USE_TYPES_PROFILE_OFFSET
    | MBA_ADD_PROFILE_OFFSET
    | PAIR_RESULTS_PROFILE_OFFSET
    | VALID_C_PROFILE_OFFSET
    | SOURCE_STRUCTURE_PROFILE_OFFSET
    | SOURCE_RETURNS_PROFILE_OFFSET
    | UNOPTIMIZED_SWITCHES_PROFILE_OFFSET
    | MBA_CARRY_ADD_PROFILE_OFFSET
    | LOADS_READ_ONCE_PROFILE_OFFSET
    | EXPLICIT_OPERANDS_PROFILE_OFFSET
    | CALLED_STARTS_PROFILE_OFFSET
    | ENTRY_SPILL_TYPES_PROFILE_OFFSET
    | SOURCE_EXPRESSIONS_PROFILE_OFFSET
    | UNWIND_PARTS_PROFILE_OFFSET
    | CALL_BOUNDARIES_PROFILE_OFFSET
    | CURRENT_SIGNATURE_READS_PROFILE_OFFSET
    | FLOATS_AND_SAVES_PROFILE_OFFSET
    | SOURCE_CONDITIONS_PROFILE_OFFSET
    | SAME_CALLEE_ANSWERS_PROFILE_OFFSET
    | ARM32_TAIL_ENTRIES_PROFILE_OFFSET
    | ARM_SHARED_VOID_EXIT_PROFILE_OFFSET
    | ARM_PREDICATED_SELECTS_PROFILE_OFFSET
    | ARM_SUBTRACT_ZERO_SELECTS_PROFILE_OFFSET
    | LEAVEW_PROFILE_OFFSET
    | ARM64E_X1_PROFILE_OFFSET
    | DARWIN_EXIT_PROFILE_OFFSET
    | TINDEX_CHANGES_PROFILE_OFFSET
    | FLOAT_SLICES_PROFILE_OFFSET
    | X1_PAST_BRANCHES_PROFILE_OFFSET
    | SLOT_CALLS_PROFILE_OFFSET
    | A64_GAPS_PROFILE_OFFSET
    | TAIL_POINTERS_PROFILE_OFFSET
    | LANDING_PADS_PROFILE_OFFSET
    | CALL_READS_PROFILE_OFFSET
    | GUARDED_CLAMPS_PROFILE_OFFSET
    | LINUX_EXIT_PROFILE_OFFSET
    | SIMD_CONVERSIONS_PROFILE_OFFSET
    | STACK_STORE_COVERAGE_PROFILE_OFFSET
    | X64_CALL_EVIDENCE_PROFILE_OFFSET
    | RENDERING_OFFSETS;
/// The twin offsets whose rows are made individually by `lazy_twin`.
/// Each would double the number of combinations in `twins`. Each applies to
/// every row of the table, in any combination, and its bit is the id's own:
/// a lazy twin's id is its table row's id plus its lazy offsets.
pub const LAZY_OFFSETS: ProfileId = OBJC_MESSAGES_PROFILE_OFFSET
    | CONSTANT_LITERALS_PROFILE_OFFSET
    | LIBRARY_TYPES_PROFILE_OFFSET
    | READABLE_TEXT_PROFILE_OFFSET
    | INFERRED_TYPES_PROFILE_OFFSET
    | READABLE_STRUCTURE_PROFILE_OFFSET
    | READABLE_DECLARATIONS_PROFILE_OFFSET
    | NAMED_TYPES_PROFILE_OFFSET
    | EXACT_CASTS_PROFILE_OFFSET
    | STRUCT_TYPES_PROFILE_OFFSET
    | PROPAGATED_TYPES_PROFILE_OFFSET
    | NEXT_LAYER_OFFSETS;
/// Every twin offset.
pub const TWIN_OFFSETS: ProfileId = TABLE_OFFSETS | LAZY_OFFSETS;
/// The offsets that index the fixed slots in `twins`.
pub const TABLE_OFFSETS: ProfileId = CALL_SITE_PROFILE_OFFSET
    | READABLE_PROFILE_OFFSET
    | SYSTEM_PROFILE_OFFSET
    | EXPLICIT_CALL_ARGUMENTS_PROFILE_OFFSET
    | AARCH64_SIGNED_ADD_PROFILE_OFFSET
    | PRECISE_NORETURN_PROFILE_OFFSET
    | OBJC_ARC_CONTRACTS_PROFILE_OFFSET
    | TERMINAL_NORETURN_ABI_PROFILE_OFFSET
    | QUALIFIED_ABI_HEADER_PROFILE_OFFSET;
pub const TWIN_COMBINATIONS: usize = (TABLE_OFFSETS >> 12) as usize + 1;
/// The highest native row with twins.
pub const LAST_TWIN_ROW: ProfileId = I386_EXTENSION_REMAINDER_PROFILE;
/// Native rows with twins: 36 to `LAST_TWIN_ROW`, without the unassigned
/// ids.
pub const TWIN_ROWS: usize = (LAST_TWIN_ROW - NATIVE_HIR_PROFILE + 1) as usize;

/// Whether `base` (an id without twin offsets) is a native row with twins.
pub const fn is_twin_row(base: ProfileId) -> bool {
    base >= NATIVE_HIR_PROFILE
        && base <= LAST_TWIN_ROW
        && !(base >= UNASSIGNED_ROWS.0 && base <= UNASSIGNED_ROWS.1)
}

/// The id with every twin offset removed: the native row whose lift and
/// passes decide which features a profile has.
pub const fn base_profile_id(id: ProfileId) -> ProfileId {
    let base = id & !TWIN_OFFSETS;
    if id <= (TWIN_OFFSETS | 0xfff) && is_twin_row(base) {
        base
    } else {
        id
    }
}

/// The id with only the call-site-evidence offset removed.
pub const fn evidence_base_id(id: ProfileId) -> ProfileId {
    if base_profile_id(id) != id || (id >= NATIVE_HIR_PROFILE && id <= 0xfff) {
        id & !CALL_SITE_PROFILE_OFFSET
    } else {
        id
    }
}

/// Whether the profile is a system twin (IR schema 47) of a native row.
pub const fn is_system_twin(id: ProfileId) -> bool {
    base_profile_id(id) != id && id & SYSTEM_PROFILE_OFFSET != 0
}

/// Which parts of an `UnreadResult` a profile reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UnreadView {
    /// `ReachedCalls::float` and `ReachedCalls::float_callees`
    /// (semantic profile bit 91).
    pub float_calls: bool,
    /// `ReachedCalls::second` (semantic profile bit 92).
    pub second_calls: bool,
}

impl UnreadView {
    /// The view without the calls a floating-point register reaches: the
    /// question a profile asks first, which costs no walk of a callee.
    pub const fn without_float_calls(self) -> Self {
        Self {
            float_calls: false,
            ..self
        }
    }
}

/// V2 requests AArch64 argument evidence (117). Add only the tag bit
/// (109) to an eligible concrete row, including its system twin. The old
/// V2 keys lack 109. Neither the v117 dispatcher nor row 83 is an overlay.
/// Detached recovery, ARC, stack-check and cleanup rows stay unchanged.
pub const fn fileset_ldg_overlay(id: ProfileId) -> bool {
    id & AARCH64_LDG_PROFILE_OFFSET != 0
        && id & AARCH64_CALL_ARGUMENTS_PROFILE_OFFSET != 0
        && matches!(
            base_profile_id(id),
            MIPS_O32_PROFILE
                | AARCH64_DIT_PROFILE
                | MACHO_VECTOR_COMPARE_ADD_PROFILE
                | MACHO_AARCH64_AES_PROFILE
        )
}
