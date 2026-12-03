//! Evaluates an AIR component given as data (a "component program", see `tools/air_pack.py`) at
//! the out-of-domain point, folding its constraints into the composition sum exactly as upstream's
//! generated code does: `sum = sum * random_coeff + constraint`.
//!
//! Program layout (felts): n_trace_cols, n_interaction_cols, then for the trace and then the
//! interaction tree: the number of columns sampled at two offsets (-1 and 0) followed by their
//! indices; then n_ops and the ops. Every other column is sampled at offset 0 only.
//! Each op is a u128: 4-bit opcode, then 20-bit operands (or four 31-bit limbs for constants).
use core::num::traits::Zero;
use stwo_verifier_core::fields::Invertible;
use stwo_verifier_core::fields::m31::M31Trait;
use stwo_verifier_core::fields::qm31::{QM31, QM31Serde, QM31Trait};

const OP_CONST: u128 = 0;
const OP_COL_TRACE: u128 = 1;
const OP_COL_INTERACTION: u128 = 2;
const OP_PARAM: u128 = 3;
const OP_ADD: u128 = 4;
const OP_SUB: u128 = 5;
const OP_MUL: u128 = 6;
const OP_NEG: u128 = 7;
const OP_INV: u128 = 8;
const OP_SECURE: u128 = 9;
const OP_CONSTRAINT: u128 = 10;

const PARAM_ALPHA: u32 = 0;
const PARAM_Z: u32 = 1;
const PARAM_CLAIMED_SUM: u32 = 2;
const PARAM_COLUMN_SIZE: u32 = 3;
const PARAM_SEQ_LOG_SIZE: u32 = 4;
const PARAM_PREPROCESSED: u32 = 5;
const PARAM_CLAIM: u32 = 6;
const PARAM_COLUMN_SIZE_MUL: u32 = 7;

const NZ_16: NonZero<u128> = 16;
const NZ_2_20: NonZero<u128> = 0x100000;
const NZ_2_31: NonZero<u128> = 0x80000000;

/// Values shared by every component of one proof.
#[derive(Drop, Copy)]
pub struct AirContext {
    /// Powers of the lookup element `alpha`: `alpha_powers[k] = alpha^k`.
    pub alpha_powers: Span<QM31>,
    pub z: QM31,
    /// Claim-dependent values (builtin segment starts...), indexed as in the packed AIR.
    pub claim_params: Span<QM31>,
    /// `seq_index[log_size]` is the preprocessed column index of `seq_{log_size}`, or a value
    /// past the end when there is none.
    pub seq_index: Span<u32>,
    /// Position in the preprocessed tree of each column, by the index the programs use; empty
    /// when they are the same (the Cairo AIR, whose tree is in canonical order).
    pub preprocessed_map: Span<u32>,
}

/// One instance of a component in a proof.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct ComponentInstance {
    pub log_size: u32,
    pub claimed_sum: QM31,
    /// Overrides for claim parameters specific to this instance: (index, value).
    pub instance_params: Span<(u32, QM31)>,
}

/// Out-of-domain samples of the preprocessed columns, with a bitmap of the ones used so far.
#[derive(Drop, Copy)]
pub struct PreprocessedSamples {
    /// One span per preprocessed column, empty or with one value.
    pub values: Span<Span<QM31>>,
    pub used: u256,
}

#[generate_trait]
pub impl PreprocessedSamplesImpl of PreprocessedSamplesTrait {
    fn get_and_mark_used(ref self: PreprocessedSamples, idx: u32) -> QM31 {
        let column = *self.values.at(idx);
        assert!(column.len() == 1, "preprocessed column not sampled");
        self.used = self.used | pow2_u256(idx);
        *column.at(0)
    }

    /// Every sampled preprocessed column must have been used by some component.
    fn validate_usage(self: @PreprocessedSamples) {
        let mut idx = 0;
        for column in *self.values {
            let len = (*column).len();
            assert!(len <= 1, "preprocessed column sampled more than once");
            if len == 1 {
                assert!((*self.used & pow2_u256(idx)) != 0, "unused preprocessed sample");
            }
            idx += 1;
        }
    }
}

fn pow2_u256(n: u32) -> u256 {
    let mut r: u256 = 1;
    for _ in 0..n {
        r = r * 2;
    }
    r
}

pub fn m31(v: u32) -> QM31 {
    QM31Trait::from_fixed_array(
        [
            M31Trait::reduce_u32(v), M31Trait::reduce_u32(0), M31Trait::reduce_u32(0),
            M31Trait::reduce_u32(0),
        ],
    )
}

pub fn pow2_qm31(log_size: u32) -> QM31 {
    let mut r: u32 = 1;
    for _ in 0..log_size {
        r = r * 2;
    }
    m31(r)
}

/// Splits `op` into its opcode and the remaining bits.
#[inline]
fn opcode(op: u128) -> (u128, u128) {
    let (rest, code) = DivRem::div_rem(op, NZ_16);
    (code, rest)
}

#[inline]
fn arg(rest: u128) -> (u32, u128) {
    let (next, a) = DivRem::div_rem(rest, NZ_2_20);
    (a.try_into().unwrap(), next)
}

/// Takes the component's columns off the front of `trace` and `interaction`, checks their shape,
/// evaluates the program and folds its constraints into `sum`.
pub fn eval_component(
    program: Span<felt252>,
    ctx: @AirContext,
    instance: @ComponentInstance,
    ref trace: Span<Span<QM31>>,
    ref interaction: Span<Span<QM31>>,
    ref preprocessed: PreprocessedSamples,
    ref sum: QM31,
    random_coeff: QM31,
) {
    let mut program = program;
    let n_trace: u32 = (*program.pop_front().unwrap()).try_into().unwrap();
    let n_interaction: u32 = (*program.pop_front().unwrap()).try_into().unwrap();
    let trace_cols = trace.slice(0, n_trace);
    trace = trace.slice(n_trace, trace.len() - n_trace);
    let interaction_cols = interaction.slice(0, n_interaction);
    interaction = interaction.slice(n_interaction, interaction.len() - n_interaction);
    check_shape(ref program, trace_cols);
    check_shape(ref program, interaction_cols);

    let n_ops: u32 = (*program.pop_front().unwrap()).try_into().unwrap();
    assert!(program.len() == n_ops, "bad component program length");

    let mut regs: Array<QM31> = array![];
    for op_felt in program {
        let op: u128 = (*op_felt).try_into().unwrap();
        let (code, rest) = opcode(op);
        if code == OP_CONSTRAINT {
            let (r, _) = arg(rest);
            sum = sum * random_coeff + *regs.at(r);
            // Keep register numbering aligned with op indices.
            regs.append(Zero::zero());
            continue;
        }
        let value = if code == OP_ADD {
            let (a, rest) = arg(rest);
            let (b, _) = arg(rest);
            *regs.at(a) + *regs.at(b)
        } else if code == OP_MUL {
            let (a, rest) = arg(rest);
            let (b, _) = arg(rest);
            *regs.at(a) * *regs.at(b)
        } else if code == OP_SUB {
            let (a, rest) = arg(rest);
            let (b, _) = arg(rest);
            *regs.at(a) - *regs.at(b)
        } else if code == OP_COL_TRACE {
            let (col, rest) = arg(rest);
            let (pos, _) = arg(rest);
            *(*trace_cols.at(col)).at(pos)
        } else if code == OP_COL_INTERACTION {
            let (col, rest) = arg(rest);
            let (pos, _) = arg(rest);
            *(*interaction_cols.at(col)).at(pos)
        } else if code == OP_PARAM {
            let (kind, rest) = arg(rest);
            let (a, _) = arg(rest);
            param(ctx, instance, ref preprocessed, kind, a)
        } else if code == OP_CONST {
            let (rest, l0) = DivRem::div_rem(rest, NZ_2_31);
            let (rest, l1) = DivRem::div_rem(rest, NZ_2_31);
            let (l3, l2) = DivRem::div_rem(rest, NZ_2_31);
            QM31Trait::from_fixed_array(
                [
                    M31Trait::reduce_u32(l0.try_into().unwrap()),
                    M31Trait::reduce_u32(l1.try_into().unwrap()),
                    M31Trait::reduce_u32(l2.try_into().unwrap()),
                    M31Trait::reduce_u32(l3.try_into().unwrap()),
                ],
            )
        } else if code == OP_SECURE {
            let (a, rest) = arg(rest);
            let (b, rest) = arg(rest);
            let (c, rest) = arg(rest);
            let (d, _) = arg(rest);
            QM31Trait::from_partial_evals([*regs.at(a), *regs.at(b), *regs.at(c), *regs.at(d)])
        } else if code == OP_NEG {
            let (a, _) = arg(rest);
            -*regs.at(a)
        } else {
            assert!(code == OP_INV, "bad opcode");
            let (a, _) = arg(rest);
            (*regs.at(a)).inverse()
        };
        regs.append(value);
    }
}

/// Checks that each column has exactly as many samples as the program expects: two for the
/// listed columns (offsets -1 and 0), one for every other.
fn check_shape(ref program: Span<felt252>, columns: Span<Span<QM31>>) {
    let n_two: u32 = (*program.pop_front().unwrap()).try_into().unwrap();
    let mut next_two: u32 = if n_two > 0 {
        (*program.pop_front().unwrap()).try_into().unwrap()
    } else {
        columns.len()
    };
    let mut seen = 0;
    let mut idx = 0;
    for column in columns {
        let expected = if idx == next_two {
            seen += 1;
            next_two =
                if seen < n_two {
                    (*program.pop_front().unwrap()).try_into().unwrap()
                } else {
                    columns.len()
                };
            2
        } else {
            1
        };
        assert!((*column).len() == expected, "bad mask shape");
        idx += 1;
    }
    assert!(seen == n_two, "bad mask shape");
}

fn param(
    ctx: @AirContext,
    instance: @ComponentInstance,
    ref preprocessed: PreprocessedSamples,
    kind: u32,
    a: u32,
) -> QM31 {
    if kind == PARAM_ALPHA {
        *(*ctx.alpha_powers).at(a)
    } else if kind == PARAM_Z {
        *ctx.z
    } else if kind == PARAM_CLAIMED_SUM {
        *instance.claimed_sum
    } else if kind == PARAM_COLUMN_SIZE {
        pow2_qm31(*instance.log_size)
    } else if kind == PARAM_SEQ_LOG_SIZE {
        // `seq_index` is in the Cairo AIR's canonical order; an AIR with its own order has none.
        assert!((*ctx.preprocessed_map).is_empty(), "no seq columns in this AIR");
        preprocessed.get_and_mark_used(*(*ctx.seq_index).at(*instance.log_size))
    } else if kind == PARAM_PREPROCESSED {
        let map = *ctx.preprocessed_map;
        preprocessed.get_and_mark_used(if map.is_empty() {
            a
        } else {
            *map.at(a)
        })
    } else if kind == PARAM_COLUMN_SIZE_MUL {
        // `a * 2^log_size` reduced modulo P.
        let mut r: u64 = a.into();
        for _ in 0..*instance.log_size {
            r = (r * 2) % 0x7fffffff;
        }
        m31(r.try_into().unwrap())
    } else {
        assert!(kind == PARAM_CLAIM, "bad param kind");
        for entry in *instance.instance_params {
            let (i, v) = *entry;
            if i == a {
                return v;
            }
        }
        let shared = *(*ctx.claim_params).at(a);
        shared
    }
}
