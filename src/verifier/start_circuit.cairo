//! First step for a proof of a stwo-circuits circuit (the recursion AIR): everything up to the
//! out-of-domain point, as in upstream's `verify_circuit` and `verify` (proving@5a7c5ed,
//! `stwo_cairo_verifier/crates/circuit_air/src/lib.cairo`). The later steps are the same as for
//! the Cairo AIR; the circuit's component programs follow the Cairo AIR's in the AIR data.
//!
//! Upstream hardcodes the circuit (component log sizes, preprocessed layout, FRI config) per
//! circuit. Here the proof gives the variable component log sizes and the FRI config (at least
//! `MIN_SECURITY_BITS`); the preprocessed layout follows from the log sizes. The circuit hash
//! `blake2s(log_blowup_factor ‖ component_log_sizes ‖ preprocessed_root)` identifies the
//! circuit and goes into the fact, so a consumer accepts a fact only for the circuit it expects.
//!
//! Fact: `recursion::circuit_fact(circuit_hash, output words)`, `poseidon(program_hash,
//! output_hash)` as for Cairo programs, with `program_hash = poseidon('stwo_circuit',
//! circuit_hash words)` and `output_hash = poseidon(output words)`. Upstream's verification output,
//! `blake2s(circuit_hash ‖ output words)`, is recomputable from the same values.
use core::dict::{Felt252Dict, Felt252DictTrait};
use core::num::traits::Zero;
use core::poseidon::poseidon_hash_span;
use stwo_constraint_framework::{LookupElementsImpl, LookupElementsTrait};
use stwo_verifier_core::Hash;
use stwo_verifier_core::channel::{Channel, ChannelTrait};
use stwo_verifier_core::circle::ChannelGetRandomCirclePointImpl;
use stwo_verifier_core::fields::Invertible;
use stwo_verifier_core::fields::m31::{M31, M31Trait, P_U32};
use stwo_verifier_core::fields::qm31::{QM31, QM31Serde, QM31Trait};
use stwo_verifier_core::pcs::{PcsConfig, PcsConfigTrait};
use stwo_verifier_utils::blake2s::hash_u32s;
use crate::air::interpreter::ComponentInstance;
use crate::circuit_air::layout::{
    FIRST_COMPONENT_ID, FIXED_LOG_SIZES, N_COMPONENTS, N_INTERACTION_COLUMNS, N_RELATIONS,
    N_TRACE_COLUMNS, N_VARIABLE, PREPROCESSED_OWNER, RELATION_USES,
};
use crate::recursion::{circuit_output_hash, circuit_program_hash};
use crate::verifier::start::{MIN_SECURITY_BITS, StartOutput, max, runs};
use crate::verifier::state::{ColumnRun, JobState, PHASE_MIX_SAMPLES, SamplesState, hash_serialized};

/// Upstream's `INTERACTION_POW_BITS` for circuit proofs.
pub const INTERACTION_POW_BITS: u32 = 20;
/// Relation id of the circuit's `Gate` relation (upstream `relations.cairo`).
const GATE_RELATION_ID: u32 = 378353459;
/// Variable index of the public input `u`; the public outputs follow it.
const U_VAR_IDX: u32 = 2;
const N_COMPOSITION_COLUMNS: u32 = 8;
const U16_SHIFT: u32 = 0x10000;

/// A circuit proof as upstream's Cairo verifier reads it (`stwo_circuit_air::CircuitProof`, the
/// root format). Its log sizes are not in the proof: upstream hardcodes them per circuit.
#[derive(Drop, Serde)]
pub struct CircuitProof {
    /// `claim.public_data.output_values`.
    pub output_values: Array<QM31>,
    pub interaction_pow: u64,
    /// `interaction_claim.claimed_sum`, one per component.
    pub claimed_sums: [QM31; 11],
    pub stark_proof: stwo_verifier_core::verifier::StarkProof,
    pub channel_salt: u32,
}

#[derive(Drop, Serde)]
pub struct CircuitStartInput {
    /// The circuit's public outputs (upstream `CircuitClaim`), each a u32 word as
    /// `(low u16, high u16, 0, 0)`.
    pub output_values: Span<QM31>,
    /// Log sizes of the first `N_VARIABLE` components (eq, qm31_ops, triple_xor, m_31_to_u_32,
    /// blake_g_gate); the others are fixed.
    pub component_log_sizes: Span<u32>,
    pub interaction_pow: u64,
    /// Each component's claimed sum, in component order (upstream `CircuitInteractionClaim`).
    pub claimed_sums: Span<QM31>,
    pub config: PcsConfig,
    /// Roots of the preprocessed, trace, interaction and composition trees.
    pub commitments: Span<Hash>,
    pub channel_salt: u32,
}

pub fn start_circuit(input: CircuitStartInput) -> StartOutput {
    let CircuitStartInput {
        output_values,
        component_log_sizes,
        interaction_pow,
        claimed_sums,
        config,
        commitments,
        channel_salt,
    } = input;
    assert!(config.security_bits() >= MIN_SECURITY_BITS, "security bits too low");
    assert!(claimed_sums.len() == N_COMPONENTS, "expected a claimed sum per component");
    let log_sizes = all_log_sizes(component_log_sizes);
    check_relation_uses(log_sizes);
    let output_words = output_words(output_values);
    let [pp_root, trace_root, interaction_root, composition_root] = (*commitments
        .try_into()
        .expect('expected 4 commitments'))
        .unbox();
    let log_blowup = config.fri_config.log_blowup_factor;
    // The range the Cairo AIR accepts (its preprocessed roots exist for these).
    assert!(log_blowup >= 1 && log_blowup <= 5, "unsupported log blowup factor");

    let mut channel: Channel = Default::default();
    channel.mix_felts([M31Trait::reduce_u32(channel_salt).into()].span());
    config.mix_into(ref channel);

    // Preprocessed tree, then the circuit hash and the claim.
    let (pp_sizes, preprocessed_map) = preprocessed_layout(log_sizes);
    channel.mix_commitment(pp_root);
    let circuit_hash = circuit_hash(log_blowup, log_sizes, pp_root);
    channel.mix_commitment(circuit_hash);
    channel.mix_felts(output_values);

    // Trace, interaction proof of work, lookup elements and the logup sum.
    channel.mix_commitment(trace_root);
    assert!(
        channel.verify_pow_nonce(INTERACTION_POW_BITS, interaction_pow),
        "interaction proof of work failed",
    );
    channel.mix_u64(interaction_pow);
    let lookup = LookupElementsImpl::draw(ref channel);
    assert!(lookup_sum(@lookup, claimed_sums, output_values).is_zero(), "logup sum is not zero");
    channel.mix_felts(claimed_sums);
    channel.mix_commitment(interaction_root);

    let (trace_sizes, interaction_sizes) = column_log_sizes(log_sizes);
    // Upstream's trace log degree bound is the largest preprocessed column; every component owns
    // preprocessed columns of its own size, so it is also the largest trace column.
    let trace_log_degree_bound = max(pp_sizes);
    assert!(
        max(trace_sizes) == trace_log_degree_bound
            && max(interaction_sizes) == trace_log_degree_bound,
        "trace heights differ",
    );
    let trace_lde = log_blowup + trace_log_degree_bound;
    // Upstream `fri_answers`: the evaluation domain must fit in the circle group of order 2^31.
    assert!(trace_lde <= 31, "evaluation domain too large");

    let composition_coeff = channel.draw_secure_felt();
    channel.mix_commitment(composition_root);
    let oods = channel.get_random_point();

    let layout = array![
        runs(pp_sizes), runs(trace_sizes), runs(interaction_sizes),
        array![ColumnRun { log_size: trace_log_degree_bound, count: N_COMPOSITION_COLUMNS }].span(),
    ]
        .span();
    let instances = instances(log_sizes, claimed_sums);

    let program_hash = circuit_program_hash(circuit_hash.hash.unbox());
    let output_hash = circuit_output_hash(output_words);

    let state = JobState {
        phase: PHASE_MIX_SAMPLES,
        channel,
        config,
        fact: poseidon_hash_span([program_hash, output_hash].span()),
        roots: commitments,
        trace_log_degree_bound,
        layout_hashes: array![
            hash_serialized(layout.at(0)), hash_serialized(layout.at(1)),
            hash_serialized(layout.at(2)), hash_serialized(layout.at(3)),
        ]
            .span(),
        tree_columns: array![
            pp_sizes.len(), trace_sizes.len(), interaction_sizes.len(), N_COMPOSITION_COLUMNS,
        ]
            .span(),
        tree_heights: array![trace_lde, trace_lde, trace_lde, trace_lde].span(),
        instances_hash: crate::verifier::compose::hash_instances(instances.span()),
        n_instances: instances.len(),
        lookup_z: lookup.z,
        lookup_alpha: lookup.alpha,
        claim_params: [].span(),
        preprocessed_map,
        composition_coeff,
        oods_x: oods.x,
        oods_y: oods.y,
        samples: SamplesState {
            tree: 0,
            column: 0,
            blake_state: [].span(),
            blake_byte_count: 0,
            blake_buffer: [].span(),
            running_hash: 0,
            tree_hashes: [].span(),
            running_samples: 0,
            tree_samples: [].span(),
            composition_eval: Zero::zero(),
            quotient_coeff: Zero::zero(),
        },
    };
    StartOutput { state, program_hash, output_hash, layout }
}

/// The circuit's component instances, in composition order. `log_sizes`: every component's.
pub fn instances(
    log_sizes: Span<u32>, claimed_sums: Span<QM31>,
) -> Array<(u32, ComponentInstance)> {
    let mut out = array![];
    for k in 0..N_COMPONENTS {
        out
            .append(
                (
                    FIRST_COMPONENT_ID + k,
                    ComponentInstance {
                        log_size: *log_sizes.at(k),
                        claimed_sum: *claimed_sums.at(k),
                        instance_params: [].span(),
                    },
                ),
            );
    }
    out
}

/// Every component's log size: the proof's for the variable ones, then the fixed ones.
pub fn all_log_sizes(variable: Span<u32>) -> Span<u32> {
    assert!(variable.len() == N_VARIABLE, "expected a log size per variable component");
    let fixed = FIXED_LOG_SIZES.span();
    let mut out = array![];
    for k in 0..N_COMPONENTS {
        if k < N_VARIABLE {
            let log_size = *variable.at(k);
            // Log sizes go into one byte of the circuit hash, and 2^log_size into a u64.
            assert!(log_size > 0 && log_size < 32, "bad component log size");
            out.append(log_size);
        } else {
            out.append(*fixed.at(k));
        }
    }
    out.span()
}

/// Upstream `verify_claim`: each relation is used fewer than P times in all.
fn check_relation_uses(log_sizes: Span<u32>) {
    for r in 0..N_RELATIONS {
        let mut total: u64 = 0;
        for entry in RELATION_USES.span() {
            let (component, relation, uses) = *entry;
            if relation == r {
                total += uses.into() * pow2_u64(*log_sizes.at(component));
            }
        }
        assert!(total < P_U32.into(), "A relation has more than P-1 uses");
    }
}

fn pow2_u64(n: u32) -> u64 {
    let mut r: u64 = 1;
    for _ in 0..n {
        r *= 2;
    }
    r
}

/// The u32 words of the outputs, each given as `(low u16, high u16, 0, 0)`.
fn output_words(output_values: Span<QM31>) -> Span<u32> {
    let mut words = array![];
    for value in output_values {
        let [lo, hi, c2, c3] = (*value).to_fixed_array();
        let lo: u32 = lo.into();
        let hi: u32 = hi.into();
        let c2: u32 = c2.into();
        let c3: u32 = c3.into();
        assert!(
            lo < U16_SHIFT && hi < U16_SHIFT && c2 == 0 && c3 == 0,
            "circuit output value is not a packed u32",
        );
        words.append(lo + hi * U16_SHIFT);
    }
    words.span()
}

/// The preprocessed tree's column log sizes (each column has its owner component's log size,
/// stably sorted by log size, as upstream commits them), and for each column in canonical order
/// its position in the tree.
fn preprocessed_layout(log_sizes: Span<u32>) -> (Span<u32>, Span<u32>) {
    let owners = PREPROCESSED_OWNER.span();
    let n = owners.len();
    let mut sizes: Array<u32> = array![];
    for owner in owners {
        sizes.append(*log_sizes.at(*owner));
    }
    // Stable sort by log size: for each distinct size in increasing order, its columns in
    // canonical order.
    let mut position: Felt252Dict<u32> = Default::default();
    let mut tree_sizes: Array<u32> = array![];
    let mut placed = 0;
    let mut current: u32 = 0;
    while placed < n {
        let mut next: u32 = 0xffffffff;
        for i in 0..n {
            let s = *sizes.at(i);
            if s == current {
                position.insert(i.into(), placed);
                tree_sizes.append(s);
                placed += 1;
            } else if s > current && s < next {
                next = s;
            }
        }
        current = next;
    }
    let mut map: Array<u32> = array![];
    for i in 0..n {
        map.append(position.get(i.into()));
    }
    (tree_sizes.span(), map.span())
}

/// `blake2s(log_blowup_factor ‖ component_log_sizes ‖ preprocessed_root)`, one byte per value,
/// little-endian (upstream `circuit_hash.cairo`).
fn circuit_hash(log_blowup: u32, log_sizes: Span<u32>, preprocessed_root: Hash) -> Hash {
    let mut bytes = array![log_blowup];
    for s in log_sizes {
        bytes.append(*s);
    }
    let mut bytes = bytes.span();
    let mut words = array![];
    while let Some(boxed) = bytes.multi_pop_front::<4>() {
        let [b0, b1, b2, b3] = boxed.unbox();
        words.append(b0 + b1 * 0x100 + b2 * 0x10000 + b3 * 0x1000000);
    }
    assert!(bytes.is_empty(), "circuit config is not a whole number of words");
    let [r0, r1, r2, r3, r4, r5, r6, r7] = preprocessed_root.hash.unbox();
    words.append_span([r0, r1, r2, r3, r4, r5, r6, r7].span());
    Hash { hash: hash_u32s(words.span()) }
}

/// Upstream `lookup_sum`: the claimed sums, plus the `u` input and the public outputs yielded to
/// the `Gate` relation. Zero for a valid proof.
fn lookup_sum(
    lookup: @stwo_constraint_framework::CommonLookupElements,
    claimed_sums: Span<QM31>,
    output_values: Span<QM31>,
) -> QM31 {
    let mut sum: QM31 = Zero::zero();
    for s in claimed_sums {
        sum = sum + *s;
    }
    let gate = m31(GATE_RELATION_ID);
    sum = sum
        + lookup.combine([gate, m31(U_VAR_IDX), m31(0), m31(0), m31(1), m31(0)].span()).inverse();
    let mut addr = U_VAR_IDX + 1;
    for value in output_values {
        let [a, b, c, d] = (*value).to_fixed_array();
        sum = sum + lookup.combine([gate, m31(addr), a, b, c, d].span()).inverse();
        addr += 1;
    }
    sum
}

/// Trace and interaction column log sizes, in component order.
fn column_log_sizes(log_sizes: Span<u32>) -> (Span<u32>, Span<u32>) {
    let mut trace = array![];
    let mut interaction = array![];
    for k in 0..N_COMPONENTS {
        let s = *log_sizes.at(k);
        for _ in 0..*N_TRACE_COLUMNS.span().at(k) {
            trace.append(s);
        }
        for _ in 0..*N_INTERACTION_COLUMNS.span().at(k) {
            interaction.append(s);
        }
    }
    (trace.span(), interaction.span())
}

fn m31(v: u32) -> M31 {
    M31Trait::reduce_u32(v)
}
