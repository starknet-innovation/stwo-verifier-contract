//! Second pass over the sampled values: evaluate the composition polynomial with the AIR
//! interpreter (component by component), and accumulate the FRI quotient sums that need the
//! sampled values, so the query steps only need the queried rows.
//!
//! Quotient terms follow upstream `pcs/quotients.cairo`: walking trees and columns in order, each
//! sample gets the next power `alpha^i` of the quotient coefficient; a column sampled once adds
//! one term at the OOD point, a column sampled at (prev, oods) adds three: (periodicity point,
//! oods), (prev point, prev), (OOD point, oods). Terms are batched by (column log degree bound,
//! point). For each batch we keep `sum alpha^i Re(v)` and `sum alpha^i Im(v)`.
use core::dict::Felt252Dict;
use core::nullable::{FromNullableResult, match_nullable};
use core::num::traits::{One, Zero};
use core::poseidon::poseidon_hash_span;
use stwo_verifier_core::circle::{CirclePointIndexImpl, CirclePointQM31AddCirclePointM31Trait};
use stwo_verifier_core::fields::Invertible;
use stwo_verifier_core::fields::m31::M31Trait;
use stwo_verifier_core::fields::qm31::{QM31, QM31Serde, QM31Trait};
use stwo_verifier_core::poly::circle::{CanonicCosetImpl, CanonicCosetTrait};
use crate::air::interpreter::{
    AirContext, ComponentInstance, PreprocessedSamples, PreprocessedSamplesTrait, eval_component,
};
use crate::cairo_air::layout::seq_index;
use crate::verifier::samples::chain_column;
use crate::verifier::state::{
    ColumnRun, JobState, JobStateTrait, PHASE_COMPOSITION, PHASE_FRI_COMMIT, hash_serialized,
};

pub const BATCH_PERIODICITY: u32 = 0;
pub const BATCH_PREV: u32 = 1;
pub const BATCH_OODS: u32 = 2;

/// Running sums of one quotient batch.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct QuotientSum {
    pub log_size: u32,
    pub batch: u32,
    pub re: QM31,
    pub im: QM31,
}

/// Constants of one quotient batch, used per query (upstream `PointQuotientConstants`).
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct BatchConstants {
    pub log_size: u32,
    pub batch: u32,
    pub point_x: QM31,
    pub point_y: QM31,
    pub alpha_mul_a_sum: QM31,
    pub alpha_mul_b_sum: QM31,
    /// `-2 * Im(point.y)` as a QM31: `alpha_mul_c = minus_two_c * alpha^i`.
    pub minus_two_c: QM31,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct ComposeState {
    pub started: bool,
    pub next_instance: u32,
    pub instances_hash: felt252,
    /// Next column and running hash of the trace and interaction trees.
    pub trace_column: u32,
    pub trace_hash: felt252,
    pub interaction_column: u32,
    pub interaction_hash: felt252,
    pub sum: QM31,
    pub preprocessed_used: u256,
    /// Next quotient coefficient power for each tree.
    pub alpha_pows: Span<QM31>,
    pub quotient_sums: Span<QuotientSum>,
    /// Per tree, running hash of (log size, number of quotient terms) of each column; the query
    /// steps need it to give each queried value its coefficient.
    pub term_layout_hashes: Span<felt252>,
    /// Hash of the batch constants, set by the last call.
    pub constants_hash: felt252,
}

#[derive(Drop, Serde)]
pub struct ComposeInput {
    /// All preprocessed columns' samples (needed by components in every call).
    pub preprocessed: Span<Span<QM31>>,
    /// The preprocessed tree's column log sizes (first call only, else empty).
    pub preprocessed_layout: Span<ColumnRun>,
    pub instances: Span<(u32, ComponentInstance)>,
    pub trace: Span<Span<QM31>>,
    pub interaction: Span<Span<QM31>>,
    /// The composition tree's samples, in the last call only.
    pub composition: Span<Span<QM31>>,
}

pub fn hash_instances(instances: Span<(u32, ComponentInstance)>) -> felt252 {
    let mut h = 0;
    for entry in instances {
        h = chain_instance(h, entry);
    }
    h
}

fn chain_instance(acc: felt252, entry: @(u32, ComponentInstance)) -> felt252 {
    let mut data = array![acc];
    entry.serialize(ref data);
    poseidon_hash_span(data.span())
}

fn chain_term_layout(acc: felt252, log_size: u32, n_terms: u32) -> felt252 {
    poseidon_hash_span([acc, log_size.into(), n_terms.into()].span())
}

pub fn initial_compose_state() -> ComposeState {
    ComposeState {
        started: false,
        next_instance: 0,
        instances_hash: 0,
        trace_column: 0,
        trace_hash: 0,
        interaction_column: 0,
        interaction_hash: 0,
        sum: Zero::zero(),
        preprocessed_used: 0,
        alpha_pows: [].span(),
        quotient_sums: [].span(),
        term_layout_hashes: [0, 0, 0, 0].span(),
        constants_hash: 0,
    }
}

/// Accumulates quotient sums in a dictionary keyed by `log_size * 3 + batch`.
#[derive(Destruct)]
struct Sums {
    re: Felt252Dict<Nullable<QM31>>,
    im: Felt252Dict<Nullable<QM31>>,
    keys: Felt252Dict<bool>,
}

fn add_term(ref sums: Sums, log_size: u32, batch: u32, coeff: QM31, value: QM31) {
    // The sums are saved for log sizes below 32 only.
    assert!(log_size < 32, "log size out of range");
    let key: felt252 = (log_size * 3 + batch).into();
    let [a, b, c, d] = value.to_fixed_array();
    let zero = M31Trait::reduce_u32(0);
    let re = QM31Trait::from_fixed_array([a, b, zero, zero]);
    let im = QM31Trait::from_fixed_array([c, d, zero, zero]);
    let prev_re = match match_nullable(sums.re.get(key)) {
        FromNullableResult::Null => Zero::zero(),
        FromNullableResult::NotNull(v) => v.unbox(),
    };
    let prev_im = match match_nullable(sums.im.get(key)) {
        FromNullableResult::Null => Zero::zero(),
        FromNullableResult::NotNull(v) => v.unbox(),
    };
    sums.re.insert(key, NullableTrait::new(prev_re + coeff * re));
    sums.im.insert(key, NullableTrait::new(prev_im + coeff * im));
    sums.keys.insert(key, true);
}

/// Adds a column's quotient terms; returns the next coefficient power and the number of terms.
fn add_column(
    ref sums: Sums, log_size: u32, column: Span<QM31>, alpha_pow: QM31, alpha: QM31,
) -> (QM31, u32) {
    let mut p = alpha_pow;
    if column.len() == 1 {
        add_term(ref sums, log_size, BATCH_OODS, p, *column.at(0));
        return (p * alpha, 1);
    }
    if column.len() == 2 {
        let prev = *column.at(0);
        let oods = *column.at(1);
        add_term(ref sums, log_size, BATCH_PERIODICITY, p, oods);
        p = p * alpha;
        add_term(ref sums, log_size, BATCH_PREV, p, prev);
        p = p * alpha;
        add_term(ref sums, log_size, BATCH_OODS, p, oods);
        return (p * alpha, 3);
    }
    assert!(column.is_empty(), "unexpected number of samples");
    (p, 0)
}

fn pow(base: QM31, exp: u32) -> QM31 {
    let mut result: QM31 = One::one();
    let mut b = base;
    let mut e = exp;
    while e != 0 {
        if e % 2 == 1 {
            result = result * b;
        }
        b = b * b;
        e = e / 2;
    }
    result
}

/// Runs the next chunk of components. `programs[id]` is the program of component `id`.
pub fn compose(
    state: JobState,
    compose_state: ComposeState,
    input: ComposeInput,
    programs: Span<Span<felt252>>,
    instances_total: u32,
) -> (JobState, ComposeState, Span<BatchConstants>) {
    assert!(state.phase == PHASE_COMPOSITION, "wrong phase");
    let mut cs = compose_state;
    let samples = state.samples;
    let alpha = samples.quotient_coeff;
    assert!(
        chain_columns(0, input.preprocessed) == *samples.tree_hashes.at(0),
        "preprocessed samples differ from the mixed ones",
    );

    let mut sums = Sums {
        re: Default::default(), im: Default::default(), keys: Default::default(),
    };
    for entry in cs.quotient_sums {
        let key: felt252 = (*entry.log_size * 3 + *entry.batch).into();
        sums.re.insert(key, NullableTrait::new(*entry.re));
        sums.im.insert(key, NullableTrait::new(*entry.im));
        sums.keys.insert(key, true);
    }
    let mut layout_hashes: Array<felt252> = array![];
    for h in cs.term_layout_hashes {
        layout_hashes.append(*h);
    }
    let mut lh0 = *layout_hashes.at(0);
    let mut lh1 = *layout_hashes.at(1);
    let mut lh2 = *layout_hashes.at(2);
    let mut lh3 = *layout_hashes.at(3);

    // First call: the preprocessed tree's quotient terms.
    let mut alpha_pows: Array<QM31> = array![];
    if !cs.started {
        assert!(
            hash_serialized(@input.preprocessed_layout) == *state.layout_hashes.at(0),
            "preprocessed layout differs from the claim",
        );
        let mut p: QM31 = One::one();
        let mut runs = input.preprocessed_layout;
        let mut run = *runs.pop_front().expect('empty preprocessed layout');
        let mut left = run.count;
        for column in input.preprocessed {
            if left == 0 {
                run = *runs.pop_front().expect('preprocessed layout too short');
                left = run.count;
            }
            let (next, n_terms) = add_column(ref sums, run.log_size, *column, p, alpha);
            p = next;
            lh0 = chain_term_layout(lh0, run.log_size, n_terms);
            left -= 1;
        }
        assert!(left == 0 && runs.is_empty(), "preprocessed layout mismatch");
        let t = samples.tree_samples;
        alpha_pows.append(p);
        alpha_pows.append(pow(alpha, *t.at(0)));
        alpha_pows.append(pow(alpha, *t.at(0) + *t.at(1)));
        alpha_pows.append(pow(alpha, *t.at(0) + *t.at(1) + *t.at(2)));
        cs.started = true;
    } else {
        for p in cs.alpha_pows {
            alpha_pows.append(*p);
        }
    }
    let mut p1 = *alpha_pows.at(1);
    let mut p2 = *alpha_pows.at(2);
    let mut p3 = *alpha_pows.at(3);

    // Components.
    let ctx = AirContext {
        alpha_powers: stwo_constraint_framework::LookupElementsImpl::from_z_alpha(
            state.lookup_z, state.lookup_alpha,
        )
            .alpha_powers
            .span(),
        z: state.lookup_z,
        claim_params: state.claim_params,
        seq_index: seq_index(),
        preprocessed_map: state.preprocessed_map,
    };
    let mut preprocessed = PreprocessedSamples {
        values: input.preprocessed, used: cs.preprocessed_used,
    };
    let mut trace = input.trace;
    let mut interaction = input.interaction;
    for entry in input.instances {
        cs.instances_hash = chain_instance(cs.instances_hash, entry);
        cs.next_instance += 1;
        let (id, instance) = *entry;
        let trace_before = trace;
        let interaction_before = interaction;
        eval_component(
            *programs.at(id),
            @ctx,
            @instance,
            ref trace,
            ref interaction,
            ref preprocessed,
            ref cs.sum,
            state.composition_coeff,
        );
        let n_trace = trace_before.len() - trace.len();
        let n_interaction = interaction_before.len() - interaction.len();
        for column in trace_before.slice(0, n_trace) {
            cs.trace_hash = chain_column(cs.trace_hash, *column);
            let (next, n_terms) = add_column(ref sums, instance.log_size, *column, p1, alpha);
            p1 = next;
            lh1 = chain_term_layout(lh1, instance.log_size, n_terms);
        }
        for column in interaction_before.slice(0, n_interaction) {
            cs.interaction_hash = chain_column(cs.interaction_hash, *column);
            let (next, n_terms) = add_column(ref sums, instance.log_size, *column, p2, alpha);
            p2 = next;
            lh2 = chain_term_layout(lh2, instance.log_size, n_terms);
        }
        cs.trace_column += n_trace;
        cs.interaction_column += n_interaction;
    }
    assert!(trace.is_empty() && interaction.is_empty(), "samples left over after components");
    cs.preprocessed_used = preprocessed.used;

    // Composition tree (last call).
    let last = cs.next_instance == instances_total;
    if last {
        assert!(input.composition.len() == 8, "composition samples expected in the last call");
        let mut h3 = 0;
        for column in input.composition {
            h3 = chain_column(h3, *column);
            let (next, n_terms) = add_column(
                ref sums, state.trace_log_degree_bound, *column, p3, alpha,
            );
            p3 = next;
            lh3 = chain_term_layout(lh3, state.trace_log_degree_bound, n_terms);
        }
        assert!(h3 == *samples.tree_hashes.at(3), "composition samples differ");
    } else {
        assert!(input.composition.is_empty(), "composition samples only in the last call");
    }

    // Save the sums back, in ascending key order.
    let mut out_sums: Array<QuotientSum> = array![];
    for key in 0..(32_u32 * 3) {
        let k: felt252 = key.into();
        if sums.keys.get(k) {
            let re = sums.re.get(k).deref();
            let im = sums.im.get(k).deref();
            out_sums.append(QuotientSum { log_size: key / 3, batch: key % 3, re, im });
        }
    }
    cs.quotient_sums = out_sums.span();
    cs.alpha_pows = array![*alpha_pows.at(0), p1, p2, p3].span();
    cs.term_layout_hashes = array![lh0, lh1, lh2, lh3].span();

    if !last {
        return (state, cs, [].span());
    }

    // Everything seen: check the composition and the trees, then build the batch constants.
    assert!(cs.instances_hash == state.instances_hash, "instances differ from the claim");
    assert!(cs.trace_column == *state.tree_columns.at(1), "trace column count mismatch");
    assert!(
        cs.interaction_column == *state.tree_columns.at(2), "interaction column count mismatch",
    );
    assert!(cs.trace_hash == *samples.tree_hashes.at(1), "trace samples differ");
    assert!(cs.interaction_hash == *samples.tree_hashes.at(2), "interaction samples differ");
    preprocessed.validate_usage();
    let oods = state.oods_point();
    let vanishing = CanonicCosetImpl::new(state.trace_log_degree_bound).eval_vanishing(oods);
    assert!(samples.composition_eval == cs.sum * vanishing.inverse(), "OODS composition mismatch");

    let constants = batch_constants(@state, cs.quotient_sums);
    cs.constants_hash = hash_serialized(@constants);
    let mut state = state;
    state.phase = PHASE_FRI_COMMIT;
    (state, cs, constants)
}

fn chain_columns(acc: felt252, columns: Span<Span<QM31>>) -> felt252 {
    let mut h = acc;
    for c in columns {
        h = chain_column(h, *c);
    }
    h
}

/// Turns the running sums into upstream's per-batch quotient constants.
fn batch_constants(state: @JobState, sums: Span<QuotientSum>) -> Span<BatchConstants> {
    let log_blowup = *state.config.fri_config.log_blowup_factor;
    let lifting_log_size = *state.trace_log_degree_bound + log_blowup;
    let lifting_step = CanonicCosetImpl::new(lifting_log_size).coset.step.mul(1).to_point();
    let trace_step = CanonicCosetImpl::new(*state.trace_log_degree_bound)
        .coset
        .step
        .mul(1)
        .to_point();
    let oods = state.oods_point();
    let prev = oods.add_circle_point_m31(-trace_step);
    let zero = M31Trait::reduce_u32(0);
    let mut out = array![];
    for s in sums {
        let point = if *s.batch == BATCH_OODS {
            oods
        } else if *s.batch == BATCH_PREV {
            prev
        } else {
            // oods + lifting_step doubled (log_blowup + log_size) times.
            let mut g = lifting_step;
            for _ in 0..(log_blowup + *s.log_size) {
                g = g + g;
            }
            oods.add_circle_point_m31(g)
        };
        let [re_a, re_b, im_a, im_b] = point.y.to_fixed_array();
        assert!(point.y != point.y.complex_conjugate(), "degenerate quotient point");
        let re_py = QM31Trait::from_fixed_array([re_a, re_b, zero, zero]);
        let im_py = QM31Trait::from_fixed_array([im_a, im_b, zero, zero]);
        let c = QM31Trait::from_fixed_array([zero, zero, im_a, im_b]);
        let minus_two_c = -(c + c);
        let c_re_sum = minus_two_c * *s.re;
        let c_im_sum = minus_two_c * *s.im;
        let alpha_mul_a_sum = c_im_sum * im_py.inverse();
        let alpha_mul_b_sum = c_re_sum - alpha_mul_a_sum * re_py;
        out
            .append(
                BatchConstants {
                    log_size: *s.log_size,
                    batch: *s.batch,
                    point_x: point.x,
                    point_y: point.y,
                    alpha_mul_a_sum,
                    alpha_mul_b_sum,
                    minus_two_c,
                },
            );
    }
    out.span()
}
