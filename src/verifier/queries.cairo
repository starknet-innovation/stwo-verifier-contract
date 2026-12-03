//! After the samples: FRI commitment and query sampling, then per batch of queries the queried
//! rows (Merkle leaves and FRI answers), then the Merkle walks of the four trees, then the FRI
//! layers. Follows upstream `CommitmentSchemeVerifier::verify_values` and `fri.cairo`.
use core::dict::Felt252Dict;
use core::num::traits::Zero;
use core::poseidon::poseidon_hash_span;
use stwo_verifier_core::Hash;
use stwo_verifier_core::channel::ChannelTrait;
use stwo_verifier_core::circle::{CirclePoint, CosetImpl};
use stwo_verifier_core::fields::BatchInvertible;
use stwo_verifier_core::fields::cm31::MulByCM31Trait;
use stwo_verifier_core::fields::m31::{M31, MulByM31Trait};
use stwo_verifier_core::fields::qm31::{
    PackedUnreducedQM31, PackedUnreducedQM31Trait, QM31, QM31Serde, QM31Trait,
    to_packed_unreduced_qm31,
};
use stwo_verifier_core::fri::{
    LOG_PACKED_LEAF_SIZE, SparseEvaluationImpl, compute_decommitment_positions_and_rebuild_evals,
};
use stwo_verifier_core::pcs::verifier::{MIN_POW_BITS, prepare_preprocessed_query_positions};
use stwo_verifier_core::poly::circle::{CanonicCosetImpl, CanonicCosetTrait, CircleDomainImpl};
use stwo_verifier_core::poly::line::{LineDomainImpl, LinePoly};
use stwo_verifier_core::queries::{Queries, QueriesImpl};
use stwo_verifier_core::utils::{bit_reverse_index, pow2};
use crate::verifier::compose::BatchConstants;
use crate::verifier::fold::{fold_circle, fold_line};
use crate::verifier::merkle::{MerkleProgress, hash_leaf, merkle_continue, merkle_start};
use crate::verifier::packing::unpack_m31s;
use crate::verifier::state::{
    JobState, PHASE_DONE, PHASE_FRI_COMMIT, PHASE_FRI_LAYERS, PHASE_MERKLE, PHASE_QUERY_ROWS,
    hash_serialized,
};

/// Columns of one tree with the same log size and number of quotient terms, in column order.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct TermRun {
    pub log_size: u32,
    pub n_terms: u32,
    pub count: u32,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct QueryState {
    pub first_alpha: QM31,
    pub inner_alphas: Span<QM31>,
    pub inner_fold_steps: Span<u32>,
    /// FRI layer roots: first layer, then inner layers.
    pub layer_roots: Span<Hash>,
    pub last_layer_value: QM31,
    pub positions: Span<u32>,
    /// Hashes of the batch constants and of each tree's term layout (checked when supplied).
    pub constants_hash: felt252,
    pub term_layout_hashes: Span<felt252>,
    /// Queried rows: next query, and running hashes of each tree's leaves and of the answers.
    pub next_query: u32,
    pub leaf_hashes: Span<felt252>,
    pub answers_hash: felt252,
    /// Merkle walks: index of the current one (0..4 trees, then 4 + FRI layer), its progress.
    pub merkle_index: u32,
    pub merkle: MerkleProgress,
    /// FRI layers: positions and evaluations to check at the next layer.
    pub layer_positions: Span<u32>,
    pub layer_evals: Span<QM31>,
}

fn chain_leaf(acc: felt252, pos: u32, hash: Hash) -> felt252 {
    let mut data = array![acc, pos.into()];
    hash.serialize(ref data);
    poseidon_hash_span(data.span())
}

fn chain_answer(acc: felt252, pos: u32, answer: QM31) -> felt252 {
    let [a, b, c, d] = answer.to_fixed_array();
    poseidon_hash_span([acc, pos.into(), a.into(), b.into(), c.into(), d.into()].span())
}

pub fn chain_term_runs(runs: Span<TermRun>) -> felt252 {
    let mut h = 0;
    for run in runs {
        for _ in 0..*run.count {
            h = poseidon_hash_span([h, (*run.log_size).into(), (*run.n_terms).into()].span());
        }
    }
    h
}

fn lifting_log_size(state: @JobState) -> u32 {
    *state.trace_log_degree_bound + *state.config.fri_config.log_blowup_factor
}

/// FRI commitment (upstream `FriVerifierImpl::commit`), proof of work and query sampling.
pub fn fri_commit(
    state: JobState,
    constants: Span<BatchConstants>,
    term_layout_hashes: Span<felt252>,
    layer_roots: Span<Hash>,
    last_layer_poly: LinePoly,
    pow_nonce: u64,
) -> (JobState, QueryState) {
    assert!(state.phase == PHASE_FRI_COMMIT, "wrong phase");
    let mut channel = state.channel;
    let config = state.config.fri_config;
    let log_bound = state.trace_log_degree_bound;
    assert!(layer_roots.len() >= 2, "expected a first layer and inner layers");

    channel.mix_commitment(*layer_roots.at(0));
    let first_alpha = channel.draw_secure_felt();
    let n_inner = layer_roots.len() - 1;
    let mut inner_alphas = array![];
    let mut inner_fold_steps = array![];
    let mut layer_log_bound = log_bound - config.fold_step;
    for i in 0..n_inner {
        channel.mix_commitment(*layer_roots.at(i + 1));
        let fold_step = if i == n_inner - 1 {
            let remaining = layer_log_bound - config.log_last_layer_degree_bound;
            assert!(
                1 <= remaining && remaining <= config.fold_step, "invalid number of FRI layers",
            );
            remaining
        } else {
            config.fold_step
        };
        inner_alphas.append(channel.draw_secure_felt());
        inner_fold_steps.append(fold_step);
        layer_log_bound -= fold_step;
    }
    assert!(layer_log_bound == config.log_last_layer_degree_bound, "invalid number of FRI layers");
    assert!(
        last_layer_poly.log_size == config.log_last_layer_degree_bound, "invalid last layer degree",
    );
    channel.mix_felts(last_layer_poly.coeffs.span());
    assert!(last_layer_poly.coeffs.len() == 1, "last layer must be a constant");
    let last_layer_value = *last_layer_poly.coeffs.at(0);

    assert!(state.config.pow_bits >= MIN_POW_BITS, "too few proof of work bits");
    assert!(channel.verify_pow_nonce(state.config.pow_bits, pow_nonce), "proof of work failed");
    channel.mix_u64(pow_nonce);
    let queries = QueriesImpl::generate(
        ref channel, log_bound + config.log_blowup_factor, config.n_queries,
    );

    let qs = QueryState {
        first_alpha,
        inner_alphas: inner_alphas.span(),
        inner_fold_steps: inner_fold_steps.span(),
        layer_roots,
        last_layer_value,
        positions: queries.positions,
        constants_hash: hash_serialized(@constants),
        term_layout_hashes,
        next_query: 0,
        leaf_hashes: [0, 0, 0, 0].span(),
        answers_hash: 0,
        merkle_index: 0,
        merkle: MerkleProgress { root: *state.roots.at(0), queue: [].span(), done: false },
        layer_positions: [].span(),
        layer_evals: [].span(),
    };
    let mut state = state;
    state.channel = channel;
    state.phase = PHASE_QUERY_ROWS;
    (state, qs)
}

/// One queried row: the values of every tree at the query position, in the tree's row order,
/// packed 8 per felt (`packing::pack_m31s`).
#[derive(Drop, Serde)]
pub struct QueryRow {
    pub trees: Span<Span<felt252>>,
}

/// Leaf hashes and FRI answers for the next queries; returns the answers, which the caller
/// passes back when opening the first FRI layer. `term_runs[t]` is tree `t`'s column layout
/// (log size and number of quotient terms per column, in column order).
pub fn query_rows(
    state: JobState,
    qs: QueryState,
    constants: Span<BatchConstants>,
    term_runs: Span<Span<TermRun>>,
    rows: Span<QueryRow>,
) -> (JobState, QueryState, Span<QM31>) {
    assert!(state.phase == PHASE_QUERY_ROWS, "wrong phase");
    assert!(hash_serialized(@constants) == qs.constants_hash, "batch constants differ");
    for t in 0..4_u32 {
        assert!(
            chain_term_runs(*term_runs.at(t)) == *qs.term_layout_hashes.at(t),
            "term layout differs",
        );
    }
    let mut qs = qs;
    let alpha = state.samples.quotient_coeff;
    let lifting = lifting_log_size(@state);
    let domain = CanonicCosetImpl::new(lifting).circle_domain();
    let pp_height = *state.tree_heights.at(0);

    // Per tree: runs sorted by log size (the row order), with the coefficient power of each
    // run's first column (the power order is the column order).
    let mut sorted: Array<Span<(TermRun, QM31)>> = array![];
    let mut first_power: QM31 = core::num::traits::One::one();
    for t in 0..4_u32 {
        let (runs, next) = runs_with_powers(*term_runs.at(t), first_power, alpha);
        first_power = next;
        sorted.append(sort_by_log_size(runs));
    }
    let coeffs = term_coefficients(sorted.span(), constants, alpha);
    let log_sizes = present_log_sizes(sorted.span(), constants);

    let mut leaf_hashes: Array<felt252> = array![];
    for h in qs.leaf_hashes {
        leaf_hashes.append(*h);
    }
    let mut l0 = *leaf_hashes.at(0);
    let mut l1 = *leaf_hashes.at(1);
    let mut l2 = *leaf_hashes.at(2);
    let mut l3 = *leaf_hashes.at(3);
    let mut answers: Array<QM31> = array![];

    for row in rows {
        let pos = *qs.positions.at(qs.next_query);
        qs.next_query += 1;
        assert!((*row.trees).len() == 4, "a row has 4 trees");
        let mut trees = array![];
        for t in 0..4_u32 {
            trees.append(unpack_m31s(*row.trees.at(t), *state.tree_columns.at(t)));
        }
        let trees = trees.span();
        let pp_pos = *prepare_preprocessed_query_positions([pos].span(), lifting, pp_height).at(0);
        l0 = chain_leaf(l0, pp_pos, hash_leaf(*trees.at(0)));
        l1 = chain_leaf(l1, pos, hash_leaf(*trees.at(1)));
        l2 = chain_leaf(l2, pos, hash_leaf(*trees.at(2)));
        l3 = chain_leaf(l3, pos, hash_leaf(*trees.at(3)));

        let point = domain.at(bit_reverse_index(pos, lifting));
        let answer = fri_answer(constants, sorted.span(), coeffs, trees, point, log_sizes);
        qs.answers_hash = chain_answer(qs.answers_hash, pos, answer);
        answers.append(answer);
    }
    qs.leaf_hashes = array![l0, l1, l2, l3].span();

    let mut state = state;
    if qs.next_query == qs.positions.len() {
        state.phase = PHASE_MERKLE;
    }
    (state, qs, answers.span())
}

fn runs_with_powers(
    runs: Span<TermRun>, first: QM31, alpha: QM31,
) -> (Span<(TermRun, QM31)>, QM31) {
    let mut out = array![];
    let mut p = first;
    for run in runs {
        out.append((*run, p));
        for _ in 0..(*run.count * *run.n_terms) {
            p = p * alpha;
        }
    }
    (out.span(), p)
}

/// The log sizes, ascending, that have columns or batch constants: `fri_answer` walks only these
/// (walking all 32 for every query was a tenth of the cost of checking the rows).
fn present_log_sizes(
    sorted: Span<Span<(TermRun, QM31)>>, constants: Span<BatchConstants>,
) -> Span<u32> {
    let mut present: Felt252Dict<bool> = Default::default();
    for c in constants {
        assert!(*c.log_size < 32, "unused batch constants");
        present.insert((*c.log_size).into(), true);
    }
    for runs in sorted {
        for entry in *runs {
            let (run, _) = *entry;
            assert!(run.log_size < 32, "columns left over");
            present.insert(run.log_size.into(), true);
        }
    }
    let mut out = array![];
    for k in 0..32_u32 {
        if present.get(k.into()) {
            out.append(k);
        }
    }
    out.span()
}

/// Stable sort by log size: upstream groups each row by increasing column log degree bound.
fn sort_by_log_size(runs: Span<(TermRun, QM31)>) -> Span<(TermRun, QM31)> {
    for entry in runs {
        let (run, _) = *entry;
        assert!(run.log_size < 32, "log size out of range");
    }
    let mut out = array![];
    for k in 0..32_u32 {
        for entry in runs {
            let (run, _) = *entry;
            if run.log_size == k {
                out.append(*entry);
            }
        }
    }
    out.span()
}

/// For each tree, the coefficient `-2 Im(p.y) * alpha^i` of every quotient term, in the order
/// `fri_answer` consumes them (the tree's runs sorted by log size). Computed once per call: per
/// query only `coefficient * value` remains (upstream's `alpha_mul_c`).
fn term_coefficients(
    sorted: Span<Span<(TermRun, QM31)>>, constants: Span<BatchConstants>, alpha: QM31,
) -> Span<Span<PackedUnreducedQM31>> {
    let mut minus_two_c: core::dict::Felt252Dict<Nullable<QM31>> = Default::default();
    for c in constants {
        minus_two_c.insert((*c.log_size * 3 + *c.batch).into(), NullableTrait::new(*c.minus_two_c));
    }
    let alpha2 = alpha * alpha;
    let alpha3 = alpha2 * alpha;
    let mut out = array![];
    for runs in sorted {
        let mut coeffs = array![];
        for entry in *runs {
            let (run, first) = *entry;
            if run.n_terms == 0 {
                continue;
            }
            let key: felt252 = (run.log_size * 3).into();
            let c_oods = lookup(ref minus_two_c, key + 2);
            let mut p = first;
            if run.n_terms == 1 {
                for _ in 0..run.count {
                    coeffs.append(to_packed_unreduced_qm31(c_oods * p));
                    p = p * alpha;
                }
            } else {
                assert!(run.n_terms == 3, "bad number of quotient terms");
                // A column sampled at (prev, oods) has terms periodicity, prev, oods.
                let c_periodicity = lookup(ref minus_two_c, key);
                let c_prev = lookup(ref minus_two_c, key + 1);
                for _ in 0..run.count {
                    coeffs.append(to_packed_unreduced_qm31(c_periodicity * p));
                    coeffs.append(to_packed_unreduced_qm31(c_prev * (p * alpha)));
                    coeffs.append(to_packed_unreduced_qm31(c_oods * (p * alpha2)));
                    p = p * alpha3;
                }
            }
        }
        out.append(coeffs.span());
    }
    out.span()
}

fn lookup(ref d: core::dict::Felt252Dict<Nullable<QM31>>, key: felt252) -> QM31 {
    match core::nullable::match_nullable(d.get(key)) {
        core::nullable::FromNullableResult::Null => panic!(
            "quotient terms without batch constants"
        ),
        core::nullable::FromNullableResult::NotNull(v) => v.unbox(),
    }
}

/// The FRI answer of one query (upstream `fri_answers` / `accumulate_row_quotients`, with the
/// sample-dependent sums precomputed in `BatchConstants`, sorted by (log size, batch)).
/// Walks the columns of all trees by increasing log size, accumulating per batch.
fn fri_answer(
    constants: Span<BatchConstants>,
    sorted: Span<Span<(TermRun, QM31)>>,
    coeffs: Span<Span<PackedUnreducedQM31>>,
    trees: Span<Span<M31>>,
    point: CirclePoint<M31>,
    log_sizes: Span<u32>,
) -> QM31 {
    // Quotient denominators of every batch at this point, inverted together.
    let mut denominators = array![];
    for c in constants {
        denominators
            .append(
                QM31Trait::fused_quotient_denominator(*c.point_x, *c.point_y, point.x, point.y),
            );
    }
    let inverses = BatchInvertible::batch_inverse(denominators).span();

    let mut runs0 = *sorted.at(0);
    let mut runs1 = *sorted.at(1);
    let mut runs2 = *sorted.at(2);
    let mut runs3 = *sorted.at(3);
    let mut coeffs0 = *coeffs.at(0);
    let mut coeffs1 = *coeffs.at(1);
    let mut coeffs2 = *coeffs.at(2);
    let mut coeffs3 = *coeffs.at(3);
    let mut idx0 = 0;
    let mut idx1 = 0;
    let mut idx2 = 0;
    let mut idx3 = 0;
    let mut c = 0;
    let mut answer: QM31 = Zero::zero();
    for k in log_sizes {
        let k = *k;
        // Per batch (periodicity, prev, oods): large_zero - sum of coefficient * value.
        let zero = PackedUnreducedQM31Trait::large_zero();
        let mut sums = Sums { s: [zero, zero, zero], used: [false, false, false] };
        take_runs(ref runs0, ref coeffs0, k, *trees.at(0), ref idx0, ref sums);
        take_runs(ref runs1, ref coeffs1, k, *trees.at(1), ref idx1, ref sums);
        take_runs(ref runs2, ref coeffs2, k, *trees.at(2), ref idx2, ref sums);
        take_runs(ref runs3, ref coeffs3, k, *trees.at(3), ref idx3, ref sums);
        let [s0, s1, s2] = sums.s;
        let [u0, u1, u2] = sums.used;
        let sums_by_batch = [(s0, u0), (s1, u1), (s2, u2)].span();
        for b in 0..3_u32 {
            let (minus_sum, used) = *sums_by_batch.at(b);
            let matches = c < constants.len()
                && *constants.at(c).log_size == k
                && *constants.at(c).batch == b;
            if !matches {
                assert!(!used, "quotient terms without batch constants");
                continue;
            }
            let bc = constants.at(c);
            let minus_numerator = to_packed_unreduced_qm31(*bc.alpha_mul_a_sum).mul_m31(point.y)
                + to_packed_unreduced_qm31(*bc.alpha_mul_b_sum)
                + minus_sum;
            answer = answer - minus_numerator.reduce().mul_cm31(*inverses.at(c));
            c += 1;
        }
    }
    assert!(c == constants.len(), "unused batch constants");
    assert!(runs0.is_empty() && runs1.is_empty(), "columns left over");
    assert!(runs2.is_empty() && runs3.is_empty(), "columns left over");
    assert!(coeffs0.is_empty() && coeffs1.is_empty(), "coefficients left over");
    assert!(coeffs2.is_empty() && coeffs3.is_empty(), "coefficients left over");
    assert!(
        idx0 == (*trees.at(0)).len() && idx1 == (*trees.at(1)).len(),
        "row length differs from the layout",
    );
    assert!(
        idx2 == (*trees.at(2)).len() && idx3 == (*trees.at(3)).len(),
        "row length differs from the layout",
    );
    answer
}

#[derive(Drop, Copy)]
struct Sums {
    s: [PackedUnreducedQM31; 3],
    used: [bool; 3],
}

/// Consumes the runs of log size `k` at the front of `runs` (sorted by log size) and their
/// coefficients, subtracting each term's `coefficient * value` from `sums`.
fn take_runs(
    ref runs: Span<(TermRun, QM31)>,
    ref coeffs: Span<PackedUnreducedQM31>,
    k: u32,
    row: Span<M31>,
    ref idx: u32,
    ref sums: Sums,
) {
    let [mut s0, mut s1, mut s2] = sums.s;
    let [mut u0, mut u1, mut u2] = sums.used;
    loop {
        let Some(front) = runs.get(0) else {
            break;
        };
        let (run, _) = *front.unbox();
        if run.log_size != k {
            break;
        }
        let _ = runs.pop_front();
        if run.n_terms == 1 {
            u2 = true;
            for _ in 0..run.count {
                s2 -= (*coeffs.pop_front().unwrap()).mul_m31(*row.at(idx));
                idx += 1;
            }
        } else if run.n_terms == 3 {
            u0 = true;
            u1 = true;
            u2 = true;
            for _ in 0..run.count {
                let v = *row.at(idx);
                idx += 1;
                s0 -= (*coeffs.pop_front().unwrap()).mul_m31(v);
                s1 -= (*coeffs.pop_front().unwrap()).mul_m31(v);
                s2 -= (*coeffs.pop_front().unwrap()).mul_m31(v);
            }
        } else {
            idx += run.count;
        }
    }
    sums = Sums { s: [s0, s1, s2], used: [u0, u1, u2] };
}

/// Starts the Merkle walk of tree `merkle_index` (0..4) from its leaves, as produced by the
/// query rows: (position, leaf hash) in query order (`merkle_start` sorts them).
pub fn merkle_tree_start(
    state: @JobState, qs: QueryState, leaves: Span<(u32, Hash)>,
) -> QueryState {
    assert!(*state.phase == PHASE_MERKLE, "wrong phase");
    let t = qs.merkle_index;
    assert!(t < 4, "trees already checked");
    assert!(qs.merkle.queue.is_empty(), "Merkle walk in progress");
    let mut h = 0;
    for leaf in leaves {
        let (pos, hash) = *leaf;
        h = chain_leaf(h, pos, hash);
    }
    assert!(h == *qs.leaf_hashes.at(t), "leaves differ from the queried rows");
    let mut qs = qs;
    qs.merkle = merkle_start(*state.roots.at(t), *state.tree_heights.at(t), leaves);
    qs
}

/// Consumes the next chunk of the current Merkle witness. When the walk completes, moves to the
/// next tree, or to the FRI layers after the last tree.
pub fn merkle_step(
    state: JobState, qs: QueryState, witness: Span<Hash>, last: bool,
) -> (JobState, QueryState) {
    assert!(state.phase == PHASE_MERKLE || state.phase == PHASE_FRI_LAYERS, "wrong phase");
    assert!(!qs.merkle.queue.is_empty(), "no Merkle walk started");
    let mut qs = qs;
    qs.merkle = merkle_continue(qs.merkle, witness, last);
    if !qs.merkle.done {
        return (state, qs);
    }
    qs.merkle = MerkleProgress { root: qs.merkle.root, queue: [].span(), done: false };
    qs.merkle_index += 1;
    let mut state = state;
    if qs.merkle_index == 4 {
        state.phase = PHASE_FRI_LAYERS;
    }
    // After the last FRI layer's walk, every query must fold to the last layer's value.
    let n_layers = qs.layer_roots.len();
    if qs.merkle_index == 4 + n_layers {
        for e in qs.layer_evals {
            assert!(*e == qs.last_layer_value, "FRI last layer evaluations invalid");
        }
        state.phase = PHASE_DONE;
    }
    (state, qs)
}

/// Opens the next FRI layer: rebuilds the decommitted values from the query evaluations and the
/// layer's witness, starts its Merkle walk, and folds the evaluations for the next layer.
/// `answers` (the FRI answers in query order) is needed for the first layer only.
pub fn fri_layer_open(
    state: @JobState, qs: QueryState, answers: Span<QM31>, fri_witness: Span<QM31>,
) -> QueryState {
    assert!(*state.phase == PHASE_FRI_LAYERS, "wrong phase");
    assert!(qs.merkle.queue.is_empty(), "previous Merkle walk not finished");
    let layer = qs.merkle_index - 4;
    let n_layers = qs.layer_roots.len();
    assert!(layer < n_layers, "all FRI layers done");
    let config = *state.config.fri_config;
    let lifting = *state.trace_log_degree_bound + config.log_blowup_factor;

    let mut qs = qs;
    let (queries, evals) = if layer == 0 {
        let mut h = 0;
        let mut i = 0;
        for a in answers {
            h = chain_answer(h, *qs.positions.at(i), *a);
            i += 1;
        }
        assert!(i == qs.positions.len() && h == qs.answers_hash, "answers differ");
        (Queries { positions: qs.positions, log_domain_size: lifting }, answers)
    } else {
        assert!(answers.is_empty(), "answers only open the first layer");
        let mut domain_log_size = lifting - config.fold_step;
        for i in 0..(layer - 1) {
            domain_log_size -= *qs.inner_fold_steps.at(i);
        }
        (
            Queries { positions: qs.layer_positions, log_domain_size: domain_log_size },
            qs.layer_evals,
        )
    };
    let fold_step = if layer == 0 {
        config.fold_step
    } else {
        *qs.inner_fold_steps.at(layer - 1)
    };

    let mut witness_iter = fri_witness.into_iter();
    let (positions, sparse) = compute_decommitment_positions_and_rebuild_evals(
        queries, evals, ref witness_iter, fold_step,
    );
    assert!(witness_iter.next().is_none(), "FRI witness too long");

    // Leaves: the decommitted QM31 values as their 4 coordinates, `2^leaf_log_size` consecutive
    // values per leaf (upstream packs leaves when folding more than once per layer). Each subset
    // holds `2^fold_step` aligned values, so packed leaves never straddle subsets.
    let leaf_log_size = if fold_step > 1 && queries.log_domain_size >= LOG_PACKED_LEAF_SIZE {
        LOG_PACKED_LEAF_SIZE
    } else {
        0
    };
    let leaf_size = pow2(leaf_log_size);
    let mut leaves: Array<(u32, Hash)> = array![];
    let mut values: Array<M31> = array![];
    let mut k = 0;
    for subset in sparse.subset_evals.span() {
        for eval in subset.span() {
            let [v0, v1, v2, v3] = eval.to_fixed_array();
            values.append(v0);
            values.append(v1);
            values.append(v2);
            values.append(v3);
            k += 1;
            if k % leaf_size == 0 {
                let pos = *positions.at(k - 1) / leaf_size;
                leaves.append((pos, hash_leaf(values.span())));
                values = array![];
            }
        }
    }
    assert!(values.is_empty(), "FRI leaf not filled");
    let height = queries.log_domain_size - leaf_log_size;
    qs.merkle = merkle_start(*qs.layer_roots.at(layer), height, leaves.span());

    let folded = if layer == 0 {
        fold_circle(
            @sparse, qs.first_alpha, CanonicCosetImpl::new(lifting).circle_domain(), fold_step,
        )
    } else {
        let mut domain = LineDomainImpl::new_unchecked(
            CosetImpl::half_odds(
                *state.trace_log_degree_bound - config.fold_step + config.log_blowup_factor,
            ),
        );
        for i in 0..(layer - 1) {
            domain = domain.repeated_double(*qs.inner_fold_steps.at(i));
        }
        fold_line(@sparse, *qs.inner_alphas.at(layer - 1), domain, fold_step)
    };
    qs.layer_positions = queries.fold(fold_step).positions;
    qs.layer_evals = folded.span();
    qs
}
