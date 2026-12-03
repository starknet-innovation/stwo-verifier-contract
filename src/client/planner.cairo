//! Plans a verification: runs every step of the split verifier locally (same code as the
//! contract's libraries) and outputs the calls to send, each as (function name, calldata).
//! Used by tools/planner (run with scarb execute) and by the contract tests.
//!
//! Input and output: see `plan`.
use core::poseidon::poseidon_hash_span;
use stwo_cairo_air::CairoProof;
use stwo_verifier_core::Hash;
use stwo_verifier_core::fields::qm31::{QM31, QM31Serde};
use stwo_verifier_core::pcs::verifier::{
    CommitmentSchemeProof, prepare_preprocessed_query_positions,
};
use stwo_verifier_core::verifier::StarkProof;
use crate::cairo_air::layout::instances;
use crate::libs::{
    AIR_CAIRO, AIR_CIRCUIT, STEP_COMPOSE, STEP_FINISH, STEP_FRI_COMMIT, STEP_FRI_LAYER_OPEN,
    STEP_MERKLE_STEP, STEP_MERKLE_TREE_START, STEP_MIX_SAMPLES, STEP_QUERY_ROWS,
};
use crate::verifier::compose::{ComposeInput, ComposeState, compose, initial_compose_state};
use crate::verifier::merkle::hash_leaf;
use crate::verifier::queries::{
    QueryRow, QueryState, TermRun, fri_commit, fri_layer_open, merkle_step, merkle_tree_start,
    query_rows,
};
use crate::verifier::samples::mix_samples;
use crate::verifier::start::{StartInput, start};
use crate::verifier::start_circuit::{
    CircuitProof, CircuitStartInput, all_log_sizes, instances as circuit_instances, start_circuit,
};
use crate::verifier::state::{ColumnRun, JobState, PHASE_DONE};

/// Starknet's maximum calldata length, minus room for the account's multicall wrapping.
const MAX_CALLDATA: u32 = 4900;

#[derive(Drop)]
struct Plan {
    calls: Array<felt252>,
    n_calls: u32,
}

fn step_id(name: felt252) -> u32 {
    if name == 'mix_samples' {
        STEP_MIX_SAMPLES
    } else if name == 'compose' {
        STEP_COMPOSE
    } else if name == 'fri_commit' {
        STEP_FRI_COMMIT
    } else if name == 'query_rows' {
        STEP_QUERY_ROWS
    } else if name == 'merkle_tree_start' {
        STEP_MERKLE_TREE_START
    } else if name == 'merkle_step' {
        STEP_MERKLE_STEP
    } else if name == 'fri_layer_open' {
        STEP_FRI_LAYER_OPEN
    } else {
        assert!(name == 'finish', "unknown step");
        STEP_FINISH
    }
}

#[generate_trait]
impl PlanImpl of PlanTrait {
    /// `calldata`: [salt, input...] for `start`; [job, state..., args...] for a step, the state
    /// being its first `state_len` felts after the job id. Recorded as a call to the contract's
    /// `start(salt, input)` or `step(job, step, state, args)`.
    fn add(ref self: Plan, name: felt252, raw: Array<felt252>, state_len: u32) {
        let raw = raw.span();
        let mut calldata = array![*raw.at(0)];
        let call_name = if name == 'start' {
            raw.slice(1, raw.len() - 1).serialize(ref calldata);
            'start'
        } else {
            calldata.append(step_id(name).into());
            raw.slice(1, state_len).serialize(ref calldata);
            raw.slice(1 + state_len, raw.len() - 1 - state_len).serialize(ref calldata);
            'step'
        };
        assert!(
            calldata.len() <= MAX_CALLDATA,
            "{} calldata is {} felts, over the limit",
            name,
            calldata.len(),
        );
        self.calls.append(call_name);
        self.calls.append(calldata.len().into());
        for x in calldata {
            self.calls.append(x);
        }
        self.n_calls += 1;
    }
}

fn ser<T, +Serde<T>>(ref out: Array<felt252>, value: @T) {
    value.serialize(ref out);
}

fn size<T, +Serde<T>>(value: @T) -> u32 {
    let mut out = array![];
    value.serialize(ref out);
    out.len()
}

fn fit(fixed: u32, item_sizes: Span<u32>) -> u32 {
    let mut total = fixed;
    let mut n = 0;
    for s in item_sizes {
        if total + *s > MAX_CALLDATA {
            break;
        }
        total += *s;
        n += 1;
    }
    assert!(n > 0, "a single item does not fit in one call");
    n
}

fn load_air(ref input: Span<felt252>) -> Span<Span<felt252>> {
    let n: u32 = (*input.pop_front().unwrap()).try_into().unwrap();
    let mut programs = array![];
    for _ in 0..n {
        let len: u32 = (*input.pop_front().unwrap()).try_into().unwrap();
        programs.append(input.slice(0, len));
        input = input.slice(len, input.len() - len);
    }
    programs.span()
}

fn header(program: Span<felt252>) -> (u32, u32) {
    ((*program.at(0)).try_into().unwrap(), (*program.at(1)).try_into().unwrap())
}

fn pack(section: Span<(u32, [u32; 8])>) -> Span<(u32, felt252)> {
    let mut out = array![];
    for entry in section {
        let (id, value) = *entry;
        out.append((id, stwo_verifier_utils::construct_f252(BoxTrait::new(value))));
    }
    out.span()
}

fn term_runs(layout: Span<ColumnRun>, samples: Span<Span<QM31>>) -> Span<TermRun> {
    let mut out: Array<TermRun> = array![];
    let mut cur = TermRun { log_size: 0, n_terms: 0, count: 0 };
    let mut runs = layout;
    let mut run = *runs.pop_front().unwrap();
    let mut left = run.count;
    for column in samples {
        if left == 0 {
            run = *runs.pop_front().unwrap();
            left = run.count;
        }
        left -= 1;
        let n = (*column).len();
        let n_terms = if n == 2 {
            3
        } else {
            n
        };
        if cur.count > 0 && cur.log_size == run.log_size && cur.n_terms == n_terms {
            cur.count += 1;
        } else {
            if cur.count > 0 {
                out.append(cur);
            }
            cur = TermRun { log_size: run.log_size, n_terms, count: 1 };
        }
    }
    out.append(cur);
    out.span()
}

/// Plans a verification. Input: caller address, salt, the packed AIR programs (as in
/// tests/fixtures/cairo_air.program.txt), the proof's AIR (`libs::AIR_*`), then the proof
/// (cairo-serde): a `CairoProof`, or for a circuit the variable component log sizes (a span) and
/// a `CircuitProof`. Output: n_calls, then per call: function name ('start' or 'step'), calldata
/// length, calldata; then the expected fact.
pub fn plan(input: Span<felt252>) -> Array<felt252> {
    let mut input = input;
    let caller = *input.pop_front().unwrap();
    let salt = *input.pop_front().unwrap();
    let programs = load_air(ref input);
    let air = *input.pop_front().unwrap();
    let job = poseidon_hash_span([caller, salt].span());
    let mut plan = Plan { calls: array![], n_calls: 0 };

    let (out, all_instances, commitment_scheme_proof) = if air == AIR_CAIRO {
        let proof: CairoProof = Serde::deserialize(ref input).expect('bad proof');
        let CairoProof {
            claim, interaction_pow, interaction_claim, stark_proof, channel_salt,
        } = proof;
        let StarkProof { commitment_scheme_proof } = stark_proof;
        let all_instances = instances(@claim, interaction_claim.claimed_sums.span());
        let program = pack(claim.public_data.public_memory.program);
        let output = pack(claim.public_data.public_memory.output);
        let mut claim = claim;
        claim.public_data.public_memory.program = [].span();
        claim.public_data.public_memory.output = [].span();
        let input = StartInput {
            claim,
            program,
            output,
            interaction_pow,
            interaction_claim,
            config: commitment_scheme_proof.config,
            commitments: commitment_scheme_proof.commitments,
            channel_salt,
        };
        let mut cd = array![salt, AIR_CAIRO];
        ser(ref cd, @input);
        plan.add('start', cd, 0);
        (start(input), all_instances, commitment_scheme_proof)
    } else {
        assert!(air == AIR_CIRCUIT, "unknown AIR");
        // The circuit's variable component log sizes come before the proof: upstream's
        // format leaves them out (its verifier hardcodes them per circuit).
        let component_log_sizes: Span<u32> = Serde::deserialize(ref input).expect('bad log sizes');
        let proof: CircuitProof = Serde::deserialize(ref input).expect('bad proof');
        let CircuitProof {
            output_values, interaction_pow, claimed_sums, stark_proof, channel_salt,
        } = proof;
        let StarkProof { commitment_scheme_proof } = stark_proof;
        let claimed_sums = claimed_sums.span();
        let all_instances = circuit_instances(all_log_sizes(component_log_sizes), claimed_sums);
        let input = CircuitStartInput {
            output_values: output_values.span(),
            component_log_sizes,
            interaction_pow,
            claimed_sums,
            config: commitment_scheme_proof.config,
            commitments: commitment_scheme_proof.commitments,
            channel_salt,
        };
        let mut cd = array![salt, AIR_CIRCUIT];
        ser(ref cd, @input);
        plan.add('start', cd, 0);
        (start_circuit(input), all_instances, commitment_scheme_proof)
    };
    assert!(input.is_empty(), "trailing input");
    let all_instances = all_instances.span();
    let CommitmentSchemeProof {
        config: _,
        commitments: _,
        sampled_values,
        decommitments,
        queried_values,
        proof_of_work_nonce,
        fri_proof,
    } = commitment_scheme_proof;
    let mut state = out.state;
    let layout = out.layout;

    // mix_samples
    let mut columns: Array<Span<QM31>> = array![];
    for tree in sampled_values {
        for col in *tree {
            columns.append(*col);
        }
    }
    let mut columns = columns.span();
    let mut col_sizes = array![];
    for col in columns {
        col_sizes.append(1 + 4 * (*col).len());
    }
    let mut col_sizes = col_sizes.span();
    while !columns.is_empty() {
        // Calldata: job, step, the state and the arguments as spans (length prefixes), and the
        // columns as a span inside the arguments.
        let mut take = fit(5 + size(@state), col_sizes);
        if columns.len() - take < 8 && take != columns.len() {
            take = columns.len() - 8;
        }
        let chunk = columns.slice(0, take);
        let mut cd = array![job];
        ser(ref cd, @state);
        let state_len = cd.len() - 1;
        ser(ref cd, @chunk);
        plan.add('mix_samples', cd, state_len);
        state = mix_samples(state, chunk);
        columns = columns.slice(take, columns.len() - take);
        col_sizes = col_sizes.slice(take, col_sizes.len() - take);
    }

    // compose
    let mut cs: ComposeState = initial_compose_state();
    let preprocessed = *sampled_values.at(0);
    let mut trace = *sampled_values.at(1);
    let mut interaction = *sampled_values.at(2);
    let mut next = 0;
    let mut constants = [].span();
    while next < all_instances.len() {
        let first = next == 0;
        let fixed = 1
            + size(@state)
            + size(@cs)
            + size(@preprocessed)
            + if first {
                size(layout.at(0))
            } else {
                1
            }
            + 100;
        let mut sizes = array![];
        let mut t_off = 0;
        let mut i_off = 0;
        for k in next..all_instances.len() {
            let (id, inst) = *all_instances.at(k);
            let (a, b) = header(*programs.at(id));
            sizes
                .append(
                    size(@(id, inst))
                        + size(@trace.slice(t_off, a))
                        + size(@interaction.slice(i_off, b)),
                );
            t_off += a;
            i_off += b;
        }
        let take = fit(fixed, sizes.span());
        let chunk = all_instances.slice(next, take);
        let mut n_t = 0;
        let mut n_i = 0;
        for entry in chunk {
            let (id, _) = *entry;
            let (a, b) = header(*programs.at(id));
            n_t += a;
            n_i += b;
        }
        next += take;
        let last = next == all_instances.len();
        let input = ComposeInput {
            preprocessed,
            preprocessed_layout: if first {
                *layout.at(0)
            } else {
                [].span()
            },
            instances: chunk,
            trace: trace.slice(0, n_t),
            interaction: interaction.slice(0, n_i),
            composition: if last {
                *sampled_values.at(3)
            } else {
                [].span()
            },
        };
        trace = trace.slice(n_t, trace.len() - n_t);
        interaction = interaction.slice(n_i, interaction.len() - n_i);
        let mut cd = array![job];
        ser(ref cd, @state);
        ser(ref cd, @cs);
        let state_len = cd.len() - 1;
        ser(ref cd, @input);
        plan.add('compose', cd, state_len);
        let (s2, cs2, k) = compose(state, cs, input, programs, all_instances.len());
        state = s2;
        cs = cs2;
        constants = k;
    }

    // fri_commit
    let mut roots: Array<Hash> = array![fri_proof.first_layer.commitment];
    for layer in fri_proof.inner_layers {
        roots.append(*layer.commitment);
    }
    let runs = array![
        term_runs(*layout.at(0), *sampled_values.at(0)),
        term_runs(*layout.at(1), *sampled_values.at(1)),
        term_runs(*layout.at(2), *sampled_values.at(2)),
        term_runs(*layout.at(3), *sampled_values.at(3)),
    ]
        .span();
    let last_layer = fri_proof.last_layer_poly.clone();
    let mut cd = array![job];
    ser(ref cd, @state);
    ser(ref cd, @cs);
    let state_len = cd.len() - 1;
    ser(ref cd, @constants);
    ser(ref cd, @runs);
    ser(ref cd, @roots.span());
    ser(ref cd, @last_layer);
    ser(ref cd, @proof_of_work_nonce);
    plan.add('fri_commit', cd, state_len);
    let (s3, mut qs) = fri_commit(
        state, constants, cs.term_layout_hashes, roots.span(), last_layer, proof_of_work_nonce,
    );
    state = s3;

    // query_rows
    let n_cols = state.tree_columns;
    let n_queries = qs.positions.len();
    let mut all_rows: Array<QueryRow> = array![];
    let mut plain_rows: Array<Span<Span<stwo_verifier_core::fields::m31::M31>>> = array![];
    let mut row_sizes = array![];
    for q in 0..n_queries {
        let mut trees = array![];
        let mut plain = array![];
        for t in 0..4_u32 {
            let n = *n_cols.at(t);
            let values = (*queried_values.at(t)).slice(q * n, n);
            plain.append(values);
            trees.append(crate::verifier::packing::pack_m31s(values));
        }
        plain_rows.append(plain.span());
        let row = QueryRow { trees: trees.span() };
        row_sizes.append(size(@row));
        all_rows.append(row);
    }
    let all_rows = all_rows.span();
    let plain_rows = plain_rows.span();
    let mut row_sizes = row_sizes.span();
    let mut answers: Array<QM31> = array![];
    let mut q = 0;
    while q < n_queries {
        let take = core::cmp::min(
            fit(2 + size(@state) + size(@qs) + size(@constants) + size(@runs), row_sizes),
            queries_per_call(n_cols),
        );
        let chunk = all_rows.slice(q, take);
        let mut cd = array![job];
        ser(ref cd, @state);
        ser(ref cd, @qs);
        let state_len = cd.len() - 1;
        ser(ref cd, @constants);
        ser(ref cd, @runs);
        ser(ref cd, @chunk);
        plan.add('query_rows', cd, state_len);
        let (s4, qs4, a) = query_rows(state, qs, constants, runs, chunk);
        state = s4;
        qs = qs4;
        for x in a {
            answers.append(*x);
        }
        q += take;
        row_sizes = row_sizes.slice(take, row_sizes.len() - take);
    }

    // Merkle walks
    let lifting = state.trace_log_degree_bound + state.config.fri_config.log_blowup_factor;
    for t in 0..4_u32 {
        let mut leaves: Array<(u32, Hash)> = array![];
        for q in 0..n_queries {
            let pos = *qs.positions.at(q);
            let pos = if t == 0 {
                *prepare_preprocessed_query_positions(
                    [pos].span(), lifting, *state.tree_heights.at(0),
                )
                    .at(0)
            } else {
                pos
            };
            leaves.append((pos, hash_leaf(*(*plain_rows.at(q)).at(t))));
        }
        let mut cd = array![job];
        ser(ref cd, @state);
        ser(ref cd, @qs);
        let state_len = cd.len() - 1;
        ser(ref cd, @leaves.span());
        let opened = merkle_tree_start(@state, qs, leaves.span());
        let (s5, qs5) = open_and_walk(
            ref plan,
            'merkle_tree_start',
            cd,
            state_len,
            job,
            state,
            opened,
            *decommitments.at(t).hash_witness,
        );
        state = s5;
        qs = qs5;
    }

    // FRI layers
    let first = fri_proof.first_layer;
    let mut cd = array![job];
    ser(ref cd, @state);
    ser(ref cd, @qs);
    let state_len = cd.len() - 1;
    ser(ref cd, @crate::verifier::packing::pack_qm31s(answers.span()));
    ser(ref cd, @crate::verifier::packing::pack_qm31s(first.fri_witness));
    let opened = fri_layer_open(@state, qs, answers.span(), first.fri_witness);
    let (s6, qs6) = open_and_walk(
        ref plan,
        'fri_layer_open',
        cd,
        state_len,
        job,
        state,
        opened,
        first.decommitment.hash_witness,
    );
    state = s6;
    qs = qs6;
    for layer in fri_proof.inner_layers {
        let empty: Span<QM31> = [].span();
        let mut cd = array![job];
        ser(ref cd, @state);
        ser(ref cd, @qs);
        let state_len = cd.len() - 1;
        ser(ref cd, @crate::verifier::packing::pack_qm31s(empty));
        ser(ref cd, @crate::verifier::packing::pack_qm31s(*layer.fri_witness));
        let opened = fri_layer_open(@state, qs, empty, *layer.fri_witness);
        let (s7, qs7) = open_and_walk(
            ref plan,
            'fri_layer_open',
            cd,
            state_len,
            job,
            state,
            opened,
            *layer.decommitment.hash_witness,
        );
        state = s7;
        qs = qs7;
    }
    assert!(state.phase == PHASE_DONE, "verification would not finish");
    let mut cd = array![job];
    ser(ref cd, @state);
    ser(ref cd, @qs);
    let state_len = cd.len() - 1;
    plan.add('finish', cd, state_len);

    let mut result = array![plan.n_calls.into()];
    for x in plan.calls {
        result.append(x);
    }
    result.append(state.fact);
    result
}
/// An opening call (`merkle_tree_start` or `fri_layer_open`, calldata so far in `cd`) also
/// takes as much of the walk's witness as fits; `merkle_step` calls take the rest.
fn open_and_walk(
    ref plan: Plan,
    name: felt252,
    cd: Array<felt252>,
    state_len: u32,
    job: felt252,
    state: JobState,
    opened: QueryState,
    witness: Span<Hash>,
) -> (JobState, QueryState) {
    let mut cd = cd;
    // Room for the packed hashes: 2 felts each, plus the span length and `last`.
    let take = core::cmp::min((MAX_CALLDATA - cd.len() - 2) / 2, witness.len());
    let last = take == witness.len();
    let chunk = witness.slice(0, take);
    ser(ref cd, @crate::verifier::packing::pack_hashes(chunk));
    ser(ref cd, @last);
    plan.add(name, cd, state_len);
    let (state, qs) = merkle_step(state, opened, chunk, last);
    if last {
        return (state, qs);
    }
    walk(ref plan, job, state, qs, witness.slice(take, witness.len() - take))
}

fn walk(
    ref plan: Plan, job: felt252, state: JobState, qs: QueryState, witness: Span<Hash>,
) -> (JobState, QueryState) {
    let mut state = state;
    let mut qs = qs;
    let mut w = witness;
    loop {
        let room = MAX_CALLDATA - (3 + size(@state) + size(@qs));
        let take = core::cmp::min(room / 2 - 1, w.len());
        let last = take == w.len();
        let chunk = w.slice(0, take);
        let mut cd = array![job];
        ser(ref cd, @state);
        ser(ref cd, @qs);
        let state_len = cd.len() - 1;
        ser(ref cd, @crate::verifier::packing::pack_hashes(chunk));
        ser(ref cd, @last);
        plan.add('merkle_step', cd, state_len);
        let (s, q) = merkle_step(state, qs, chunk, last);
        state = s;
        qs = q;
        w = w.slice(take, w.len() - take);
        if last {
            break;
        }
    }
    (state, qs)
}

/// How many queries one `query_rows` call can take within its gas budget: a query costs about
/// 50k L2 gas per column (measured with snforge on both fixture proofs); aim for 700M, under the
/// 1B per-transaction limit.
fn queries_per_call(tree_columns: Span<u32>) -> u32 {
    let mut columns = 0;
    for n in tree_columns {
        columns += *n;
    }
    let n = 700_000_000 / (60_000 * columns);
    if n == 0 {
        1
    } else {
        n
    }
}
