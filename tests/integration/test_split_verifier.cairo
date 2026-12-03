//! Runs every step of the split verifier over a real proof, slicing the proof the way the
//! off-chain driver does, and checks it accepts. Then tampered proofs must be rejected.
use stwo_cairo_air::CairoProof;
use stwo_verifier_contract::cairo_air::layout::instances;
use stwo_verifier_contract::verifier::compose::{ComposeInput, compose, initial_compose_state};
use stwo_verifier_contract::verifier::merkle::hash_leaf;
use stwo_verifier_contract::verifier::queries::{
    QueryRow, TermRun, fri_commit, fri_layer_open, merkle_step, merkle_tree_start, query_rows,
};
use stwo_verifier_contract::verifier::samples::mix_samples;
use stwo_verifier_contract::verifier::start::{StartInput, start};
use stwo_verifier_contract::verifier::state::{ColumnRun, PHASE_DONE, PHASE_QUERY_ROWS};
use stwo_verifier_core::Hash;
use stwo_verifier_core::fields::qm31::QM31;
use stwo_verifier_core::pcs::verifier::{
    CommitmentSchemeProof, prepare_preprocessed_query_positions,
};
use stwo_verifier_core::vcs::blake2s_hasher::Blake2sMerkleHasher;
use stwo_verifier_core::vcs::verifier::MerkleDecommitment;
use stwo_verifier_core::verifier::StarkProof;
use crate::support::fixtures::{load_air, load_proof, pack_claim};

#[derive(Drop, Copy)]
struct Chunks {
    samples: u32,
    components: u32,
    rows: u32,
    witness: u32,
}

fn header(program: Span<felt252>) -> (u32, u32) {
    ((*program.at(0)).try_into().unwrap(), (*program.at(1)).try_into().unwrap())
}

/// Per tree, the (log size, number of quotient terms) of each column, run-length encoded.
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

fn run(proof: CairoProof, c: Chunks) -> felt252 {
    let programs = load_air("tests/fixtures/cairo_air.program.txt");
    let programs = programs.span();
    let CairoProof { claim, interaction_pow, interaction_claim, stark_proof, channel_salt } = proof;
    let StarkProof { commitment_scheme_proof } = stark_proof;
    let CommitmentSchemeProof {
        config,
        commitments,
        sampled_values,
        decommitments,
        queried_values,
        proof_of_work_nonce,
        fri_proof,
    } = commitment_scheme_proof;
    let all_instances = instances(@claim, interaction_claim.claimed_sums.span());
    let all_instances = all_instances.span();

    // start
    let (claim, program, output) = pack_claim(claim);
    let out = start(
        StartInput {
            claim,
            program,
            output,
            interaction_pow,
            interaction_claim,
            config,
            commitments,
            channel_salt,
        },
    );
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
    let composition_tail = 8;
    while columns.len() > composition_tail {
        let take = core::cmp::min(c.samples, columns.len() - composition_tail);
        state = mix_samples(state, columns.slice(0, take));
        columns = columns.slice(take, columns.len() - take);
    }
    state = mix_samples(state, columns);

    // compose
    let mut cs = initial_compose_state();
    let preprocessed = *sampled_values.at(0);
    let mut trace = *sampled_values.at(1);
    let mut interaction = *sampled_values.at(2);
    let mut next = 0;
    let mut constants = [].span();
    while next < all_instances.len() {
        let take = core::cmp::min(c.components, all_instances.len() - next);
        let chunk = all_instances.slice(next, take);
        let mut n_t = 0;
        let mut n_i = 0;
        for entry in chunk {
            let (id, _) = *entry;
            let (a, b) = header(*programs.at(id));
            n_t += a;
            n_i += b;
        }
        let first = next == 0;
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
    let (s3, mut qs) = fri_commit(
        state,
        constants,
        cs.term_layout_hashes,
        roots.span(),
        fri_proof.last_layer_poly.clone(),
        proof_of_work_nonce,
    );
    state = s3;
    assert!(state.phase == PHASE_QUERY_ROWS);

    // query_rows
    let runs = array![
        term_runs(*layout.at(0), *sampled_values.at(0)),
        term_runs(*layout.at(1), *sampled_values.at(1)),
        term_runs(*layout.at(2), *sampled_values.at(2)),
        term_runs(*layout.at(3), *sampled_values.at(3)),
    ]
        .span();
    let n_cols = state.tree_columns;
    let n_queries = qs.positions.len();
    let mut all_rows: Array<QueryRow> = array![];
    let mut plain_rows: Array<Span<Span<stwo_verifier_core::fields::m31::M31>>> = array![];
    for q in 0..n_queries {
        let mut trees = array![];
        let mut plain = array![];
        for t in 0..4_u32 {
            let n = *n_cols.at(t);
            let values = (*queried_values.at(t)).slice(q * n, n);
            plain.append(values);
            trees.append(stwo_verifier_contract::verifier::packing::pack_m31s(values));
        }
        plain_rows.append(plain.span());
        all_rows.append(QueryRow { trees: trees.span() });
    }
    let all_rows = all_rows.span();
    let plain_rows = plain_rows.span();
    let mut answers: Array<QM31> = array![];
    let mut q = 0;
    while q < n_queries {
        let take = core::cmp::min(c.rows, n_queries - q);
        let (s4, qs4, a) = query_rows(state, qs, constants, runs, all_rows.slice(q, take));
        state = s4;
        qs = qs4;
        for x in a {
            answers.append(*x);
        }
        q += take;
    }

    // Merkle walks of the four trees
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
        qs = merkle_tree_start(@state, qs, leaves.span());
        let witness = *decommitments.at(t).hash_witness;
        let (s5, qs5) = walk(state, qs, witness, c.witness);
        state = s5;
        qs = qs5;
    }

    // FRI layers
    let first = fri_proof.first_layer;
    qs = fri_layer_open(@state, qs, answers.span(), first.fri_witness);
    let (s6, qs6) = walk(state, qs, first.decommitment.hash_witness, c.witness);
    state = s6;
    qs = qs6;
    for layer in fri_proof.inner_layers {
        qs = fri_layer_open(@state, qs, [].span(), *layer.fri_witness);
        let (s7, qs7) = walk(state, qs, *layer.decommitment.hash_witness, c.witness);
        state = s7;
        qs = qs7;
    }
    assert!(state.phase == PHASE_DONE, "verification not finished");
    state.fact
}

fn walk(
    state: stwo_verifier_contract::verifier::state::JobState,
    qs: stwo_verifier_contract::verifier::queries::QueryState,
    witness: Span<Hash>,
    chunk: u32,
) -> (
    stwo_verifier_contract::verifier::state::JobState,
    stwo_verifier_contract::verifier::queries::QueryState,
) {
    let mut state = state;
    let mut qs = qs;
    let mut w = witness;
    loop {
        let take = core::cmp::min(chunk, w.len());
        let last = take == w.len();
        let (s, q) = merkle_step(state, qs, w.slice(0, take), last);
        state = s;
        qs = q;
        w = w.slice(take, w.len() - take);
        if last {
            break;
        }
    }
    (state, qs)
}

fn chunks() -> Chunks {
    Chunks { samples: 300, components: 6, rows: 4, witness: 200 }
}

#[test]
fn split_verifier_accepts_ret_opcode() {
    run(load_proof("tests/fixtures/ret_opcode.proof.txt"), chunks());
}

#[test]
fn split_verifier_accepts_all_opcode_components() {
    run(load_proof("tests/fixtures/all_opcode_components.proof.txt"), chunks());
}

#[test]
#[should_panic]
fn split_verifier_rejects_tampered_sample() {
    let mut proof = load_proof("tests/fixtures/ret_opcode.proof.txt");
    // Swap two sampled trees' order: the transcript and the composition no longer match.
    let sv = proof.stark_proof.commitment_scheme_proof.sampled_values;
    proof
        .stark_proof
        .commitment_scheme_proof
        .sampled_values = array![*sv.at(0), *sv.at(1), *sv.at(1), *sv.at(3)]
        .span();
    run(proof, chunks());
}


fn bump(v: stwo_verifier_core::fields::m31::M31) -> stwo_verifier_core::fields::m31::M31 {
    v + stwo_verifier_core::fields::m31::M31Trait::reduce_u32(1)
}

#[test]
#[should_panic(expected: "Merkle Verification Error: Root Mismatch")]
fn split_verifier_rejects_tampered_queried_value() {
    let mut proof = load_proof("tests/fixtures/ret_opcode.proof.txt");
    let qv = proof.stark_proof.commitment_scheme_proof.queried_values.span();
    let mut trees = array![];
    for t in 0..qv.len() {
        let tree = *qv.at(t);
        if t == 1 {
            let mut values = array![bump(*tree.at(0))];
            for v in tree.slice(1, tree.len() - 1) {
                values.append(*v);
            }
            trees.append(values.span());
        } else {
            trees.append(tree);
        }
    }
    proof.stark_proof.commitment_scheme_proof.queried_values = trees;
    run(proof, chunks());
}

#[test]
#[should_panic(expected: "Merkle Verification Error: Root Mismatch")]
fn split_verifier_rejects_tampered_merkle_witness() {
    let mut proof = load_proof("tests/fixtures/ret_opcode.proof.txt");
    let decommitments = proof.stark_proof.commitment_scheme_proof.decommitments.span();
    let mut out: Array<MerkleDecommitment<Blake2sMerkleHasher>> = array![];
    for t in 0..decommitments.len() {
        let w = *decommitments.at(t).hash_witness;
        if t == 2 {
            let mut first = *w.at(0);
            let [a, b, c, d, e, f, g, h] = first.hash.unbox();
            first = Hash { hash: BoxTrait::new([a ^ 1, b, c, d, e, f, g, h]) };
            let mut hashes = array![first];
            for x in w.slice(1, w.len() - 1) {
                hashes.append(*x);
            }
            out
                .append(
                    stwo_verifier_core::vcs::verifier::MerkleDecommitment {
                        hash_witness: hashes.span(),
                    },
                );
        } else {
            out.append(MerkleDecommitment { hash_witness: w });
        }
    }
    proof.stark_proof.commitment_scheme_proof.decommitments = out;
    run(proof, chunks());
}

#[test]
#[should_panic]
fn split_verifier_rejects_tampered_fri_witness() {
    let mut proof = load_proof("tests/fixtures/ret_opcode.proof.txt");
    let w = proof.stark_proof.commitment_scheme_proof.fri_proof.first_layer.fri_witness;
    let one: QM31 = core::num::traits::One::one();
    let mut values = array![*w.at(0) + one];
    for x in w.slice(1, w.len() - 1) {
        values.append(*x);
    }
    proof.stark_proof.commitment_scheme_proof.fri_proof.first_layer.fri_witness = values.span();
    run(proof, chunks());
}

/// With `fold_step` > 1, FRI leaves pack four values: a changed witness value must change its
/// leaf's hash.
#[test]
#[should_panic(expected: "Merkle Verification Error: Root Mismatch")]
fn split_verifier_rejects_tampered_packed_fri_leaf() {
    let mut proof = load_proof("tests/fixtures/ret_opcode_fold3.proof.txt");
    let layers = proof.stark_proof.commitment_scheme_proof.fri_proof.inner_layers;
    let one: QM31 = core::num::traits::One::one();
    let mut inner = array![];
    for i in 0..layers.len() {
        let mut layer = layers.at(i).clone();
        if i == 0 {
            let w = layer.fri_witness;
            let mut values = array![*w.at(0) + one];
            for x in w.slice(1, w.len() - 1) {
                values.append(*x);
            }
            layer.fri_witness = values.span();
        }
        inner.append(layer);
    }
    proof.stark_proof.commitment_scheme_proof.fri_proof.inner_layers = inner.span();
    run(proof, chunks());
}

#[test]
#[should_panic(expected: "proof of work failed")]
fn split_verifier_rejects_wrong_pow_nonce() {
    let mut proof = load_proof("tests/fixtures/ret_opcode.proof.txt");
    proof.stark_proof.commitment_scheme_proof.proof_of_work_nonce += 1;
    run(proof, chunks());
}
