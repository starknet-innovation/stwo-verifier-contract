//! The circuit AIR (stwo-circuits, the AIR of Stwo's recursion), tested with root proofs of
//! recursive trees from proving@5a7c5ed:
//! - `circuit_root`: upstream's golden four-leaf root
//!   (`crates/stwo_run_and_prove_recursive_tree/test_data/goldens/four_leaves/root.proof`), the
//!   proof upstream's CI runs through its Cairo circuit verifier; log blowup 1, 70 queries, fold
//!   step 4, 26 PoW bits. Expected values are upstream's goldens from the same directory.
//! - `circuit_root_b2f3`: a two-leaf root proven with upstream's binaries under another registry
//!   (`circuit_params` with circuit FRI config log blowup 2, 36 queries, fold step 3, 24 PoW bits,
//!   and no padding target, so other component sizes; same leaf program and task as the goldens).
//!   Expected values are the generated registry's multiverifier circuit hash and the tree's
//!   `root_outputs.json`.
use core::poseidon::poseidon_hash_span;
use snforge_std::fs::{FileTrait, read_txt};
use stwo_verifier_contract::client::planner::plan;
use stwo_verifier_contract::contract::IStwoVerifierDispatcherTrait;
use stwo_verifier_contract::libs::AIR_CIRCUIT;
use stwo_verifier_contract::recursion::{single_leaf_fact, wrap};
use stwo_verifier_contract::verifier::start_circuit::{
    CircuitProof, CircuitStartInput, start_circuit,
};
use stwo_verifier_core::verifier::StarkProof;
use super::test_contract_e2e::{CALLER, deploy_verifier, parse_plan, send};

#[derive(Drop)]
struct Case {
    label: ByteArray,
    path: ByteArray,
    /// Log sizes of the variable components (eq, qm31_ops, triple_xor, m_31_to_u_32,
    /// blake_g_gate).
    log_sizes: Span<u32>,
    circuit_hash: [u32; 8],
    output: [u32; 8],
}

fn golden() -> Case {
    Case {
        label: "circuit root (blowup 1, fold 4)",
        path: "tests/fixtures/circuit_root.proof.txt",
        // `circuit_air/src/multiverifier_consts.cairo`.
        log_sizes: [20, 23, 20, 21, 23].span(),
        // `root_packed.json` and `root_outputs.json`.
        circuit_hash: [
            2778240789, 595050618, 3335645252, 1425055821, 2347129469, 4252222049, 2423842600,
            2537515023,
        ],
        output: [
            897652633, 1382572116, 3969946465, 347296500, 2153515991, 2472657789, 1975506022,
            3786147232,
        ],
    }
}

fn blowup_2_fold_3() -> Case {
    Case {
        label: "circuit root (blowup 2, fold 3)",
        path: "tests/fixtures/circuit_root_b2f3.proof.txt",
        log_sizes: [20, 23, 19, 20, 23].span(),
        circuit_hash: [
            4270028155, 1668892080, 2334285927, 387945971, 1400025356, 603066080, 239140740,
            3962895547,
        ],
        output: [
            675592642, 2335774921, 839256444, 1632500553, 2898564452, 1808576477, 287763700,
            3884146278,
        ],
    }
}

fn expected_program_hash(case: @Case) -> felt252 {
    let mut data = array!['stwo_circuit'];
    for w in case.circuit_hash.span() {
        data.append((*w).into());
    }
    poseidon_hash_span(data.span())
}

fn expected_output_hash(case: @Case) -> felt252 {
    let mut data = array![];
    for w in case.output.span() {
        data.append((*w).into());
    }
    poseidon_hash_span(data.span())
}

/// The planner's calls for `case`'s proof, with `log_sizes` and the proof's felt at `tamper`
/// (if any) increased by one.
fn planned_calls(
    case: @Case, log_sizes: Span<u32>, tamper: Option<u32>,
) -> (Span<(felt252, Span<felt252>)>, felt252) {
    let air = read_txt(@FileTrait::new("tests/fixtures/cairo_air.program.txt"));
    let mut input = array![CALLER, 'salt'];
    for x in air {
        input.append(x);
    }
    input.append(AIR_CIRCUIT);
    log_sizes.serialize(ref input);
    let mut i = 0;
    for x in read_txt(@FileTrait::new(case.path.clone())) {
        input.append(if Some(i) == tamper {
            x + 1
        } else {
            x
        });
        i += 1;
    }
    parse_plan(plan(input.span()).span())
}

fn start_matches(case: Case) {
    let data = read_txt(@FileTrait::new(case.path.clone()));
    let mut span = data.span();
    let proof: CircuitProof = Serde::deserialize(ref span).expect('bad proof fixture');
    assert!(span.is_empty(), "trailing data in proof fixture");
    let CircuitProof {
        output_values, interaction_pow, claimed_sums, stark_proof, channel_salt,
    } = proof;
    let StarkProof { commitment_scheme_proof } = stark_proof;
    let out = start_circuit(
        CircuitStartInput {
            output_values: output_values.span(),
            component_log_sizes: case.log_sizes,
            interaction_pow,
            claimed_sums: claimed_sums.span(),
            config: commitment_scheme_proof.config,
            commitments: commitment_scheme_proof.commitments,
            channel_salt,
        },
    );
    assert!(
        out.program_hash == expected_program_hash(@case), "circuit hash differs from upstream's"
    );
    assert!(out.output_hash == expected_output_hash(@case), "output differs from upstream's");
}

fn contract_verifies(case: Case) {
    let verifier = deploy_verifier();
    let (calls, fact) = planned_calls(@case, case.log_sizes, None);
    let (max_calldata, total_calldata) = send(verifier, calls);
    println!(
        "{}: {} calls, calldata {} felts (largest {})",
        case.label,
        calls.len(),
        total_calldata,
        max_calldata,
    );
    let expected = poseidon_hash_span(
        [expected_program_hash(@case), expected_output_hash(@case)].span(),
    );
    assert!(fact == expected, "fact differs from upstream's circuit and output");
    assert!(verifier.is_verified(fact), "fact not registered");
    assert!(verifier.get_verification(fact).security_bits >= 96);
}

#[test]
fn circuit_start_matches_upstream_goldens() {
    start_matches(golden());
}

#[test]
fn circuit_start_matches_registry_blowup_2_fold_3() {
    start_matches(blowup_2_fold_3());
}

#[test]
fn contract_verifies_circuit_root() {
    contract_verifies(golden());
}

#[test]
fn contract_verifies_circuit_root_blowup_2_fold_3() {
    contract_verifies(blowup_2_fold_3());
}

/// Other log sizes give another circuit hash, hence another transcript: the first check drawn
/// from it fails.
#[test]
#[should_panic(expected: "interaction proof of work failed")]
fn circuit_rejects_wrong_component_log_sizes() {
    let case = golden();
    planned_calls(@case, [21, 23, 20, 21, 23].span(), None);
}

/// The proof starts with the output values: their count, then 4 limbs each. They are mixed into
/// the transcript before the interaction proof of work.
#[test]
#[should_panic(expected: "interaction proof of work failed")]
fn circuit_rejects_tampered_output() {
    let case = golden();
    planned_calls(@case, case.log_sizes, Some(1));
}

/// A Cairo program proven through the recursion (`tools/prove_recursive.py prove` with the
/// blowup 2 / fold 3 registry above): upstream's all_opcode_components program as the single
/// leaf's task. The fact the contract registers is the one a consumer computes from the program
/// hash and output with `recursion::single_leaf_fact`.
#[test]
fn contract_verifies_cairo_program_through_recursion() {
    let case = Case {
        label: "all_opcode_components through recursion",
        path: "tests/fixtures/all_opcode_recursive_root.proof.txt",
        log_sizes: [20, 23, 19, 20, 23].span(),
        circuit_hash: [
            4270028155, 1668892080, 2334285927, 387945971, 1400025356, 603066080, 239140740,
            3962895547,
        ],
        output: [
            2511067726, 2825728215, 1009042888, 2850212592, 2144174203, 4047852552, 833230320,
            1652882196,
        ],
    };
    let leaf_circuit_hash = [
        3773450754, 3575729395, 761153734, 1045944371, 1643542041, 3818567477, 1948354405,
        2523822682,
    ];
    let program_hash = 0xe3baf650c37ee3ce5918d307546be341d65f4fbeab17c6999ae2db6c80022;
    let fact = single_leaf_fact(leaf_circuit_hash, case.circuit_hash, program_hash, [0, 0].span());
    let verifier = deploy_verifier();
    let (calls, planned_fact) = planned_calls(@case, case.log_sizes, None);
    let (max_calldata, total_calldata) = send(verifier, calls);
    println!(
        "{}: {} calls, calldata {} felts (largest {})",
        case.label,
        calls.len(),
        total_calldata,
        max_calldata,
    );
    assert!(planned_fact == fact, "fact differs from the program's");
    assert!(verifier.is_verified(fact), "fact not registered");
}

/// starked-bitcoin's mainnet chain seal (SEAL-T, blocks 935,001–972,500) wrapped in a root proof
/// for upstream's Cairo circuit verifier (starked-bitcoin `data/sealroot972/root.proof` at
/// 9007fc4, issue #2). Expected values from its `root.json`: the root's output is
/// `blake2s(seal circuit_hash ‖ seal output digest)`, and the seal's output digest is what
/// starked-bitcoin's `verify-seal` derives from public chain data.
#[test]
fn contract_verifies_bitcoin_seal_root() {
    let seal_circuit_hash = [
        3934670826, 391511351, 719136569, 304486167, 1167379053, 3339598145, 1039672231, 1947942417,
    ];
    let seal_digest = [
        2773921443, 2482472710, 890792402, 3349749572, 233364921, 2215577369, 536209417, 137770052,
    ];
    let case = Case {
        label: "bitcoin seal root (blocks 935,001-972,500)",
        path: "tests/fixtures/seal_root_972500.proof.txt",
        log_sizes: [20, 23, 20, 21, 23].span(),
        circuit_hash: [
            1393991533, 4027298538, 89316388, 2877549114, 2476873082, 1330033113, 1091172338,
            1870532715,
        ],
        output: wrap(seal_circuit_hash, seal_digest),
    };
    assert!(
        case
            .output == [
                2424054693, 1787080750, 2878684667, 3727155870, 1145568999, 3971596382, 2205024339,
                3395161845,
            ],
        "root output differs from root.json",
    );
    start_matches(Case { label: "", path: case.path.clone(), ..case });
    contract_verifies(case);
}
