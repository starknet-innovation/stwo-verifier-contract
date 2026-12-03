//! The verifier's logic, split into library classes so each fits Starknet's bytecode limit. The
//! main contract (`contract.cairo`) holds the storage, checks each job's state hash and calls
//! these with `library_call`; they have no storage of their own.
//!
//! The state and the arguments of a step travel as raw felts (Serde of the types below): the
//! main contract only hashes the state, so it stays small. State by phase:
//! - sample mixing: `JobState`;
//! - composition and FRI commitment: `(JobState, ComposeState)`;
//! - queries, Merkle walks and FRI layers: `(JobState, QueryState)`.

pub const STEP_MIX_SAMPLES: u32 = 1;
pub const STEP_COMPOSE: u32 = 2;
pub const STEP_FRI_COMMIT: u32 = 3;
pub const STEP_QUERY_ROWS: u32 = 4;
pub const STEP_MERKLE_TREE_START: u32 = 5;
pub const STEP_MERKLE_STEP: u32 = 6;
pub const STEP_FRI_LAYER_OPEN: u32 = 7;
pub const STEP_FINISH: u32 = 8;

/// AIR of a proof, the first felt of a start input.
pub const AIR_CAIRO: felt252 = 0;
pub const AIR_CIRCUIT: felt252 = 1;

#[starknet::interface]
pub trait IStartLib<T> {
    /// `input`: the AIR (`AIR_*`), then a serialized `StartInput` (Cairo) or
    /// `CircuitStartInput` (circuit). Returns the serialized `StartOutput` and the state.
    fn start(self: @T, input: Span<felt252>) -> (Span<felt252>, Span<felt252>);
}

#[starknet::interface]
pub trait IStepLib<T> {
    /// Runs `step` on `state` with `args`. Returns the new state and the step's output.
    /// `air_data`: the classes holding the AIR programs (used by `compose`).
    fn run(
        self: @T,
        step: u32,
        state: Span<felt252>,
        args: Span<felt252>,
        air_data: Span<starknet::ClassHash>,
    ) -> (Span<felt252>, Span<felt252>);
}

pub fn serialized<T, +Serde<T>>(value: @T) -> Span<felt252> {
    let mut out = array![];
    value.serialize(ref out);
    out.span()
}

fn read<T, +Serde<T>>(ref data: Span<felt252>) -> T {
    Serde::deserialize(ref data).expect('malformed step data')
}

/// Start of a Cairo AIR proof.
#[starknet::contract]
pub mod StartLib {
    use crate::verifier::start::{StartInput, start};
    use super::AIR_CAIRO;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Impl of super::IStartLib<ContractState> {
        fn start(self: @ContractState, input: Span<felt252>) -> (Span<felt252>, Span<felt252>) {
            let mut input = input;
            assert!(
                *input.pop_front().expect('empty start input') == AIR_CAIRO, "not a Cairo proof"
            );
            let start_input: StartInput = super::read(ref input);
            assert!(input.is_empty(), "trailing start input");
            let out = start(start_input);
            let state = super::serialized(@out.state);
            (super::serialized(@out), state)
        }
    }
}

/// Start of a circuit AIR proof (a separate class: with the Cairo start it would not fit).
#[starknet::contract]
pub mod CircuitStartLib {
    use crate::verifier::start_circuit::{CircuitStartInput, start_circuit};
    use super::AIR_CIRCUIT;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Impl of super::IStartLib<ContractState> {
        fn start(self: @ContractState, input: Span<felt252>) -> (Span<felt252>, Span<felt252>) {
            let mut input = input;
            assert!(
                *input.pop_front().expect('empty start input') == AIR_CIRCUIT,
                "not a circuit proof",
            );
            let start_input: CircuitStartInput = super::read(ref input);
            assert!(input.is_empty(), "trailing start input");
            let out = start_circuit(start_input);
            let state = super::serialized(@out.state);
            (super::serialized(@out), state)
        }
    }
}

/// Sample mixing and composition.
#[starknet::contract]
pub mod ComposeLib {
    use stwo_verifier_core::fields::qm31::{QM31, QM31Serde};
    use crate::air_data::{IAirDataDispatcherTrait, IAirDataLibraryDispatcher};
    use crate::verifier::compose::{ComposeInput, ComposeState, compose, initial_compose_state};
    use crate::verifier::samples::mix_samples;
    use crate::verifier::state::{JobState, PHASE_COMPOSITION};
    use super::{STEP_COMPOSE, STEP_MIX_SAMPLES, read, serialized};

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Impl of super::IStepLib<ContractState> {
        fn run(
            self: @ContractState,
            step: u32,
            state: Span<felt252>,
            args: Span<felt252>,
            air_data: Span<starknet::ClassHash>,
        ) -> (Span<felt252>, Span<felt252>) {
            let mut state = state;
            let mut args = args;
            if step == STEP_MIX_SAMPLES {
                let job: JobState = read(ref state);
                let columns: Span<Span<QM31>> = read(ref args);
                assert!(state.is_empty() && args.is_empty(), "trailing step data");
                let job = mix_samples(job, columns);
                // The composition phase starts from the initial compose state.
                if job.phase == PHASE_COMPOSITION {
                    return (serialized(@(job, initial_compose_state())), [].span());
                }
                return (serialized(@job), [].span());
            }
            assert!(step == STEP_COMPOSE, "unknown step");
            let (job, cs): (JobState, ComposeState) = read(ref state);
            let input: ComposeInput = read(ref args);
            assert!(state.is_empty() && args.is_empty(), "trailing step data");
            let programs = load_programs(@input, air_data);
            let total = job.n_instances;
            let (job, cs, constants) = compose(job, cs, input, programs, total);
            (serialized(@(job, cs)), serialized(@constants))
        }
    }

    /// The programs of the components in `input`, indexed by component id (empty otherwise),
    /// read from the AIR data classes.
    fn load_programs(
        input: @ComposeInput, air_data: Span<starknet::ClassHash>,
    ) -> Span<Span<felt252>> {
        let classes = crate::air_data::COMPONENT_CLASS.span();
        let mut out: Array<Span<felt252>> = array![];
        for id in 0..classes.len() {
            let mut wanted = false;
            for entry in *input.instances {
                let (x, _) = *entry;
                if x == id {
                    wanted = true;
                    break;
                }
            }
            if !wanted {
                out.append([].span());
                continue;
            }
            let class_hash = *air_data.at((*classes.at(id)).into());
            let program = IAirDataLibraryDispatcher { class_hash }.program(id);
            // Component 41 (`pedersen_points_table_window_bits_9`) is not in the packed AIR.
            assert!(!program.is_empty(), "unsupported component");
            out.append(program);
        }
        out.span()
    }
}

/// FRI commitment, queried rows, Merkle walks, FRI layers and the final check.
#[starknet::contract]
pub mod QueriesLib {
    use stwo_verifier_core::Hash;
    use stwo_verifier_core::fields::qm31::QM31Serde;
    use stwo_verifier_core::poly::line::LinePoly;
    use crate::verifier::compose::{BatchConstants, ComposeState};
    use crate::verifier::packing::{unpack_hashes, unpack_qm31s};
    use crate::verifier::queries;
    use crate::verifier::queries::{QueryRow, QueryState, TermRun, chain_term_runs};
    use crate::verifier::state::{JobState, PHASE_DONE, hash_serialized};
    use super::{
        STEP_FINISH, STEP_FRI_COMMIT, STEP_FRI_LAYER_OPEN, STEP_MERKLE_STEP, STEP_MERKLE_TREE_START,
        STEP_QUERY_ROWS, read, serialized,
    };

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Impl of super::IStepLib<ContractState> {
        fn run(
            self: @ContractState,
            step: u32,
            state: Span<felt252>,
            args: Span<felt252>,
            air_data: Span<starknet::ClassHash>,
        ) -> (Span<felt252>, Span<felt252>) {
            let mut state = state;
            let mut args = args;
            if step == STEP_FRI_COMMIT {
                let (job, cs): (JobState, ComposeState) = read(ref state);
                let constants: Span<BatchConstants> = read(ref args);
                let term_runs: Span<Span<TermRun>> = read(ref args);
                let layer_roots: Span<Hash> = read(ref args);
                let last_layer_poly: LinePoly = read(ref args);
                let pow_nonce: u64 = read(ref args);
                assert!(state.is_empty() && args.is_empty(), "trailing step data");
                assert!(hash_serialized(@constants) == cs.constants_hash, "batch constants differ");
                for t in 0..4_u32 {
                    assert!(
                        chain_term_runs(*term_runs.at(t)) == *cs.term_layout_hashes.at(t),
                        "term layout differs",
                    );
                }
                let (job, qs) = queries::fri_commit(
                    job, constants, cs.term_layout_hashes, layer_roots, last_layer_poly, pow_nonce,
                );
                return (serialized(@(job, qs)), [].span());
            }
            let (job, qs): (JobState, QueryState) = read(ref state);
            assert!(state.is_empty(), "trailing state");
            let (job, qs, output) = if step == STEP_QUERY_ROWS {
                let constants: Span<BatchConstants> = read(ref args);
                let term_runs: Span<Span<TermRun>> = read(ref args);
                let rows: Span<QueryRow> = read(ref args);
                let (job, qs, answers) = queries::query_rows(job, qs, constants, term_runs, rows);
                (job, qs, serialized(@answers))
            } else if step == STEP_MERKLE_TREE_START {
                let leaves: Span<(u32, Hash)> = read(ref args);
                let witness: Span<felt252> = read(ref args);
                let last: bool = read(ref args);
                let qs = queries::merkle_tree_start(@job, qs, leaves);
                let (job, qs) = queries::merkle_step(job, qs, unpack_hashes(witness), last);
                (job, qs, [].span())
            } else if step == STEP_MERKLE_STEP {
                let witness: Span<felt252> = read(ref args);
                let last: bool = read(ref args);
                let (job, qs) = queries::merkle_step(job, qs, unpack_hashes(witness), last);
                (job, qs, [].span())
            } else if step == STEP_FRI_LAYER_OPEN {
                let answers: Span<felt252> = read(ref args);
                let fri_witness: Span<felt252> = read(ref args);
                let witness: Span<felt252> = read(ref args);
                let last: bool = read(ref args);
                let qs = queries::fri_layer_open(
                    @job, qs, unpack_qm31s(answers), unpack_qm31s(fri_witness),
                );
                let (job, qs) = queries::merkle_step(job, qs, unpack_hashes(witness), last);
                (job, qs, [].span())
            } else {
                assert!(step == STEP_FINISH, "unknown step");
                assert!(job.phase == PHASE_DONE, "verification not finished");
                let c = job.config;
                // Output: fact, security bits, n_queries, log blowup factor, PoW bits.
                let output = array![
                    job.fact,
                    (c.pow_bits + c.fri_config.log_blowup_factor * c.fri_config.n_queries).into(),
                    c.fri_config.n_queries.into(), c.fri_config.log_blowup_factor.into(),
                    c.pow_bits.into(),
                ]
                    .span();
                (job, qs, output)
            };
            assert!(args.is_empty(), "trailing step data");
            assert!(air_data.is_empty(), "no AIR data needed");
            (serialized(@(job, qs)), output)
        }
    }
}
