//! State of one split verification. Each step receives the state, checks it against the hash
//! stored for the job (done by the contract), does its work and returns the new state.
use core::poseidon::poseidon_hash_span;
use stwo_verifier_core::Hash;
use stwo_verifier_core::channel::Channel;
use stwo_verifier_core::circle::CirclePoint;
use stwo_verifier_core::fields::qm31::{QM31, QM31Serde};
use stwo_verifier_core::pcs::PcsConfig;

pub const PHASE_MIX_SAMPLES: u32 = 1;
pub const PHASE_COMPOSITION: u32 = 2;
pub const PHASE_FRI_COMMIT: u32 = 3;
pub const PHASE_QUERY_ROWS: u32 = 4;
pub const PHASE_MERKLE: u32 = 5;
pub const PHASE_FRI_LAYERS: u32 = 6;
pub const PHASE_DONE: u32 = 7;

pub const N_TREES: u32 = 4;

/// A run of `count` consecutive columns with the same log degree bound.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct ColumnRun {
    pub log_size: u32,
    pub count: u32,
}

#[derive(Drop, Copy, Serde, PartialEq)]
pub struct JobState {
    pub phase: u32,
    pub channel: Channel,
    pub config: PcsConfig,
    /// poseidon(program_hash, output_hash): of the proven Cairo program, or of the circuit and its
    /// outputs (see `verifier::start_circuit`).
    pub fact: felt252,
    /// Roots of the preprocessed, trace, interaction and composition trees.
    pub roots: Span<Hash>,
    pub trace_log_degree_bound: u32,
    /// For each tree, hash of its column log sizes (`Span<ColumnRun>`).
    pub layout_hashes: Span<felt252>,
    /// Number of columns and Merkle height of each tree.
    pub tree_columns: Span<u32>,
    pub tree_heights: Span<u32>,
    /// Hash of the component instances, in composition order.
    pub instances_hash: felt252,
    pub n_instances: u32,
    pub lookup_z: QM31,
    pub lookup_alpha: QM31,
    pub claim_params: Span<QM31>,
    /// Position in the preprocessed tree of each column, by the index the AIR programs use;
    /// empty when they are the same (see `AirContext`).
    pub preprocessed_map: Span<u32>,
    pub composition_coeff: QM31,
    pub oods_x: QM31,
    pub oods_y: QM31,
    /// Set by the sample-mixing pass.
    pub samples: SamplesState,
}

/// Progress of streaming the sampled values: into the channel (first pass), then into the
/// composition and quotient sums (second pass).
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct SamplesState {
    /// Tree and column the next sampled values belong to.
    pub tree: u32,
    pub column: u32,
    /// Streaming Blake2s state of the channel mix: compression state, byte count, buffer.
    pub blake_state: Span<u32>,
    pub blake_byte_count: u32,
    pub blake_buffer: Span<u32>,
    /// Running hash of the current tree's columns, and the finished trees' hashes.
    pub running_hash: felt252,
    pub tree_hashes: Span<felt252>,
    /// Number of FRI quotient terms (powers of the quotient coefficient) in the current tree so
    /// far, and in each finished tree.
    pub running_samples: u32,
    pub tree_samples: Span<u32>,
    /// Out-of-domain evaluation of the composition polynomial, from the composition tree.
    pub composition_eval: QM31,
    /// Random coefficient of the FRI quotients, drawn after the samples are mixed.
    pub quotient_coeff: QM31,
}

#[generate_trait]
pub impl JobStateImpl of JobStateTrait {
    fn hash(self: @JobState) -> felt252 {
        let mut out = array![];
        self.serialize(ref out);
        poseidon_hash_span(out.span())
    }

    fn oods_point(self: @JobState) -> CirclePoint<QM31> {
        CirclePoint { x: *self.oods_x, y: *self.oods_y }
    }
}

pub fn hash_serialized<T, +Serde<T>>(value: @T) -> felt252 {
    let mut out = array![];
    value.serialize(ref out);
    poseidon_hash_span(out.span())
}
