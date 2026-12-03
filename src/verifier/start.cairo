//! First step: everything up to the out-of-domain point, as in upstream's `verify_cairo` and
//! `verify` (stwo-cairo `cairo_air/src/lib.cairo`, `verifier_core/src/verifier.cairo`).
use core::num::traits::Zero;
use core::poseidon::poseidon_hash_span;
use stwo_cairo_air::claim::{CairoInteractionClaim, CairoInteractionClaimImpl, lookup_sum};
use stwo_cairo_air::claims::{CairoClaim, CairoClaimImpl};
use stwo_cairo_air::preprocessed_columns::preprocessed_root;
use stwo_cairo_air::{INTERACTION_POW_BITS, verify_claim};
use stwo_constraint_framework::LookupElementsImpl;
use stwo_constraint_framework::claim::ClaimTrait;
use stwo_verifier_core::Hash;
use stwo_verifier_core::channel::{Channel, ChannelTrait};
use stwo_verifier_core::circle::ChannelGetRandomCirclePointImpl;
use stwo_verifier_core::fields::m31::M31Trait;
use stwo_verifier_core::pcs::{PcsConfig, PcsConfigTrait};
use stwo_verifier_utils::blake2s::encode_and_hash_memory_section;
use stwo_verifier_utils::construct_f252;
use crate::cairo_air::layout::{claim_params, instances};
use crate::verifier::state::{ColumnRun, JobState, PHASE_MIX_SAMPLES, SamplesState, hash_serialized};

/// Minimum security of an accepted proof, in bits: pow_bits + log_blowup_factor * n_queries.
pub const MIN_SECURITY_BITS: u32 = 96;
/// Number of columns of the composition tree (2 polynomials × 4 QM31 coordinates).
const N_COMPOSITION_COLUMNS: u32 = 8;

#[derive(Drop, Serde)]
pub struct StartInput {
    /// The claim, with its program and output memory sections left empty: they come packed in
    /// `program` and `output` (upstream sends each value as 8 u32 limbs; a felt is 4.5x smaller).
    pub claim: CairoClaim,
    /// (memory id, value) of each program word, then of each output word.
    pub program: Span<(u32, felt252)>,
    pub output: Span<(u32, felt252)>,
    pub interaction_pow: u64,
    pub interaction_claim: CairoInteractionClaim,
    pub config: PcsConfig,
    /// Roots of the preprocessed, trace, interaction and composition trees.
    pub commitments: Span<Hash>,
    pub channel_salt: u32,
}

#[derive(Drop, Serde)]
pub struct StartOutput {
    pub state: JobState,
    pub program_hash: felt252,
    pub output_hash: felt252,
    /// Column log sizes of each tree, run-length encoded; each tree's is hashed into the state.
    pub layout: Span<Span<ColumnRun>>,
}

pub fn start(input: StartInput) -> StartOutput {
    let StartInput {
        claim,
        program,
        output,
        interaction_pow,
        interaction_claim,
        config,
        commitments,
        channel_salt,
    } = input;
    let claim = with_memory_sections(claim, unpack(program), unpack(output));
    assert!(config.security_bits() >= MIN_SECURITY_BITS, "security bits too low");
    let [pp_root, trace_root, interaction_root, composition_root] = (*commitments
        .try_into()
        .expect('expected 4 commitments'))
        .unbox();

    verify_claim(@claim);

    let mut channel: Channel = Default::default();
    channel.mix_felts([M31Trait::reduce_u32(channel_salt).into()].span());
    config.mix_into(ref channel);

    let log_blowup = config.fri_config.log_blowup_factor;
    let tree_log_sizes = claim.log_sizes();
    let [pp_sizes, trace_sizes, interaction_sizes]: [Span<u32>; 3] = (*tree_log_sizes
        .span()
        .try_into()
        .unwrap())
        .unbox();

    assert!(pp_root == preprocessed_root(log_blowup), "unexpected preprocessed root");
    channel.mix_commitment(pp_root);
    claim.mix_into(ref channel);
    channel.mix_commitment(trace_root);
    assert!(
        channel.verify_pow_nonce(INTERACTION_POW_BITS, interaction_pow),
        "interaction proof of work failed",
    );
    channel.mix_u64(interaction_pow);
    let lookup = LookupElementsImpl::draw(ref channel);
    assert!(lookup_sum(@claim, @lookup, @interaction_claim).is_zero(), "logup sum is not zero");
    interaction_claim.mix_into(ref channel);
    channel.mix_commitment(interaction_root);

    // The trace and interaction trees are lifted to the same height.
    let trace_lde = log_blowup + max(trace_sizes);
    assert!(trace_lde == log_blowup + max(interaction_sizes), "trace heights differ");
    let trace_log_degree_bound = trace_lde - log_blowup;

    let composition_coeff = channel.draw_secure_felt();
    channel.mix_commitment(composition_root);
    let oods = channel.get_random_point();

    let layout = array![
        runs(pp_sizes), runs(trace_sizes), runs(interaction_sizes),
        array![ColumnRun { log_size: trace_log_degree_bound, count: N_COMPOSITION_COLUMNS }].span(),
    ]
        .span();
    let instances = instances(@claim, interaction_claim.claimed_sums.span());

    let program_hash = construct_f252(
        encode_and_hash_memory_section(claim.public_data.public_memory.program),
    );
    let mut outputs = array![];
    for entry in claim.public_data.public_memory.output {
        let (_, val) = *entry;
        outputs.append(construct_f252(BoxTrait::new(val)));
    }
    let output_hash = poseidon_hash_span(outputs.span());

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
        tree_heights: array![
            log_blowup + max(pp_sizes), trace_lde, trace_lde, log_blowup + trace_log_degree_bound,
        ]
            .span(),
        instances_hash: crate::verifier::compose::hash_instances(instances.span()),
        n_instances: instances.len(),
        lookup_z: lookup.z,
        lookup_alpha: lookup.alpha,
        claim_params: claim_params(@claim.public_data),
        preprocessed_map: [].span(),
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

pub fn max(values: Span<u32>) -> u32 {
    let mut m = 0;
    for v in values {
        if *v > m {
            m = *v;
        }
    }
    m
}

/// Run-length encodes column log sizes.
pub fn runs(sizes: Span<u32>) -> Span<ColumnRun> {
    let mut out: Array<ColumnRun> = array![];
    let mut current = ColumnRun { log_size: 0, count: 0 };
    for size in sizes {
        if current.count > 0 && current.log_size == *size {
            current.count += 1;
        } else {
            if current.count > 0 {
                out.append(current);
            }
            current = ColumnRun { log_size: *size, count: 1 };
        }
    }
    if current.count > 0 {
        out.append(current);
    }
    out.span()
}


/// Memory words as upstream stores them: (id, 8 little-endian u32 limbs).
fn unpack(packed: Span<(u32, felt252)>) -> stwo_verifier_utils::MemorySection {
    let mut out = array![];
    for entry in packed {
        let (id, value) = *entry;
        out.append((id, stwo_verifier_utils::deconstruct_f252(value).unbox()));
    }
    out.span()
}

fn with_memory_sections(
    claim: CairoClaim,
    program: stwo_verifier_utils::MemorySection,
    output: stwo_verifier_utils::MemorySection,
) -> CairoClaim {
    assert!(claim.public_data.public_memory.program.is_empty(), "send the program packed");
    assert!(claim.public_data.public_memory.output.is_empty(), "send the output packed");
    let mut claim = claim;
    claim.public_data.public_memory.program = program;
    claim.public_data.public_memory.output = output;
    claim
}
