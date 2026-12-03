//! First pass over the sampled values: mix them into the channel (upstream's
//! `mix_sampled_values`, streamed), hash each tree's columns for the second pass, and at the end
//! read the composition evaluation and draw the FRI quotient coefficient.
use core::poseidon::poseidon_hash_span;
use stwo_verifier_core::channel::ChannelTrait;
use stwo_verifier_core::fields::qm31::{QM31, QM31Serde, QM31Trait};
use crate::verifier::state::{JobState, N_TREES, PHASE_COMPOSITION, PHASE_MIX_SAMPLES};
use crate::verifier::stream::{from_parts, mix_finish, mix_start, mix_update, to_parts};

/// Hash of one sampled column chained onto `acc`.
pub fn chain_column(acc: felt252, column: Span<QM31>) -> felt252 {
    let mut data = array![acc, column.len().into()];
    for v in column {
        let [a, b, c, d] = v.to_fixed_array();
        data.append(a.into());
        data.append(b.into());
        data.append(c.into());
        data.append(d.into());
    }
    poseidon_hash_span(data.span())
}

/// Mixes the next sampled columns, in proof order (tree by tree, column by column).
pub fn mix_samples(state: JobState, columns: Span<Span<QM31>>) -> JobState {
    assert!(state.phase == PHASE_MIX_SAMPLES, "wrong phase");
    let mut s = state.samples;
    let mut mix = if s.blake_state.is_empty() {
        mix_start(@state.channel)
    } else {
        from_parts(s.blake_state, s.blake_byte_count, s.blake_buffer)
    };
    let mut tree_hashes: Array<felt252> = array![];
    for h in s.tree_hashes {
        tree_hashes.append(*h);
    }
    let mut tree_samples: Array<u32> = array![];
    for n in s.tree_samples {
        tree_samples.append(*n);
    }
    let mut composition_columns: Array<Span<QM31>> = array![];

    for column in columns {
        assert!(s.tree < N_TREES, "too many sampled columns");
        let column = *column;
        assert!(column.len() <= 2, "too many samples in a column");
        mix = mix_update(mix, column);
        s.running_hash = chain_column(s.running_hash, column);
        // Quotient terms: a column sampled at two points gets three (see `quotients`).
        s.running_samples += if column.len() == 2 {
            3
        } else {
            column.len()
        };
        if s.tree == N_TREES - 1 {
            composition_columns.append(column);
        }
        s.column += 1;
        if s.column == *state.tree_columns.at(s.tree) {
            tree_hashes.append(s.running_hash);
            tree_samples.append(s.running_samples);
            s.running_hash = 0;
            s.running_samples = 0;
            s.column = 0;
            s.tree += 1;
        }
    }
    s.tree_hashes = tree_hashes.span();
    s.tree_samples = tree_samples.span();

    let mut state = state;
    if s.tree < N_TREES {
        let (blake_state, byte_count, buffer) = to_parts(mix);
        s.blake_state = blake_state;
        s.blake_byte_count = byte_count;
        s.blake_buffer = buffer;
        state.samples = s;
        return state;
    }

    // All trees mixed. The composition tree must have come whole in this call.
    assert!(composition_columns.len() == 8, "composition tree must be sent in one call");
    s
        .composition_eval =
            composition_eval(
                composition_columns.span(), state.oods_x, state.trace_log_degree_bound,
            );
    let mut channel = mix_finish(mix);
    s.quotient_coeff = channel.draw_secure_felt();
    s.blake_state = [].span();
    s.blake_buffer = [].span();
    s.blake_byte_count = 0;
    state.channel = channel;
    state.samples = s;
    state.phase = PHASE_COMPOSITION;
    state
}

/// Upstream's `try_extract_composition_eval`: the composition polynomial is split in two halves,
/// `composition(z) = left(z) + pi^(log_size - 1)(z.x) * right(z)`.
fn composition_eval(columns: Span<Span<QM31>>, oods_x: QM31, trace_log_degree_bound: u32) -> QM31 {
    let mut values = array![];
    for column in columns {
        assert!((*column).len() == 1, "bad composition samples");
        values.append(*(*column).at(0));
    }
    let v = values.span();
    let left = QM31Trait::from_partial_evals([*v[0], *v[1], *v[2], *v[3]]);
    let right = QM31Trait::from_partial_evals([*v[4], *v[5], *v[6], *v[7]]);
    let mut x = oods_x;
    for _ in 0..(trace_log_degree_bound - 1) {
        let sq = x * x;
        x = sq + sq - core::num::traits::One::one();
    }
    left + x * right
}
