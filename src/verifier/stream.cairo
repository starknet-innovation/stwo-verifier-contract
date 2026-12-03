//! Upstream's Blake2s `mix_felts`, split over several calls: the compression state, byte count
//! and pending words are carried between calls. Gives the same digest as one `mix_felts` call.
use core::blake::{blake2s_compress, blake2s_finalize};
use stwo_verifier_core::SecureField;
use stwo_verifier_core::channel::Channel;
use stwo_verifier_core::channel::blake2s::new_channel;
use stwo_verifier_core::fields::qm31::QM31Trait;
use stwo_verifier_core::vcs::blake2s_hasher::Blake2sHash;
use stwo_verifier_utils::BLAKE2S_256_INITIAL_STATE;

#[derive(Drop, Clone, Serde, PartialEq, Debug)]
pub struct StreamingMix {
    pub state: [u32; 8],
    pub byte_count: u32,
    /// 0..=16 words not yet compressed; a full block is only compressed when another felt
    /// arrives, the last one goes to `blake2s_finalize`.
    pub buffer: Array<u32>,
}

pub fn mix_start(channel: @Channel) -> StreamingMix {
    let [d0, d1, d2, d3, d4, d5, d6, d7] = channel.digest.hash.unbox();
    StreamingMix {
        state: BLAKE2S_256_INITIAL_STATE,
        byte_count: 32,
        buffer: array![d0, d1, d2, d3, d4, d5, d6, d7],
    }
}

pub fn mix_update(s: StreamingMix, felts: Span<SecureField>) -> StreamingMix {
    let StreamingMix { state, mut byte_count, mut buffer } = s;
    let mut state = BoxTrait::new(state);
    for felt in felts {
        let msg_opt: Option<@Box<[u32; 16]>> = buffer.span().try_into();
        if let Some(msg) = msg_opt {
            state = blake2s_compress(state, byte_count, *msg);
            buffer = array![];
        }
        let [r0, r1, r2, r3] = felt.to_fixed_array();
        buffer.append(r0.into());
        buffer.append(r1.into());
        buffer.append(r2.into());
        buffer.append(r3.into());
        byte_count += 16;
    }
    StreamingMix { state: state.unbox(), byte_count, buffer }
}

/// The channel after mixing everything: a fresh digest and no draws, as `update_digest` leaves it.
pub fn mix_finish(s: StreamingMix) -> Channel {
    let StreamingMix { state, byte_count, mut buffer } = s;
    for _ in buffer.len()..16 {
        buffer.append(0);
    }
    let res = blake2s_finalize(
        BoxTrait::new(state), byte_count, *buffer.span().try_into().unwrap(),
    );
    new_channel(Blake2sHash { hash: res })
}

pub fn to_parts(s: StreamingMix) -> (Span<u32>, u32, Span<u32>) {
    let StreamingMix { state, byte_count, buffer } = s;
    (state.span(), byte_count, buffer.span())
}

pub fn from_parts(state: Span<u32>, byte_count: u32, buffer: Span<u32>) -> StreamingMix {
    let state: [u32; 8] = (*state.try_into().expect('bad blake state')).unbox();
    let mut words = array![];
    for w in buffer {
        words.append(*w);
    }
    StreamingMix { state, byte_count, buffer: words }
}
