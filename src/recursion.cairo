//! For contracts that consume facts of circuit proofs: recomputing what a recursive tree's root
//! proves, from the Cairo programs at its leaves (proving@5a7c5ed,
//! `stwo_run_and_prove_recursive_tree`).
//!
//! A leaf proves a run of the leaf simple bootloader on one task; its output digest is
//! `blake2s(encode(program_hash ‖ output))`, the task's program hash (blake) and output encoded
//! as `Blake2Felt252::encode_felts_to_u32s` does. A node folds two children:
//! `blake2s(left.circuit_hash ‖ left.digest ‖ right.circuit_hash ‖ right.digest)`. A
//! single-leaf tree folds its leaf with itself. The circuit hashes come from the circuit registry
//! the tree was proven with; a consumer pins the ones it trusts.
//!
//! The contract registers a verified circuit proof as `circuit_fact(circuit_hash, output)`.
use core::poseidon::poseidon_hash_span;
use stwo_verifier_utils::blake2s::hash_u32s;

/// Felts below this take two words in the encoding, others eight.
const SMALL_THRESHOLD: u256 = 0x8000000000000000;
const BIG_MARKER: u32 = 0x80000000;

/// The fact the contract registers for a verified circuit proof: `poseidon(program_hash,
/// output_hash)` with `program_hash = poseidon('stwo_circuit', circuit_hash words)` and
/// `output_hash = poseidon(output words)`.
pub fn circuit_fact(circuit_hash: [u32; 8], output: Span<u32>) -> felt252 {
    poseidon_hash_span([circuit_program_hash(circuit_hash), circuit_output_hash(output)].span())
}

pub fn circuit_program_hash(circuit_hash: [u32; 8]) -> felt252 {
    let mut data = array!['stwo_circuit'];
    for w in circuit_hash.span() {
        data.append((*w).into());
    }
    poseidon_hash_span(data.span())
}

pub fn circuit_output_hash(output: Span<u32>) -> felt252 {
    let mut data = array![];
    for w in output {
        data.append((*w).into());
    }
    poseidon_hash_span(data.span())
}

/// A leaf's output digest: `blake2s(encode(program_hash ‖ output))`.
pub fn leaf_digest(program_hash: felt252, output: Span<felt252>) -> [u32; 8] {
    let mut words = array![];
    encode_felt(program_hash, ref words);
    for x in output {
        encode_felt(*x, ref words);
    }
    hash_u32s(words.span()).unbox()
}

/// A node's output digest, from its two children.
pub fn fold(
    left_circuit_hash: [u32; 8],
    left_digest: [u32; 8],
    right_circuit_hash: [u32; 8],
    right_digest: [u32; 8],
) -> [u32; 8] {
    let mut words = array![];
    words.append_span(left_circuit_hash.span());
    words.append_span(left_digest.span());
    words.append_span(right_circuit_hash.span());
    words.append_span(right_digest.span());
    hash_u32s(words.span()).unbox()
}

/// The output digest of a root circuit over one child (as starked-bitcoin wraps its seal):
/// `blake2s(child.circuit_hash ‖ child.digest)`.
pub fn wrap(child_circuit_hash: [u32; 8], child_digest: [u32; 8]) -> [u32; 8] {
    let mut words = array![];
    words.append_span(child_circuit_hash.span());
    words.append_span(child_digest.span());
    hash_u32s(words.span()).unbox()
}

/// The fact of a single-leaf tree's root proving that `program_hash` output `output`: the leaf is
/// folded with itself by the root circuit.
pub fn single_leaf_fact(
    leaf_circuit_hash: [u32; 8],
    root_circuit_hash: [u32; 8],
    program_hash: felt252,
    output: Span<felt252>,
) -> felt252 {
    let digest = leaf_digest(program_hash, output);
    let root = fold(leaf_circuit_hash, digest, leaf_circuit_hash, digest);
    circuit_fact(root_circuit_hash, root.span())
}

/// `Blake2Felt252::encode_felts_to_u32s` for one felt: two big-endian words below 2^63, else
/// eight with the first word's top bit set.
fn encode_felt(x: felt252, ref words: Array<u32>) {
    let v: u256 = x.into();
    let [w0, w1, w2, w3] = u128_words(v.high);
    let [w4, w5, w6, w7] = u128_words(v.low);
    if v < SMALL_THRESHOLD {
        words.append(w6);
        words.append(w7);
    } else {
        words.append_span([w0 | BIG_MARKER, w1, w2, w3, w4, w5, w6, w7].span());
    }
}

/// Big-endian u32 words of a u128.
fn u128_words(x: u128) -> [u32; 4] {
    let (rest, d) = DivRem::div_rem(x, 0x100000000);
    let (rest, c) = DivRem::div_rem(rest, 0x100000000);
    let (a, b) = DivRem::div_rem(rest, 0x100000000);
    [a.try_into().unwrap(), b.try_into().unwrap(), c.try_into().unwrap(), d.try_into().unwrap()]
}
