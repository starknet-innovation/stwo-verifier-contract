//! `merkle`: the walk accepts leaves in any order. Preprocessed-tree positions of sorted queries
//! are out of order when the trace is taller than that tree: with a height ratio of 1, queries
//! 1 and 2 map to leaves 1 and 0.
use stwo_verifier_contract::verifier::merkle::{
    hash_leaf, merkle_continue, merkle_start, sort_by_position,
};
use stwo_verifier_core::Hash;
use stwo_verifier_core::fields::m31::M31;
use stwo_verifier_core::pcs::verifier::prepare_preprocessed_query_positions;
use stwo_verifier_core::vcs::blake2s_hasher::Blake2sMerkleHasher;

fn leaf(i: u32) -> Hash {
    let v: M31 = i.try_into().unwrap();
    hash_leaf([v].span())
}

fn node(l: Hash, r: Hash) -> Hash {
    Blake2sMerkleHasher::hash_node(Some((l, r)), [].span())
}

/// The root of the height-2 tree over leaves 0..4.
fn root() -> Hash {
    node(node(leaf(0), leaf(1)), node(leaf(2), leaf(3)))
}

#[test]
fn preprocessed_positions_of_sorted_queries_are_not_sorted() {
    let pp = prepare_preprocessed_query_positions([1, 2].span(), 3, 2);
    assert!(pp == [1, 0].span());
}

#[test]
fn sort_keeps_sorted_input_and_orders_the_rest() {
    let sorted = [(0, leaf(0)), (2, leaf(2)), (2, leaf(2))].span();
    assert!(sort_by_position(sorted) == sorted);
    let mixed = [(3, leaf(3)), (1, leaf(1)), (0, leaf(0)), (1, leaf(1))].span();
    assert!(
        sort_by_position(mixed) == [(0, leaf(0)), (1, leaf(1)), (1, leaf(1)), (3, leaf(3))].span(),
    );
}

#[test]
fn walk_completes_from_unsorted_leaves() {
    let leaves = [(1, leaf(1)), (0, leaf(0)), (3, leaf(3)), (2, leaf(2))].span();
    let progress = merkle_continue(merkle_start(root(), 2, leaves), [].span(), true);
    assert!(progress.done);
}

#[test]
fn walk_completes_from_unsorted_leaves_with_a_witness() {
    // Leaves 1 and 0 (out of order); the witness is the hash of the right subtree.
    let leaves = [(1, leaf(1)), (0, leaf(0))].span();
    let witness = [node(leaf(2), leaf(3))].span();
    let progress = merkle_continue(merkle_start(root(), 2, leaves), witness, true);
    assert!(progress.done);
}

#[test]
#[should_panic(expected: "Queried values at same positions are inconsistent.")]
fn unsorted_leaves_with_different_hashes_at_one_position_are_rejected() {
    let leaves = [(1, leaf(1)), (0, leaf(0)), (1, leaf(3))].span();
    merkle_start(root(), 2, leaves);
}

#[test]
#[should_panic(expected: "Merkle Verification Error: Root Mismatch")]
fn unsorted_leaves_with_a_wrong_hash_are_rejected() {
    let leaves = [(1, leaf(1)), (0, leaf(2)), (3, leaf(3)), (2, leaf(2))].span();
    merkle_continue(merkle_start(root(), 2, leaves), [].span(), true);
}
