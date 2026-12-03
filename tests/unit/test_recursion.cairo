//! `recursion`: recomputing recursive-tree root outputs from the leaves' Cairo program and output,
//! against the trees of `tests/integration/test_circuit.cairo` (their leaves run the simple-output
//! task: program hash below, output 11, 13, 17).
use stwo_verifier_contract::recursion::{circuit_fact, fold, leaf_digest, single_leaf_fact};

/// The task's program hash (blake), from upstream's `leaf_preimage.json`.
const PROGRAM_HASH: felt252 = 0x32b88272d54b83880ebebd9c4292a650bee27d1575e82123391b6df2932e843;

fn output() -> Span<felt252> {
    [11, 13, 17].span()
}

/// Upstream's golden four-leaf tree: leaf circuit and multiverifier hashes from `root_packed.json`,
/// root output from `root_outputs.json`.
#[test]
fn four_leaf_golden_root() {
    let leaf_hash = [
        3537394242, 2036955938, 977379425, 18658195, 2047086281, 1158214858, 1109627913, 1626585834,
    ];
    let node_hash = [
        2778240789, 595050618, 3335645252, 1425055821, 2347129469, 4252222049, 2423842600,
        2537515023,
    ];
    let leaf = leaf_digest(PROGRAM_HASH, output());
    let node = fold(leaf_hash, leaf, leaf_hash, leaf);
    let root = fold(node_hash, node, node_hash, node);
    assert!(
        root == [
            897652633, 1382572116, 3969946465, 347296500, 2153515991, 2472657789, 1975506022,
            3786147232,
        ],
    );
}

/// The blowup 2 / fold 3 root: a single leaf (or the same leaf twice) under its own registry.
#[test]
fn single_leaf_root() {
    let leaf_hash = [
        3773450754, 3575729395, 761153734, 1045944371, 1643542041, 3818567477, 1948354405,
        2523822682,
    ];
    let root_hash = [
        4270028155, 1668892080, 2334285927, 387945971, 1400025356, 603066080, 239140740, 3962895547,
    ];
    let root_output = [
        675592642, 2335774921, 839256444, 1632500553, 2898564452, 1808576477, 287763700, 3884146278,
    ];
    let leaf = leaf_digest(PROGRAM_HASH, output());
    assert!(fold(leaf_hash, leaf, leaf_hash, leaf) == root_output);
    assert!(
        single_leaf_fact(
            leaf_hash, root_hash, PROGRAM_HASH, output()
        ) == circuit_fact(root_hash, root_output.span(),),
    );
}
