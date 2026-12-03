//! Upstream's Merkle multi-proof check (`verifier_core/src/vcs/verifier.cairo`), resumable: the
//! queue of (position with height bit, hash) is kept between calls, and each call consumes a
//! chunk of the hash witness.
use stwo_verifier_core::Hash;
use stwo_verifier_core::utils::pow2;
use stwo_verifier_core::vcs::blake2s_hasher::Blake2sMerkleHasher;

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct MerkleProgress {
    pub root: Hash,
    /// Pending nodes, by increasing position; positions carry the height bit (`2^height + i`).
    pub queue: Span<(u32, Hash)>,
    pub done: bool,
}

/// Starts a check from the leaves: (leaf position, leaf hash), in any order; repeated positions
/// must have equal hashes (upstream checks the values themselves). Query positions are sorted,
/// but their preprocessed-tree positions are not when the trace is taller than that tree.
pub fn merkle_start(root: Hash, tree_height: u32, leaves: Span<(u32, Hash)>) -> MerkleProgress {
    let leaves = sort_by_position(leaves);
    let layer_bit = pow2(tree_height);
    let mut queue: Array<(u32, Hash)> = array![];
    let mut prev: Option<(u32, Hash)> = None;
    for leaf in leaves {
        let (pos, hash) = *leaf;
        assert!(pos < layer_bit, "leaf position out of range");
        if let Some((p, h)) = prev {
            assert!(pos >= p, "leaves must be sorted");
            if pos == p {
                assert!(hash == h, "Queried values at same positions are inconsistent.");
                continue;
            }
        }
        queue.append((pos + layer_bit, hash));
        prev = Some((pos, hash));
    }
    assert!(!queue.is_empty(), "no leaves");
    MerkleProgress { root, queue: queue.span(), done: false }
}

/// Consumes `witness`. With `last`, the walk must reach the root with the witness used up
/// exactly; otherwise it may stop when the witness runs out.
pub fn merkle_continue(
    progress: MerkleProgress, witness: Span<Hash>, last: bool,
) -> MerkleProgress {
    assert!(!progress.done, "Merkle check already done");
    let mut queue: Array<(u32, Hash)> = array![];
    for e in progress.queue {
        queue.append(*e);
    }
    let mut witness = witness;
    loop {
        let (child_position, child_hash) = queue.pop_front().unwrap();
        let (parent_position, parity) = DivRem::div_rem(child_position, 2);
        if parent_position == 0 {
            assert!(witness.is_empty(), "Merkle Verification Error: Witness Too Long");
            assert!(child_hash == progress.root, "Merkle Verification Error: Root Mismatch");
            break MerkleProgress { root: progress.root, queue: [].span(), done: true };
        }
        // The sibling: the next queued node when it is the right sibling, else from the witness.
        let next_is_sibling = parity == 0
            && match queue.span().get(0) {
                Some(first) => {
                    let (p, _) = *first.unbox();
                    p == child_position + 1
                },
                None => false,
            };
        let sibling: Option<Hash> = if next_is_sibling {
            let (_, h) = queue.pop_front().unwrap();
            Some(h)
        } else {
            match witness.pop_front() {
                Some(h) => Some(*h),
                None => None,
            }
        };
        let Some(sibling) = sibling else {
            assert!(!last, "Merkle Verification Error: Witness Too Short");
            break pause(progress.root, child_position, child_hash, queue.span());
        };
        let parent = if parity == 1 {
            hash_pair(sibling, child_hash)
        } else {
            hash_pair(child_hash, sibling)
        };
        queue.append((parent_position, parent));
    }
}

/// Leaves in ascending position order, keeping the order of equal positions. Returns sorted
/// input as is; otherwise an insertion sort (a few dozen leaves).
pub fn sort_by_position(leaves: Span<(u32, Hash)>) -> Span<(u32, Hash)> {
    let mut sorted = true;
    let mut prev = 0;
    for leaf in leaves {
        let (pos, _) = *leaf;
        if pos < prev {
            sorted = false;
            break;
        }
        prev = pos;
    }
    if sorted {
        return leaves;
    }
    let mut out: Span<(u32, Hash)> = [].span();
    for leaf in leaves {
        let (pos, _) = *leaf;
        // Insert after every element at or below `pos`.
        let mut next: Array<(u32, Hash)> = array![];
        let mut placed = false;
        for e in out {
            let (p, _) = *e;
            if !placed && p > pos {
                next.append(*leaf);
                placed = true;
            }
            next.append(*e);
        }
        if !placed {
            next.append(*leaf);
        }
        out = next.span();
    }
    out
}

/// Puts the child back at the front of the queue and stops.
fn pause(root: Hash, position: u32, hash: Hash, rest: Span<(u32, Hash)>) -> MerkleProgress {
    let mut queue = array![(position, hash)];
    for e in rest {
        queue.append(*e);
    }
    MerkleProgress { root, queue: queue.span(), done: false }
}

fn hash_pair(left: Hash, right: Hash) -> Hash {
    Blake2sMerkleHasher::hash_node(Some((left, right)), [].span())
}

pub fn hash_leaf(values: Span<stwo_verifier_core::fields::m31::M31>) -> Hash {
    Blake2sMerkleHasher::hash_node(None, values)
}
