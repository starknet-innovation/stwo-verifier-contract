//! `packing`: M31 and QM31 values and hashes round-trip through their 8-per-felt encoding, and
//! malformed felts are rejected.
use stwo_verifier_contract::verifier::merkle::hash_leaf;
use stwo_verifier_contract::verifier::packing::{
    pack_hashes, pack_m31s, pack_qm31s, unpack_hashes, unpack_m31s, unpack_qm31s,
};
use stwo_verifier_core::fields::m31::M31;
use stwo_verifier_core::fields::qm31::QM31Trait;

fn m(x: u32) -> M31 {
    x.try_into().unwrap()
}

/// `n` values covering every bit, including the largest M31.
fn values(n: u32) -> Span<M31> {
    let mut out = array![];
    for i in 0..n {
        let x: u64 = (i.into() * 0x2545F491_u64 + 0x7ffffffe) % 0x7fffffff;
        out.append(m(x.try_into().unwrap()));
    }
    out.span()
}

#[test]
fn m31s_round_trip() {
    for n in 0..26_u32 {
        let v = values(n);
        assert!(unpack_m31s(pack_m31s(v), n) == v);
    }
    let max = [m(0x7ffffffe); 8].span();
    assert!(unpack_m31s(pack_m31s(max), 8) == max);
}

#[test]
#[should_panic(expected: "nonzero padding")]
fn m31s_reject_nonzero_padding() {
    // Three values packed, two declared.
    unpack_m31s(pack_m31s(values(3)), 2);
}

#[test]
#[should_panic(expected: "nonzero padding")]
fn m31s_reject_bits_above_248() {
    unpack_m31s([0x100000000000000000000000000000000000000000000000000000000000000].span(), 8);
}

#[test]
#[should_panic(expected: "not a reduced M31")]
fn m31s_reject_unreduced_values() {
    // Value 4 (straddling the two 128-bit halves) equal to P.
    let p: felt252 = 0x7fffffff;
    let shift: felt252 = 0x10000000000000000000000000000000; // 2^124
    unpack_m31s([p * shift].span(), 8);
}

#[test]
fn qm31s_round_trip() {
    let v = values(24);
    let mut qs = array![];
    let mut i = 0;
    while i < v.len() {
        qs.append(QM31Trait::from_fixed_array([*v[i], *v[i + 1], *v[i + 2], *v[i + 3]]));
        i += 4;
    }
    let qs = qs.span();
    assert!(unpack_qm31s(pack_qm31s(qs)) == qs);
}

#[test]
fn hashes_round_trip() {
    let mut hashes = array![];
    for i in 0..5_u32 {
        hashes.append(hash_leaf([m(i), m(0x7ffffffe - i)].span()));
    }
    let hashes = hashes.span();
    assert!(unpack_hashes(pack_hashes(hashes)) == hashes);
}
