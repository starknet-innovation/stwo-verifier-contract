//! Compact calldata encodings. Calldata costs ~7,300 L2 gas per felt on Starknet (Sepolia,
//! 2026-11), far more than unpacking, so bulky inputs are packed:
//! - M31 values: 8 per felt (31 bits each, contiguous: below 2^248);
//! - Blake2s hashes: 2 felts (4 u32 words in each);
//! - QM31 values: 1 felt (4 × 31 bits).
use bounded_int::impls::{
    DivRemBoundedU64ByU32Shift, DivRemBoundedU96ByU32Shift, DivRemU128ByU32Shift,
};
use bounded_int::{BoundedInt, DivRemHelper, div_rem, upcast};
use stwo_verifier_core::Hash;
use stwo_verifier_core::fields::m31::M31;
use stwo_verifier_core::fields::qm31::{QM31, QM31Trait};

const NZ_2_32_B: NonZero<BoundedInt<0x100000000, 0x100000000>> = 0x100000000;
const NZ_2_31_B: NonZero<BoundedInt<0x80000000, 0x80000000>> = 0x80000000;
const NZ_2_27_B: NonZero<BoundedInt<0x8000000, 0x8000000>> = 0x8000000;

/// Bounded-int divisions splitting a 128-bit half of a packed felt into 31-bit values.
type B<const MAX: felt252> = BoundedInt<0, MAX>;
type C<const V: felt252> = BoundedInt<V, V>;
impl DivU128By2p31 of DivRemHelper<u128, C<0x80000000>> {
    type DivT = B<{ 0x2000000000000000000000000 - 1 }>; // 2^97 - 1
    type RemT = B<0x7fffffff>;
}
impl DivU97By2p31 of DivRemHelper<B<{ 0x2000000000000000000000000 - 1 }>, C<0x80000000>> {
    type DivT = B<{ 0x40000000000000000 - 1 }>; // 2^66 - 1
    type RemT = B<0x7fffffff>;
}
impl DivU66By2p31 of DivRemHelper<B<{ 0x40000000000000000 - 1 }>, C<0x80000000>> {
    type DivT = B<{ 0x800000000 - 1 }>; // 2^35 - 1
    type RemT = B<0x7fffffff>;
}
impl DivU35By2p31 of DivRemHelper<B<{ 0x800000000 - 1 }>, C<0x80000000>> {
    type DivT = B<15>;
    type RemT = B<0x7fffffff>;
}
impl DivU128By2p27 of DivRemHelper<u128, C<0x8000000>> {
    type DivT = B<{ 0x20000000000000000000000000 - 1 }>; // 2^101 - 1
    type RemT = B<0x7ffffff>;
}
impl DivU101By2p31 of DivRemHelper<B<{ 0x20000000000000000000000000 - 1 }>, C<0x80000000>> {
    type DivT = B<{ 0x400000000000000000 - 1 }>; // 2^70 - 1
    type RemT = B<0x7fffffff>;
}
impl DivU70By2p31 of DivRemHelper<B<{ 0x400000000000000000 - 1 }>, C<0x80000000>> {
    type DivT = B<{ 0x8000000000 - 1 }>; // 2^39 - 1
    type RemT = B<0x7fffffff>;
}
impl DivU39By2p31 of DivRemHelper<B<{ 0x8000000000 - 1 }>, C<0x80000000>> {
    type DivT = B<255>;
    type RemT = B<0x7fffffff>;
}
const NZ_2_32: NonZero<u128> = 0x100000000;
const P: u32 = 0x7fffffff;

fn m31(v: u32) -> M31 {
    match v.try_into() {
        Some(x) => x,
        None => panic!("not a reduced M31"),
    }
}

fn m31_u128(v: M31) -> u128 {
    let x: u32 = v.into();
    x.into()
}

/// `n` M31 values from `ceil(n / 8)` felts; each felt is `sum v_i * 2^(31 i)` (< 2^248).
/// Splits each felt's two 128-bit halves with `u128` divisions (a `u256` division per value cost
/// about 11k L2 gas, the largest part of checking a queried row): values 0..3 and the low 4 bits
/// of value 4 are in the low half, the rest in the high half.
pub fn unpack_m31s(packed: Span<felt252>, n: u32) -> Span<M31> {
    assert!(packed.len() == (n + 7) / 8, "bad packed M31 length");
    let mut out = array![];
    let mut left = n;
    for felt in packed {
        let x: u256 = (*felt).into();
        let (r, v0) = div_rem(x.low, NZ_2_31_B);
        let (r, v1) = div_rem(r, NZ_2_31_B);
        let (r, v2) = div_rem(r, NZ_2_31_B);
        let (low4, v3) = div_rem(r, NZ_2_31_B);
        let (h, high27) = div_rem(x.high, NZ_2_27_B);
        let (h, v5) = div_rem(h, NZ_2_31_B);
        let (h, v6) = div_rem(h, NZ_2_31_B);
        let (h, v7) = div_rem(h, NZ_2_31_B);
        let h: u32 = upcast(h);
        assert!(h == 0, "nonzero padding");
        let low4: u32 = upcast(low4);
        let high27: u32 = upcast(high27);
        let v4 = low4 + high27 * 16;
        let [v0, v1, v2, v3, v5, v6, v7]: [u32; 7] = [
            upcast(v0), upcast(v1), upcast(v2), upcast(v3), upcast(v5), upcast(v6), upcast(v7),
        ];
        if left >= 8 {
            out.append(m31(v0));
            out.append(m31(v1));
            out.append(m31(v2));
            out.append(m31(v3));
            out.append(m31(v4));
            out.append(m31(v5));
            out.append(m31(v6));
            out.append(m31(v7));
            left -= 8;
            continue;
        }
        let take = if left < 8 {
            left
        } else {
            8
        };
        let values = [v0, v1, v2, v3, v4, v5, v6, v7].span();
        for i in 0..8_u32 {
            let v = *values.at(i);
            if i < take {
                out.append(m31(v));
            } else {
                assert!(v == 0, "nonzero padding");
            }
        }
        left -= take;
    }
    out.span()
}

pub fn pack_m31s(values: Span<M31>) -> Span<felt252> {
    let mut out = array![];
    let mut i = 0;
    while i < values.len() {
        let mut acc: felt252 = 0;
        let mut shift: felt252 = 1;
        for j in 0..8_u32 {
            if i + j < values.len() {
                acc += m31_u128(*values.at(i + j)).into() * shift;
            }
            shift *= 0x80000000;
        }
        out.append(acc);
        i += 8;
    }
    out.span()
}

/// The four 32-bit words of `x`, least significant first (bounded-int divisions: no range
/// checks on the results).
fn words(x: u128) -> [u32; 4] {
    let (x, a) = div_rem(x, NZ_2_32_B);
    let (x, b) = div_rem(x, NZ_2_32_B);
    let (d, c) = div_rem(x, NZ_2_32_B);
    [upcast(a), upcast(b), upcast(c), upcast(d)]
}

fn join(w: [u32; 4]) -> u128 {
    let [a, b, c, d] = w;
    let a: u128 = a.into();
    let b: u128 = b.into();
    let c: u128 = c.into();
    let d: u128 = d.into();
    a + b * 0x100000000 + c * 0x10000000000000000 + d * 0x1000000000000000000000000
}

/// Hashes from 2 felts each (words 0..3 in the first, 4..7 in the second).
pub fn unpack_hashes(packed: Span<felt252>) -> Span<Hash> {
    assert!(packed.len() % 2 == 0, "bad packed hash length");
    let mut out = array![];
    let mut p = packed;
    while let Some(lo) = p.pop_front() {
        let hi = p.pop_front().unwrap();
        let lo: u128 = (*lo).try_into().expect('bad packed hash');
        let hi: u128 = (*hi).try_into().expect('bad packed hash');
        let [w0, w1, w2, w3] = words(lo);
        let [w4, w5, w6, w7] = words(hi);
        out.append(Hash { hash: BoxTrait::new([w0, w1, w2, w3, w4, w5, w6, w7]) });
    }
    out.span()
}

pub fn pack_hashes(hashes: Span<Hash>) -> Span<felt252> {
    let mut out = array![];
    for h in hashes {
        let [w0, w1, w2, w3, w4, w5, w6, w7] = h.hash.unbox();
        out.append(join([w0, w1, w2, w3]).into());
        out.append(join([w4, w5, w6, w7]).into());
    }
    out.span()
}

/// QM31 values from 1 felt each.
pub fn unpack_qm31s(packed: Span<felt252>) -> Span<QM31> {
    let mut out = array![];
    for felt in packed {
        let x: u128 = (*felt).try_into().expect('bad packed QM31');
        let (x, a) = div_rem(x, NZ_2_31_B);
        let (x, b) = div_rem(x, NZ_2_31_B);
        let (d, c) = div_rem(x, NZ_2_31_B);
        let d: u64 = upcast(d);
        let d: u32 = d.try_into().expect('bad packed QM31');
        out
            .append(
                QM31Trait::from_fixed_array(
                    [m31(upcast(a)), m31(upcast(b)), m31(upcast(c)), m31(d)],
                ),
            );
    }
    out.span()
}

pub fn pack_qm31s(values: Span<QM31>) -> Span<felt252> {
    let mut out = array![];
    for v in values {
        let [a, b, c, d] = v.to_fixed_array();
        let x = m31_u128(a)
            + m31_u128(b) * 0x80000000
            + m31_u128(c) * 0x4000000000000000
            + m31_u128(d) * 0x200000000000000000000000;
        out.append(x.into());
    }
    out.span()
}
