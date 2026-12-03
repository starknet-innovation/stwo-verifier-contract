//! `fold`: batched-inverse FRI folding equals upstream's `SparseEvaluation` folds.
use stwo_verifier_contract::verifier::fold::{fold_circle, fold_line};
use stwo_verifier_core::circle::CosetImpl;
use stwo_verifier_core::fields::m31::M31;
use stwo_verifier_core::fields::qm31::{QM31, QM31Trait};
use stwo_verifier_core::fri::{SparseEvaluation, SparseEvaluationImpl};
use stwo_verifier_core::poly::circle::{CanonicCosetImpl, CanonicCosetTrait};
use stwo_verifier_core::poly::line::LineDomainImpl;
use stwo_verifier_core::utils::pow2;

fn m(x: u32) -> M31 {
    x.try_into().unwrap()
}

/// Pseudo-random values.
fn qm31(seed: u32) -> QM31 {
    let a: u64 = (seed.into() * 1103515245_u64 + 12345) % 0x7fffffff;
    let b: u64 = (a * 1103515245 + 12345) % 0x7fffffff;
    let c: u64 = (b * 1103515245 + 12345) % 0x7fffffff;
    let d: u64 = (c * 1103515245 + 12345) % 0x7fffffff;
    QM31Trait::from_fixed_array([m31(a), m31(b), m31(c), m31(d)])
}

fn m31(x: u64) -> M31 {
    let x: u32 = x.try_into().unwrap();
    m(x)
}

/// Three subsets of `2^fold_step` values at aligned initial indexes.
fn sparse(fold_step: u32, seed: u32) -> SparseEvaluation {
    let n = pow2(fold_step);
    let mut subsets = array![];
    let mut initials = array![];
    for s in 0..3_u32 {
        let mut values = array![];
        for i in 0..n {
            values.append(qm31(seed + s * 1000 + i));
        }
        subsets.append(values);
        initials.append((s * 5 + 1) * n);
    }
    SparseEvaluationImpl::new(subsets, initials.span())
}

fn check_circle(fold_step: u32) {
    let domain = CanonicCosetImpl::new(12).circle_domain();
    let alpha = qm31(77);
    let s = sparse(fold_step, 3);
    let expected = s.fold_circle(alpha, domain, fold_step);
    assert!(fold_circle(@s, alpha, domain, fold_step) == expected);
}

fn check_line(fold_step: u32) {
    let domain = LineDomainImpl::new_unchecked(CosetImpl::half_odds(11));
    let alpha = qm31(91);
    let s = sparse(fold_step, 5);
    let expected = s.fold_line(alpha, domain, fold_step);
    assert!(fold_line(@s, alpha, domain, fold_step) == expected);
}

#[test]
fn fold_circle_matches_upstream() {
    for k in 1..6_u32 {
        check_circle(k);
    }
}

#[test]
fn fold_line_matches_upstream() {
    for k in 1..6_u32 {
        check_line(k);
    }
}
