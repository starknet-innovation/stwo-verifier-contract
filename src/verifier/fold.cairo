//! FRI folding of a layer's decommitted subsets, as upstream's `SparseEvaluation::fold_circle` and
//! `fold_line` (`verifier_core/src/fri.cairo`), with every twiddle of the layer inverted in one
//! batch. Upstream inverts each twiddle on its own: an M31 inverse costs about 84 times a
//! multiplication in plain Cairo, and folding `2^k` values takes `2^k - 1` of them, which made
//! most of the cost of opening the FRI layers. The domain points are also built by additions
//! along each coset instead of one index-to-point conversion each.
use stwo_verifier_core::circle::{
    CirclePoint, CirclePointIndex, CirclePointIndexImpl, CirclePointIndexTrait, CirclePointM31Impl,
    CirclePointTrait, CosetImpl,
};
use stwo_verifier_core::fields::BatchInvertible;
use stwo_verifier_core::fields::m31::M31;
use stwo_verifier_core::fields::qm31::QM31;
use stwo_verifier_core::fri::SparseEvaluation;
use stwo_verifier_core::poly::circle::{CircleDomain, CircleDomainImpl};
use stwo_verifier_core::poly::line::LineDomain;
use stwo_verifier_core::poly::utils::fri_fold;
use stwo_verifier_core::utils::pow2;

/// `sparse.fold_circle(alpha, source_domain, fold_step)`.
pub fn fold_circle(
    sparse: @SparseEvaluation, alpha: QM31, source_domain: CircleDomain, fold_step: u32,
) -> Array<QM31> {
    // Twiddles in the order the folds use them: per subset, the y coordinates of the circle
    // fold, then the x coordinates of every line fold (`push_coset_xs`).
    let mut twiddles: Array<M31> = array![];
    let rev = bit_reverses(fold_step);
    let circle_step = if fold_step > 1 {
        CirclePointIndexImpl::subgroup_gen(fold_step - 1).to_point()
    } else {
        CirclePointTrait::zero()
    };
    for initial in *sparse.subset_domain_initial_indexes {
        if fold_step == 1 {
            twiddles.append(source_domain.at(*initial).y);
            continue;
        }
        // The fold uses the points at bit-reversed even indexes: the first half of the domain,
        // its half coset.
        let points = coset_points(
            source_domain.index_at(*initial), circle_step, pow2(fold_step - 1),
        );
        let mut xs = array![];
        let mut j = 0;
        while j < pow2(fold_step) {
            let p0 = *points.at(*rev.at(j));
            let p1 = *points.at(*rev.at(j + 2));
            twiddles.append(p0.y);
            twiddles.append(p1.y);
            xs.append(p0.x);
            j += 4;
        }
        push_coset_xs(xs.span(), ref twiddles);
    }
    let mut inverses = BatchInvertible::batch_inverse(twiddles).span();

    let mut folded = array![];
    for subset in sparse.subset_evals.span() {
        let mut evals = subset.span();
        if fold_step == 1 {
            let [v0, v1] = (*evals.try_into().unwrap()).unbox();
            folded.append(fri_fold(v0, v1, *inverses.pop_front().unwrap(), alpha));
            continue;
        }
        let mut line_evals = array![];
        while let Some(quad) = evals.multi_pop_front::<4>() {
            let [v0, v1, v2, v3] = quad.unbox();
            line_evals.append(fri_fold(v0, v1, *inverses.pop_front().unwrap(), alpha));
            line_evals.append(fri_fold(v2, v3, *inverses.pop_front().unwrap(), alpha));
        }
        folded.append(fold_coset(line_evals.span(), ref inverses, alpha * alpha));
    }
    assert!(inverses.is_empty(), "twiddles left over");
    folded
}

/// `sparse.fold_line(alpha, source_domain, fold_step)`.
pub fn fold_line(
    sparse: @SparseEvaluation, alpha: QM31, source_domain: LineDomain, fold_step: u32,
) -> Array<QM31> {
    let mut twiddles: Array<M31> = array![];
    let rev = bit_reverses(fold_step);
    let line_step = CirclePointIndexImpl::subgroup_gen(fold_step).to_point();
    for initial in *sparse.subset_domain_initial_indexes {
        // The x coordinates at bit-reversed even indexes: the first half of the coset.
        let points = coset_points(
            source_domain.coset.index_at(*initial), line_step, pow2(fold_step - 1),
        );
        let mut xs = array![];
        let mut j = 0;
        while j < pow2(fold_step) {
            xs.append((*points.at(*rev.at(j))).x);
            j += 2;
        }
        push_coset_xs(xs.span(), ref twiddles);
    }
    let mut inverses = BatchInvertible::batch_inverse(twiddles).span();

    let mut folded = array![];
    for subset in sparse.subset_evals.span() {
        folded.append(fold_coset(subset.span(), ref inverses, alpha));
    }
    assert!(inverses.is_empty(), "twiddles left over");
    folded
}

/// `bit_reverse_index(j, n_bits)` for every `j < 2^n_bits`, built by doubling: the same for
/// every subset of a layer, so computed once instead of bit by bit per point.
fn bit_reverses(n_bits: u32) -> Span<u32> {
    let mut rev = array![0_u32];
    for _ in 0..n_bits {
        // Entries for one more bit: each entry doubled, then each doubled plus one.
        let current = rev.span();
        let mut next = array![];
        for r in current {
            next.append(*r * 2);
        }
        for r in current {
            next.append(*r * 2 + 1);
        }
        rev = next;
    }
    rev.span()
}

/// The first `n` points of the coset starting at `initial` with step point `step`: one
/// conversion from index to point (about 40 times a point addition), then additions.
fn coset_points(
    initial: CirclePointIndex, step: CirclePoint<M31>, n: u32,
) -> Span<CirclePoint<M31>> {
    let mut point = initial.to_point();
    let mut points = array![point];
    for _ in 1..n {
        point = point + step;
        points.append(point);
    }
    points.span()
}

/// The x coordinates whose inverses upstream's `fold_coset` uses, in its order: per level, the
/// coordinates in pairs, the next level holding the doubles of each pair's first.
fn push_coset_xs(xs: Span<M31>, ref out: Array<M31>) {
    let mut current = xs;
    while current.len() > 1 {
        let mut next = array![];
        while let Some(pair) = current.multi_pop_front::<2>() {
            let [x0, x1] = pair.unbox();
            out.append(x0);
            out.append(x1);
            next.append(CirclePointM31Impl::double_x(x0));
        }
        current = next.span();
    }
    out.append(*current.at(0));
}

/// Upstream's `fold_coset`, taking the twiddle inverses from `inverses`.
fn fold_coset(eval: Span<QM31>, ref inverses: Span<M31>, alpha: QM31) -> QM31 {
    let mut current = eval;
    let mut alpha = alpha;
    while current.len() > 2 {
        let mut next = array![];
        while let Some(quad) = current.multi_pop_front::<4>() {
            let [v0, v1, v2, v3] = quad.unbox();
            next.append(fri_fold(v0, v1, *inverses.pop_front().unwrap(), alpha));
            next.append(fri_fold(v2, v3, *inverses.pop_front().unwrap(), alpha));
        }
        alpha = alpha * alpha;
        current = next.span();
    }
    let [v0, v1] = (*current.try_into().unwrap()).unbox();
    fri_fold(v0, v1, *inverses.pop_front().unwrap(), alpha)
}
