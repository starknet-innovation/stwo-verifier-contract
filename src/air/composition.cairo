//! Evaluates the composition polynomial of a whole AIR at the out-of-domain point, from component
//! programs. This is the single-call version; the split verifier runs `eval_component` over
//! several transactions with the same checks.
use stwo_verifier_core::fields::qm31::QM31;
use stwo_verifier_core::{ColumnSpan, TreeSpan};
use crate::air::interpreter::{
    AirContext, ComponentInstance, PreprocessedSamples, PreprocessedSamplesTrait, eval_component,
};

/// `programs[id]` is the program of component `id`. `mask_values` is the proof's sampled values
/// per tree (preprocessed, trace, interaction, composition).
pub fn eval_composition(
    programs: Span<Span<felt252>>,
    ctx: @AirContext,
    instances: Span<(u32, ComponentInstance)>,
    mask_values: TreeSpan<ColumnSpan<Span<QM31>>>,
    random_coeff: QM31,
) -> QM31 {
    assert!(mask_values.len() == 4, "expected 4 trees of sampled values");
    let mut preprocessed = PreprocessedSamples { values: *mask_values.at(0), used: 0 };
    let mut trace = *mask_values.at(1);
    let mut interaction = *mask_values.at(2);
    let mut sum: QM31 = core::num::traits::Zero::zero();
    for entry in instances {
        let (id, instance) = *entry;
        eval_component(
            *programs.at(id),
            ctx,
            @instance,
            ref trace,
            ref interaction,
            ref preprocessed,
            ref sum,
            random_coeff,
        );
    }
    assert!(trace.is_empty(), "unused trace samples");
    assert!(interaction.is_empty(), "unused interaction samples");
    preprocessed.validate_usage();
    sum
}
