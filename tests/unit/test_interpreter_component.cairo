//! One component at a time, on synthetic samples: the interpreter must match upstream's compiled
//! component code.
use core::num::traits::Zero;
use stwo_cairo_air::components::ret_opcode;
use stwo_constraint_framework::component::AirComponent;
use stwo_constraint_framework::{LookupElementsImpl, PreprocessedMaskValuesImpl};
use stwo_verifier_contract::air::interpreter::{
    AirContext, ComponentInstance, PreprocessedSamples, eval_component, m31,
};
use stwo_verifier_contract::cairo_air::layout::seq_index;
use stwo_verifier_core::channel::{Channel, ChannelTrait};
use stwo_verifier_core::fields::qm31::QM31;
use crate::support::fixtures::load_air;

fn columns(ref channel: Channel, shape: Span<u32>) -> Span<Span<QM31>> {
    let mut out = array![];
    for n in shape {
        out.append(channel.draw_secure_felts(*n).span());
    }
    out.span()
}

fn ret_opcode_sums(random_coeff: QM31) -> (QM31, QM31) {
    let programs = load_air("tests/fixtures/cairo_air.program.txt");
    let mut channel: Channel = Default::default();
    channel.mix_u64(42);
    let lookup = LookupElementsImpl::draw(ref channel);
    let claimed_sum = channel.draw_secure_felt();
    let log_size = 9;
    let trace = columns(ref channel, [1; 16].span());
    let interaction = columns(ref channel, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2].span());

    // Upstream.
    let component = ret_opcode::Component {
        claim: ret_opcode::Claim { log_size }, claimed_sum, common_lookup_elements: lookup.clone(),
    };
    let mut expected: QM31 = Zero::zero();
    let mut pp = PreprocessedMaskValuesImpl::new([].span());
    let mut t = trace;
    let mut i = interaction;
    component
        .evaluate_constraints_at_point(ref expected, ref pp, ref t, ref i, random_coeff, [].span());
    pp.validate_usage();

    // Interpreter.
    let ctx = AirContext {
        alpha_powers: lookup.alpha_powers.span(),
        z: lookup.z,
        claim_params: [].span(),
        seq_index: seq_index(),
        preprocessed_map: [].span(),
    };
    let instance = ComponentInstance { log_size, claimed_sum, instance_params: [].span() };
    let mut got: QM31 = Zero::zero();
    let mut preprocessed = PreprocessedSamples { values: [].span(), used: 0 };
    let mut t = trace;
    let mut i = interaction;
    eval_component(
        *programs.at(19), @ctx, @instance, ref t, ref i, ref preprocessed, ref got, random_coeff,
    );
    (expected, got)
}

#[test]
fn ret_opcode_last_constraint() {
    let (expected, got) = ret_opcode_sums(Zero::zero());
    println!("upstream {:?}\ninterpreter {:?}", expected, got);
    assert!(expected == got);
}

#[test]
fn ret_opcode_all_constraints() {
    let mut channel: Channel = Default::default();
    let (expected, got) = ret_opcode_sums(channel.draw_secure_felt());
    assert!(expected == got);
}

/// Random samples shaped as `program`'s header describes: (trace, interaction).
fn masks_for(program: Span<felt252>, ref channel: Channel) -> (Span<Span<QM31>>, Span<Span<QM31>>) {
    let mut p = program;
    let mut trees = array![];
    let n_trace: u32 = (*p.pop_front().unwrap()).try_into().unwrap();
    let n_interaction: u32 = (*p.pop_front().unwrap()).try_into().unwrap();
    for n_cols in array![n_trace, n_interaction] {
        let n_two: u32 = (*p.pop_front().unwrap()).try_into().unwrap();
        let mut two = array![];
        for _ in 0..n_two {
            let idx: u32 = (*p.pop_front().unwrap()).try_into().unwrap();
            two.append(idx);
        }
        let mut shape = array![];
        let mut j = 0;
        for c in 0..n_cols {
            if j < two.len() && *two.at(j) == c {
                shape.append(2);
                j += 1;
            } else {
                shape.append(1);
            }
        }
        trees.append(columns(ref channel, shape.span()));
    }
    (*trees.at(0), *trees.at(1))
}

fn big_case(log_size: u32, offset: u32) {
    let programs = load_air("tests/fixtures/cairo_air.program.txt");
    // memory_id_to_big is component 49 in canonical order.
    let program = *programs.at(49);
    let mut channel: Channel = Default::default();
    channel.mix_u64(log_size.into());
    let lookup = LookupElementsImpl::draw(ref channel);
    let claimed_sum = channel.draw_secure_felt();
    let coeff = channel.draw_secure_felt();
    let (trace, interaction) = masks_for(program, ref channel);
    let pp_values = columns(ref channel, [1; 161].span());

    let component = stwo_cairo_air::components::memory_id_to_big::NewBigComponentImpl::new(
        log_size, offset, claimed_sum, @lookup,
    );
    let mut expected: QM31 = Zero::zero();
    let mut pp = PreprocessedMaskValuesImpl::new(pp_values);
    let mut t = trace;
    let mut i = interaction;
    component.evaluate_constraints_at_point(ref expected, ref pp, ref t, ref i, coeff, [].span());
    pp.values.squash();

    let ctx = AirContext {
        alpha_powers: lookup.alpha_powers.span(),
        z: lookup.z,
        claim_params: [Zero::zero(); 9].span(),
        seq_index: seq_index(),
        preprocessed_map: [].span(),
    };
    let instance = ComponentInstance {
        log_size, claimed_sum, instance_params: array![(3, m31(offset - 0x40000000))].span(),
    };
    let mut got: QM31 = Zero::zero();
    let mut preprocessed = PreprocessedSamples { values: pp_values, used: 0 };
    let mut t = trace;
    let mut i = interaction;
    eval_component(program, @ctx, @instance, ref t, ref i, ref preprocessed, ref got, coeff);
    println!("log_size {} offset {}: equal {}", log_size, offset, got == expected);
    assert!(got == expected);
}

#[test]
fn memory_id_to_big_small_log() {
    big_case(4, 0x40000000);
}

#[test]
fn memory_id_to_big_large_log() {
    big_case(20, 0x40000000);
}

#[test]
fn memory_id_to_big_second_instance() {
    big_case(10, 0x40000000 + 0x100000);
}
