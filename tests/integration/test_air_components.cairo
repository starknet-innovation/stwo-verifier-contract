//! Walks a real proof component by component, comparing upstream's compiled component with the
//! interpreter after each one, so a mismatch names the component. Written once from the field
//! list of upstream's `CairoClaim`; if upstream adds a component, extend `walk` by hand (the
//! layout check in `step` fails first).
use core::num::traits::Zero;
use stwo_cairo_air::CairoProof;
use stwo_cairo_air::components::{
    add_ap_opcode, add_mod_builtin, add_opcode, add_opcode_small, assert_eq_opcode,
    assert_eq_opcode_double_deref, assert_eq_opcode_imm, bitwise_builtin, blake_compress_opcode,
    blake_g, blake_round, blake_round_sigma, call_opcode_abs, call_opcode_rel_imm, cube_252,
    ec_op_builtin, generic_opcode, jnz_opcode_non_taken, jnz_opcode_taken, jump_opcode_abs,
    jump_opcode_double_deref, jump_opcode_rel, jump_opcode_rel_imm, memory_address_to_id,
    memory_id_to_big, memory_id_to_small, mul_mod_builtin, mul_opcode, mul_opcode_small,
    partial_ec_mul_generic, partial_ec_mul_window_bits_18, partial_ec_mul_window_bits_9,
    pedersen_aggregator_window_bits_18, pedersen_aggregator_window_bits_9, pedersen_builtin,
    pedersen_builtin_narrow_windows, pedersen_points_table_window_bits_18,
    pedersen_points_table_window_bits_9, poseidon_3_partial_rounds_chain, poseidon_aggregator,
    poseidon_builtin, poseidon_full_round_chain, poseidon_round_keys, qm_31_add_mul_opcode,
    range_check96_builtin, range_check_11, range_check_12, range_check_18, range_check_20,
    range_check_252_width_27, range_check_3_3_3_3_3, range_check_3_6_6_3, range_check_4_3,
    range_check_4_4, range_check_4_4_4_4, range_check_6, range_check_7_2_5, range_check_8,
    range_check_9_9, range_check_builtin, ret_opcode, triple_xor_32, verify_bitwise_xor_12,
    verify_bitwise_xor_4, verify_bitwise_xor_7, verify_bitwise_xor_8, verify_bitwise_xor_9,
    verify_instruction,
};
use stwo_constraint_framework::component::AirComponent;
use stwo_constraint_framework::{LookupElementsImpl, PreprocessedMaskValuesImpl};
use stwo_verifier_contract::air::interpreter::{
    AirContext, ComponentInstance, PreprocessedSamples, PreprocessedSamplesTrait, eval_component,
};
use stwo_verifier_contract::cairo_air::layout::{claim_params, instances, seq_index};
use stwo_verifier_core::channel::{Channel, ChannelTrait};
use stwo_verifier_core::fields::qm31::QM31;
use stwo_verifier_core::utils::OptionExTrait;
use crate::support::fixtures::{load_air, load_proof};

fn pow2_u32(n: u32) -> u32 {
    let mut r: u32 = 1;
    for _ in 0..n {
        r = r * 2;
    }
    r
}

fn step(
    ref k: u32,
    id: u32,
    name: ByteArray,
    s_up: QM31,
    programs: Span<Span<felt252>>,
    ctx: @AirContext,
    instances: Span<(u32, ComponentInstance)>,
    ref t: Span<Span<QM31>>,
    ref i: Span<Span<QM31>>,
    ref pp: PreprocessedSamples,
    ref s: QM31,
    coeff: QM31,
) {
    let (got_id, instance) = *instances.at(k);
    assert!(got_id == id, "layout order differs at {}", name);
    eval_component(*programs.at(id), ctx, @instance, ref t, ref i, ref pp, ref s, coeff);
    assert!(s == s_up, "first difference at component {} (instance {})", name, k);
    k += 1;
}

fn walk(path: ByteArray) {
    let programs = load_air("tests/fixtures/cairo_air.program.txt");
    let programs = programs.span();
    let CairoProof {
        claim, interaction_pow: _, interaction_claim, stark_proof, channel_salt: _,
    } = load_proof(path);
    let mut channel: Channel = Default::default();
    channel.mix_u64(3);
    let lookup = LookupElementsImpl::draw(ref channel);
    let coeff = channel.draw_secure_felt();
    let mask = stark_proof.commitment_scheme_proof.sampled_values;
    let segments = claim.public_data.public_memory.public_segments;
    let ctx = AirContext {
        alpha_powers: lookup.alpha_powers.span(),
        z: lookup.z,
        claim_params: claim_params(@claim.public_data),
        seq_index: seq_index(),
        preprocessed_map: [].span(),
    };
    let instances = instances(@claim, interaction_claim.claimed_sums.span());
    let instances = instances.span();
    let mut up_sums = interaction_claim.claimed_sums.span();
    let mut pp_up = PreprocessedMaskValuesImpl::new(*mask.at(0));
    let mut t_up = *mask.at(1);
    let mut i_up = *mask.at(2);
    let mut s_up: QM31 = Zero::zero();
    let mut pp_ours = PreprocessedSamples { values: *mask.at(0), used: 0 };
    let mut t_ours = *mask.at(1);
    let mut i_ours = *mask.at(2);
    let mut s_ours: QM31 = Zero::zero();
    let mut k = 0;
    let cs = @claim;
    if let Some(c) = add_opcode::NewComponentImpl::try_new(cs.add_opcode, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            0,
            "add_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        add_opcode_small::NewComponentImpl::try_new(cs.add_opcode_small, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            1,
            "add_opcode_small",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        add_ap_opcode::NewComponentImpl::try_new(cs.add_ap_opcode, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            2,
            "add_ap_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        assert_eq_opcode::NewComponentImpl::try_new(cs.assert_eq_opcode, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            3,
            "assert_eq_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        assert_eq_opcode_imm::NewComponentImpl::try_new(
            cs.assert_eq_opcode_imm, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            4,
            "assert_eq_opcode_imm",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        assert_eq_opcode_double_deref::NewComponentImpl::try_new(
            cs.assert_eq_opcode_double_deref, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            5,
            "assert_eq_opcode_double_deref",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        blake_compress_opcode::NewComponentImpl::try_new(
            cs.blake_compress_opcode, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            6,
            "blake_compress_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        call_opcode_abs::NewComponentImpl::try_new(cs.call_opcode_abs, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            7,
            "call_opcode_abs",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        call_opcode_rel_imm::NewComponentImpl::try_new(
            cs.call_opcode_rel_imm, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            8,
            "call_opcode_rel_imm",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        generic_opcode::NewComponentImpl::try_new(cs.generic_opcode, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            9,
            "generic_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        jnz_opcode_non_taken::NewComponentImpl::try_new(
            cs.jnz_opcode_non_taken, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            10,
            "jnz_opcode_non_taken",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        jnz_opcode_taken::NewComponentImpl::try_new(cs.jnz_opcode_taken, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            11,
            "jnz_opcode_taken",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        jump_opcode_abs::NewComponentImpl::try_new(cs.jump_opcode_abs, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            12,
            "jump_opcode_abs",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        jump_opcode_double_deref::NewComponentImpl::try_new(
            cs.jump_opcode_double_deref, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            13,
            "jump_opcode_double_deref",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        jump_opcode_rel::NewComponentImpl::try_new(cs.jump_opcode_rel, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            14,
            "jump_opcode_rel",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        jump_opcode_rel_imm::NewComponentImpl::try_new(
            cs.jump_opcode_rel_imm, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            15,
            "jump_opcode_rel_imm",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) = mul_opcode::NewComponentImpl::try_new(cs.mul_opcode, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            16,
            "mul_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        mul_opcode_small::NewComponentImpl::try_new(cs.mul_opcode_small, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            17,
            "mul_opcode_small",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        qm_31_add_mul_opcode::NewComponentImpl::try_new(
            cs.qm_31_add_mul_opcode, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            18,
            "qm_31_add_mul_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) = ret_opcode::NewComponentImpl::try_new(cs.ret_opcode, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            19,
            "ret_opcode",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        verify_instruction::NewComponentImpl::try_new(cs.verify_instruction, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            20,
            "verify_instruction",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) = blake_round::NewComponentImpl::try_new(cs.blake_round, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            21,
            "blake_round",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) = blake_g::NewComponentImpl::try_new(cs.blake_g, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            22,
            "blake_g",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        blake_round_sigma::NewComponentImpl::try_new(cs.blake_round_sigma, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            23,
            "blake_round_sigma",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        triple_xor_32::NewComponentImpl::try_new(cs.triple_xor_32, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            24,
            "triple_xor_32",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        verify_bitwise_xor_12::NewComponentImpl::try_new(
            cs.verify_bitwise_xor_12, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            25,
            "verify_bitwise_xor_12",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        add_mod_builtin::NewComponentImpl::try_new(cs.add_mod_builtin, ref up_sums, @lookup) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.add_mod.start_ptr.value].span(),
            );
        step(
            ref k,
            26,
            "add_mod_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        bitwise_builtin::NewComponentImpl::try_new(cs.bitwise_builtin, ref up_sums, @lookup) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.bitwise.start_ptr.value].span(),
            );
        step(
            ref k,
            27,
            "bitwise_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        mul_mod_builtin::NewComponentImpl::try_new(cs.mul_mod_builtin, ref up_sums, @lookup) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.mul_mod.start_ptr.value].span(),
            );
        step(
            ref k,
            28,
            "mul_mod_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        pedersen_builtin::NewComponentImpl::try_new(cs.pedersen_builtin, ref up_sums, @lookup) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.pedersen.start_ptr.value].span(),
            );
        step(
            ref k,
            29,
            "pedersen_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        pedersen_builtin_narrow_windows::NewComponentImpl::try_new(
            cs.pedersen_builtin_narrow_windows, ref up_sums, @lookup,
        ) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.pedersen.start_ptr.value].span(),
            );
        step(
            ref k,
            30,
            "pedersen_builtin_narrow_windows",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        poseidon_builtin::NewComponentImpl::try_new(cs.poseidon_builtin, ref up_sums, @lookup) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.poseidon.start_ptr.value].span(),
            );
        step(
            ref k,
            31,
            "poseidon_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check96_builtin::NewComponentImpl::try_new(
            cs.range_check96_builtin, ref up_sums, @lookup,
        ) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.range_check_96.start_ptr.value].span(),
            );
        step(
            ref k,
            32,
            "range_check96_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_builtin::NewComponentImpl::try_new(
            cs.range_check_builtin, ref up_sums, @lookup,
        ) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.range_check_128.start_ptr.value].span(),
            );
        step(
            ref k,
            33,
            "range_check_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        ec_op_builtin::NewComponentImpl::try_new(cs.ec_op_builtin, ref up_sums, @lookup) {
        c
            .evaluate_constraints_at_point(
                ref s_up,
                ref pp_up,
                ref t_up,
                ref i_up,
                coeff,
                [segments.ec_op.start_ptr.value].span(),
            );
        step(
            ref k,
            34,
            "ec_op_builtin",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        partial_ec_mul_generic::NewComponentImpl::try_new(
            cs.partial_ec_mul_generic, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            35,
            "partial_ec_mul_generic",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        pedersen_aggregator_window_bits_18::NewComponentImpl::try_new(
            cs.pedersen_aggregator_window_bits_18, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            36,
            "pedersen_aggregator_window_bits_18",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        partial_ec_mul_window_bits_18::NewComponentImpl::try_new(
            cs.partial_ec_mul_window_bits_18, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            37,
            "partial_ec_mul_window_bits_18",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        pedersen_points_table_window_bits_18::NewComponentImpl::try_new(
            cs.pedersen_points_table_window_bits_18, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            38,
            "pedersen_points_table_window_bits_18",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        pedersen_aggregator_window_bits_9::NewComponentImpl::try_new(
            cs.pedersen_aggregator_window_bits_9, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            39,
            "pedersen_aggregator_window_bits_9",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        partial_ec_mul_window_bits_9::NewComponentImpl::try_new(
            cs.partial_ec_mul_window_bits_9, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            40,
            "partial_ec_mul_window_bits_9",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        pedersen_points_table_window_bits_9::NewComponentImpl::try_new(
            cs.pedersen_points_table_window_bits_9, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            41,
            "pedersen_points_table_window_bits_9",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        poseidon_aggregator::NewComponentImpl::try_new(
            cs.poseidon_aggregator, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            42,
            "poseidon_aggregator",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        poseidon_3_partial_rounds_chain::NewComponentImpl::try_new(
            cs.poseidon_3_partial_rounds_chain, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            43,
            "poseidon_3_partial_rounds_chain",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        poseidon_full_round_chain::NewComponentImpl::try_new(
            cs.poseidon_full_round_chain, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            44,
            "poseidon_full_round_chain",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) = cube_252::NewComponentImpl::try_new(cs.cube_252, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            45,
            "cube_252",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        poseidon_round_keys::NewComponentImpl::try_new(
            cs.poseidon_round_keys, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            46,
            "poseidon_round_keys",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_252_width_27::NewComponentImpl::try_new(
            cs.range_check_252_width_27, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            47,
            "range_check_252_width_27",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        memory_address_to_id::NewComponentImpl::try_new(
            cs.memory_address_to_id, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            48,
            "memory_address_to_id",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    let big = cs.memory_id_to_big.as_snap().unwrap();
    let mut offset: u32 = memory_id_to_big::LARGE_MEMORY_VALUE_ID_BASE;
    for log_size in big.big_log_sizes.span() {
        let c = memory_id_to_big::NewBigComponentImpl::new(
            *log_size, offset, *up_sums.pop_front().unwrap(), @lookup,
        );
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            49,
            "memory_id_to_big",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
        offset = offset + pow2_u32(*log_size);
    }
    if let Some(c) =
        memory_id_to_small::NewComponentImpl::try_new(cs.memory_id_to_small, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            50,
            "memory_id_to_small",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_6::NewComponentImpl::try_new(cs.range_check_6, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            51,
            "range_check_6",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_8::NewComponentImpl::try_new(cs.range_check_8, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            52,
            "range_check_8",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_11::NewComponentImpl::try_new(cs.range_check_11, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            53,
            "range_check_11",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_12::NewComponentImpl::try_new(cs.range_check_12, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            54,
            "range_check_12",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_18::NewComponentImpl::try_new(cs.range_check_18, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            55,
            "range_check_18",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_20::NewComponentImpl::try_new(cs.range_check_20, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            56,
            "range_check_20",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_4_3::NewComponentImpl::try_new(cs.range_check_4_3, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            57,
            "range_check_4_3",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_4_4::NewComponentImpl::try_new(cs.range_check_4_4, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            58,
            "range_check_4_4",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_9_9::NewComponentImpl::try_new(cs.range_check_9_9, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            59,
            "range_check_9_9",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_7_2_5::NewComponentImpl::try_new(cs.range_check_7_2_5, ref up_sums, @lookup) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            60,
            "range_check_7_2_5",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_3_6_6_3::NewComponentImpl::try_new(
            cs.range_check_3_6_6_3, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            61,
            "range_check_3_6_6_3",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_4_4_4_4::NewComponentImpl::try_new(
            cs.range_check_4_4_4_4, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            62,
            "range_check_4_4_4_4",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        range_check_3_3_3_3_3::NewComponentImpl::try_new(
            cs.range_check_3_3_3_3_3, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            63,
            "range_check_3_3_3_3_3",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        verify_bitwise_xor_4::NewComponentImpl::try_new(
            cs.verify_bitwise_xor_4, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            64,
            "verify_bitwise_xor_4",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        verify_bitwise_xor_7::NewComponentImpl::try_new(
            cs.verify_bitwise_xor_7, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            65,
            "verify_bitwise_xor_7",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        verify_bitwise_xor_8::NewComponentImpl::try_new(
            cs.verify_bitwise_xor_8, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            66,
            "verify_bitwise_xor_8",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    if let Some(c) =
        verify_bitwise_xor_9::NewComponentImpl::try_new(
            cs.verify_bitwise_xor_9, ref up_sums, @lookup,
        ) {
        c.evaluate_constraints_at_point(ref s_up, ref pp_up, ref t_up, ref i_up, coeff, [].span());
        step(
            ref k,
            67,
            "verify_bitwise_xor_9",
            s_up,
            programs,
            @ctx,
            instances,
            ref t_ours,
            ref i_ours,
            ref pp_ours,
            ref s_ours,
            coeff,
        );
    }
    assert!(k == instances.len());
    pp_up.validate_usage();
    pp_ours.validate_usage();
}

#[test]
fn ret_opcode_components_match_upstream() {
    walk("tests/fixtures/ret_opcode.proof.txt");
}

#[test]
fn all_opcode_components_match_upstream() {
    walk("tests/fixtures/all_opcode_components.proof.txt");
}
