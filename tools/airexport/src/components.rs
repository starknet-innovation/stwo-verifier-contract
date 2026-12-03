// Generated from the regression-test constructors of stwo-cairo's Rust components (each
// component's `Eval`), with sentinel values for claim-dependent fields. See main.rs.
use crate::export;
use serde_json::Value;


pub fn sentinels() -> std::collections::HashMap<u32, &'static str> {
    let mut m = std::collections::HashMap::new();
    m.insert(2000000003u32, "add_mod_builtin_segment_start");
    m.insert(2000000005u32, "bitwise_builtin_segment_start");
    m.insert(2000000007u32, "ec_op_builtin_segment_start");
    m.insert(2000000009u32, "mul_mod_builtin_segment_start");
    m.insert(2000000011u32, "pedersen_builtin_segment_start");
    m.insert(2000000013u32, "pedersen_builtin_segment_start");
    m.insert(2000000015u32, "poseidon_builtin_segment_start");
    m.insert(2000000017u32, "range_check96_builtin_segment_start");
    m.insert(2000000019u32, "range_check_builtin_segment_start");
    m.insert(2000000021u32, "memory_id_to_big_offset");
    m
}

pub fn all(lg: u32) -> Vec<Value> {
    let mut out = vec![];
    { use cairo_air::components::add_ap_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("add_ap_opcode", &eval, lg)); }
    { use cairo_air::components::add_mod_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            add_mod_builtin_segment_start: 2000000003,
        }; out.push(export("add_mod_builtin", &eval, lg)); }
    { use cairo_air::components::add_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("add_opcode", &eval, lg)); }
    { use cairo_air::components::add_opcode_small::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("add_opcode_small", &eval, lg)); }
    { use cairo_air::components::assert_eq_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("assert_eq_opcode", &eval, lg)); }
    { use cairo_air::components::assert_eq_opcode_double_deref::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("assert_eq_opcode_double_deref", &eval, lg)); }
    { use cairo_air::components::assert_eq_opcode_imm::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("assert_eq_opcode_imm", &eval, lg)); }
    { use cairo_air::components::bitwise_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            bitwise_builtin_segment_start: 2000000005,
        }; out.push(export("bitwise_builtin", &eval, lg)); }
    { use cairo_air::components::blake_compress_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("blake_compress_opcode", &eval, lg)); }
    { use cairo_air::components::blake_g::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("blake_g", &eval, lg)); }
    { use cairo_air::components::blake_round::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("blake_round", &eval, lg)); }
    { use cairo_air::components::blake_round_sigma::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("blake_round_sigma", &eval, lg)); }
    { use cairo_air::components::call_opcode_abs::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("call_opcode_abs", &eval, lg)); }
    { use cairo_air::components::call_opcode_rel_imm::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("call_opcode_rel_imm", &eval, lg)); }
    { use cairo_air::components::cube_252::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("cube_252", &eval, lg)); }
    { use cairo_air::components::ec_op_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            ec_op_builtin_segment_start: 2000000007,
        }; out.push(export("ec_op_builtin", &eval, lg)); }
    { use cairo_air::components::generic_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("generic_opcode", &eval, lg)); }
    { use cairo_air::components::jnz_opcode_non_taken::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("jnz_opcode_non_taken", &eval, lg)); }
    { use cairo_air::components::jnz_opcode_taken::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("jnz_opcode_taken", &eval, lg)); }
    { use cairo_air::components::jump_opcode_abs::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("jump_opcode_abs", &eval, lg)); }
    { use cairo_air::components::jump_opcode_double_deref::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("jump_opcode_double_deref", &eval, lg)); }
    { use cairo_air::components::jump_opcode_rel::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("jump_opcode_rel", &eval, lg)); }
    { use cairo_air::components::jump_opcode_rel_imm::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("jump_opcode_rel_imm", &eval, lg)); }
    { use cairo_air::components::memory_address_to_id::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("memory_address_to_id", &eval, lg)); }
    { use cairo_air::components::memory_id_to_small::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("memory_id_to_small", &eval, lg)); }
    { use cairo_air::components::mul_mod_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            mul_mod_builtin_segment_start: 2000000009,
        }; out.push(export("mul_mod_builtin", &eval, lg)); }
    { use cairo_air::components::mul_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("mul_opcode", &eval, lg)); }
    { use cairo_air::components::mul_opcode_small::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("mul_opcode_small", &eval, lg)); }
    { use cairo_air::components::partial_ec_mul_generic::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("partial_ec_mul_generic", &eval, lg)); }
    { use cairo_air::components::partial_ec_mul_window_bits_18::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("partial_ec_mul_window_bits_18", &eval, lg)); }
    { use cairo_air::components::partial_ec_mul_window_bits_9::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("partial_ec_mul_window_bits_9", &eval, lg)); }
    { use cairo_air::components::pedersen_aggregator_window_bits_18::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("pedersen_aggregator_window_bits_18", &eval, lg)); }
    { use cairo_air::components::pedersen_aggregator_window_bits_9::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("pedersen_aggregator_window_bits_9", &eval, lg)); }
    { use cairo_air::components::pedersen_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            pedersen_builtin_segment_start: 2000000011,
        }; out.push(export("pedersen_builtin", &eval, lg)); }
    { use cairo_air::components::pedersen_builtin_narrow_windows::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            pedersen_builtin_segment_start: 2000000013,
        }; out.push(export("pedersen_builtin_narrow_windows", &eval, lg)); }
    { use cairo_air::components::pedersen_points_table_window_bits_18::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("pedersen_points_table_window_bits_18", &eval, lg)); }
    { use cairo_air::components::pedersen_points_table_window_bits_9::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("pedersen_points_table_window_bits_9", &eval, lg)); }
    { use cairo_air::components::poseidon_3_partial_rounds_chain::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("poseidon_3_partial_rounds_chain", &eval, lg)); }
    { use cairo_air::components::poseidon_aggregator::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("poseidon_aggregator", &eval, lg)); }
    { use cairo_air::components::poseidon_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            poseidon_builtin_segment_start: 2000000015,
        }; out.push(export("poseidon_builtin", &eval, lg)); }
    { use cairo_air::components::poseidon_full_round_chain::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("poseidon_full_round_chain", &eval, lg)); }
    { use cairo_air::components::poseidon_round_keys::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("poseidon_round_keys", &eval, lg)); }
    { use cairo_air::components::qm_31_add_mul_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("qm_31_add_mul_opcode", &eval, lg)); }
    { use cairo_air::components::range_check96_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            range_check96_builtin_segment_start: 2000000017,
        }; out.push(export("range_check96_builtin", &eval, lg)); }
    { use cairo_air::components::range_check_11::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_11", &eval, lg)); }
    { use cairo_air::components::range_check_12::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_12", &eval, lg)); }
    { use cairo_air::components::range_check_18::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_18", &eval, lg)); }
    { use cairo_air::components::range_check_20::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_20", &eval, lg)); }
    { use cairo_air::components::range_check_252_width_27::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_252_width_27", &eval, lg)); }
    { use cairo_air::components::range_check_3_3_3_3_3::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_3_3_3_3_3", &eval, lg)); }
    { use cairo_air::components::range_check_3_6_6_3::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_3_6_6_3", &eval, lg)); }
    { use cairo_air::components::range_check_4_3::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_4_3", &eval, lg)); }
    { use cairo_air::components::range_check_4_4::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_4_4", &eval, lg)); }
    { use cairo_air::components::range_check_4_4_4_4::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_4_4_4_4", &eval, lg)); }
    { use cairo_air::components::range_check_6::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_6", &eval, lg)); }
    { use cairo_air::components::range_check_7_2_5::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_7_2_5", &eval, lg)); }
    { use cairo_air::components::range_check_8::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_8", &eval, lg)); }
    { use cairo_air::components::range_check_9_9::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("range_check_9_9", &eval, lg)); }
    { use cairo_air::components::range_check_builtin::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
            range_check_builtin_segment_start: 2000000019,
        }; out.push(export("range_check_builtin", &eval, lg)); }
    { use cairo_air::components::ret_opcode::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("ret_opcode", &eval, lg)); }
    { use cairo_air::components::triple_xor_32::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("triple_xor_32", &eval, lg)); }
    { use cairo_air::components::verify_bitwise_xor_12::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("verify_bitwise_xor_12", &eval, lg)); }
    { use cairo_air::components::verify_bitwise_xor_4::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("verify_bitwise_xor_4", &eval, lg)); }
    { use cairo_air::components::verify_bitwise_xor_7::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("verify_bitwise_xor_7", &eval, lg)); }
    { use cairo_air::components::verify_bitwise_xor_8::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("verify_bitwise_xor_8", &eval, lg)); }
    { use cairo_air::components::verify_bitwise_xor_9::*; let eval = Eval {
            claim: Claim {},
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("verify_bitwise_xor_9", &eval, lg)); }
    { use cairo_air::components::verify_instruction::*; let eval = Eval {
            claim: Claim { log_size: lg },
            common_lookup_elements: cairo_air::relations::CommonLookupElements::dummy(),
        }; out.push(export("verify_instruction", &eval, lg)); }
    { use cairo_air::components::memory_id_to_big::*; let eval = BigEval::new(lg, 2000000021, cairo_air::relations::CommonLookupElements::dummy()); out.push(export("memory_id_to_big", &eval, lg)); }
    out
}
