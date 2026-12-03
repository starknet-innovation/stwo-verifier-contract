//! Exports every component of the stwo-circuits circuit AIR (`circuit_prover::circuit_air`) as a
//! flat op list, in the same format as `tools/airexport` (the lowering is shared, as source).
//!
//! The circuit has no claim-dependent constants, so there are no sentinels. Components with a
//! claim-set log size are exported at two log sizes, as for the Cairo AIR, so constants that
//! depend on the log size can be found.
//!
//! Also exports what the contract needs to lay out a circuit proof (`circuit`): per component its
//! column counts, relation uses per row and, for fixed-size components, its log size; and the
//! preprocessed columns in canonical order, each with the component that owns it. Upstream
//! orders a proof's preprocessed columns by a stable sort on log size of the variable-size
//! components' columns (in component order) followed by the fixed columns
//! (`circuit_common::preprocessed::layout_from_component_sizes`); a stable sort by log size of
//! the canonical order gives the same result.
use std::collections::HashMap;

use circuit_common::finalize::ComponentSizes;
use circuit_common::preprocessed::layout_from_component_sizes;
use circuit_prover::circuit_air::components::*;
use circuit_verifier::relations::CommonLookupElements;
use circuit_verifier::statement::all_circuit_components;
use serde_json::{json, Value};
use stwo::core::fields::qm31::QM31;

#[path = "../../airexport/src/lowering.rs"]
mod lowering;

fn export<E: stwo_constraint_framework::FrameworkEval>(name: &str, eval: &E, lg: u32) -> Value {
    lowering::export(name, eval, lg, HashMap::new())
}

fn lookup() -> CommonLookupElements {
    CommonLookupElements::dummy()
}

/// The components in `ComponentList` order (upstream `circuit_air/src/per_component.cairo`).
fn all(lg: u32) -> Vec<Value> {
    vec![
        export("eq", &eq::Eval { log_size: lg, common_lookup_elements: lookup() }, lg),
        export(
            "qm31_ops",
            &qm_31_ops::Eval {
                claim: qm_31_ops::Claim { log_size: lg },
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "triple_xor",
            &triple_xor::Eval {
                claim: triple_xor::Claim { log_size: lg },
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "m_31_to_u_32",
            &m_31_to_u_32::Eval {
                claim: m_31_to_u_32::Claim { log_size: lg },
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "blake_g_gate",
            &blake_g_gate::Eval {
                claim: blake_g_gate::Claim { log_size: lg },
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "verify_bitwise_xor_8",
            &verify_bitwise_xor_8::Eval {
                claim: verify_bitwise_xor_8::Claim {},
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "verify_bitwise_xor_12",
            &verify_bitwise_xor_12::Eval {
                claim: verify_bitwise_xor_12::Claim {},
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "verify_bitwise_xor_4",
            &verify_bitwise_xor_4::Eval {
                claim: verify_bitwise_xor_4::Claim {},
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "verify_bitwise_xor_7",
            &verify_bitwise_xor_7::Eval {
                claim: verify_bitwise_xor_7::Claim {},
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "verify_bitwise_xor_9",
            &verify_bitwise_xor_9::Eval {
                claim: verify_bitwise_xor_9::Claim {},
                common_lookup_elements: lookup(),
            },
            lg,
        ),
        export(
            "range_check_16",
            &range_check_16::Eval {
                claim: range_check_16::Claim {},
                common_lookup_elements: lookup(),
            },
            lg,
        ),
    ]
}

/// Log size given to every variable-size component when reading the canonical layout: larger
/// than any fixed component, so the variable columns sort after the fixed ones.
const VARIABLE_LOG_SIZE: u32 = 30;

fn circuit_info(components: &[Value]) -> Value {
    let size = 1usize << VARIABLE_LOG_SIZE;
    let layout = layout_from_component_sizes(&ComponentSizes {
        eq: size,
        qm31_ops: size,
        m31_to_u32: size,
        triple_xor: size,
        blake_g_gate: size,
    });
    let entries: Vec<(String, u32)> = layout.iter().map(|(id, s)| (id.id.clone(), *s)).collect();
    // Variable columns first (their insertion order), then the fixed ones (in sorted order).
    let mut canonical: Vec<(String, u32)> =
        entries.iter().filter(|(_, s)| *s == VARIABLE_LOG_SIZE).cloned().collect();
    canonical.extend(entries.iter().filter(|(_, s)| *s != VARIABLE_LOG_SIZE).cloned());
    let owner = |column: &str| -> usize {
        let owners: Vec<usize> = components
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c["preprocessed_columns"].as_array().unwrap().iter().any(|x| x == column)
            })
            .map(|(k, _)| k)
            .collect();
        assert_eq!(owners.len(), 1, "column {column} must have exactly one owner");
        owners[0]
    };
    let preprocessed: Vec<Value> = canonical
        .iter()
        .map(|(id, s)| json!({"id": id, "owner": owner(id), "fixed_log_size": if *s == VARIABLE_LOG_SIZE { Value::Null } else { json!(s) }}))
        .collect();

    let evals = all_circuit_components::<QM31>();
    let pp_log_sizes = layout;
    let mut out = vec![];
    for (k, (name, eval)) in evals.iter().enumerate() {
        assert_eq!(components[k]["name"], *name, "component order");
        let log_size = eval.log_size(&pp_log_sizes).unwrap();
        let uses: Vec<Value> = eval
            .relation_uses_per_row()
            .iter()
            .map(|u| json!([u.relation_id, u.uses]))
            .collect();
        out.push(json!({
            "name": name,
            "n_trace_columns": eval.trace_columns(),
            "n_interaction_columns": eval.interaction_columns(),
            "fixed_log_size": if log_size == VARIABLE_LOG_SIZE { Value::Null } else { json!(log_size) },
            "relation_uses_per_row": uses,
        }));
    }
    json!({"components": out, "preprocessed": preprocessed})
}

fn main() {
    let components = all(27);
    let circuit = circuit_info(&components);
    let preprocessed_canonical: Vec<Value> =
        circuit["preprocessed"].as_array().unwrap().iter().map(|c| c["id"].clone()).collect();
    let order: Vec<Value> = components.iter().map(|c| c["name"].clone()).collect();
    let out = json!({
        "sentinel_log_sizes": [27, 26],
        "components": components,
        "components_alt": all(26),
        "component_order": order,
        "preprocessed_canonical": preprocessed_canonical,
        "circuit": circuit,
    });
    println!("{}", serde_json::to_string(&out).unwrap());
}
