//! Exports every Cairo AIR component's constraints as a flat op list ("AIR program") that an
//! on-chain interpreter evaluates at the OODS point. The lowering is in `lowering.rs`.
use serde_json::{json, Value};
use stwo_cairo_common::preprocessed_columns::preprocessed_trace::PreProcessedTrace;
use stwo_constraint_framework::FrameworkEval;

mod components;
mod lowering;

pub fn export<E: FrameworkEval>(name: &str, eval: &E, lg: u32) -> Value {
    lowering::export(name, eval, lg, components::sentinels())
}

fn main() {
    let ids: Vec<String> = PreProcessedTrace::canonical().ids().into_iter().map(|i| i.id).collect();
    // Two sentinel log sizes: constants that differ between the runs depend on the log size.
    for lg in [26, 27] {
        assert!(!ids.contains(&format!("seq_{lg}")), "sentinel log size collides");
    }
    let out = json!({
        "preprocessed_canonical": ids,
        "sentinel_log_sizes": [27, 26],
        "components": components::all(27),
        "components_alt": components::all(26),
    });
    println!("{}", serde_json::to_string(&out).unwrap());
}
