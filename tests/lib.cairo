mod integration {
    mod test_admin;
    mod test_air_components;
    mod test_air_interpreter;
    mod test_circuit;
    mod test_contract_e2e;
    mod test_planner_replay;
    mod test_split_verifier;
    mod test_upstream_cost;
}
mod unit {
    mod test_fold;
    mod test_interpreter_component;
    mod test_merkle;
    mod test_packing;
    mod test_recursion;
}
mod support {
    pub mod fixtures;
}
