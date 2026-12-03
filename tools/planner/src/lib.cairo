//! Plans a verification with `stwo_verifier_contract::client::planner::plan`; run with
//! `scarb execute` (see tools/verify_proof.py).

#[executable]
fn main(input: Array<felt252>) -> Array<felt252> {
    stwo_verifier_contract::client::planner::plan(input.span())
}
