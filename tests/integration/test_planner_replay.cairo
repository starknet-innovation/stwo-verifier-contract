//! Replays the client's planned calls (tools/verify_proof.py --write-plan, with caller 0x1234 and
//! salt 7) against the deployed contracts: what the client would send, as written to a file by the
//! Python tool, must verify the proof. The gas reported is the calls' alone.
use snforge_std::fs::{FileTrait, read_txt};
use stwo_verifier_contract::contract::IStwoVerifierDispatcherTrait;
use super::test_contract_e2e::{deploy_verifier, parse_plan, send};

#[test]
fn planned_calls_verify_ret_opcode() {
    let verifier = deploy_verifier();
    let plan = read_txt(@FileTrait::new("tests/fixtures/ret_opcode.plan.txt"));
    let (calls, fact) = parse_plan(plan.span());
    send(verifier, calls);
    assert!(verifier.is_verified(fact), "fact not registered");
}

/// Upstream's golden recursive-tree root proof (see `test_circuit.cairo`), planned with
/// `--circuit 20,23,20,21,23`.
#[test]
fn planned_calls_verify_circuit_root() {
    let verifier = deploy_verifier();
    let plan = read_txt(@FileTrait::new("tests/fixtures/circuit_root.plan.txt"));
    let (calls, fact) = parse_plan(plan.span());
    send(verifier, calls);
    assert!(verifier.is_verified(fact), "fact not registered");
}
