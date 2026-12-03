//! Reference cost: upstream's single-call verifier on the fixture proofs (Blake2s, plain QM31).
use stwo_cairo_air::verify_cairo;
use crate::support::fixtures::load_proof;

#[test]
fn upstream_verify_ret_opcode() {
    verify_cairo(load_proof("tests/fixtures/ret_opcode.proof.txt"));
}

#[test]
fn upstream_verify_all_opcode_components() {
    verify_cairo(load_proof("tests/fixtures/all_opcode_components.proof.txt"));
}

#[test]
fn load_only_all_opcode_components() {
    let _ = load_proof("tests/fixtures/all_opcode_components.proof.txt");
}
