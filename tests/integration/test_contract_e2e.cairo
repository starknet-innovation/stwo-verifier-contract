//! Full verification through the deployed contracts, as a client runs it: plan the calls with
//! `client::planner` (which keeps each within Starknet's calldata limit), then send them.
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    stop_cheat_caller_address,
};
use starknet::syscalls::call_contract_syscall;
use starknet::{ClassHash, ContractAddress, SyscallResultTrait};
use stwo_verifier_contract::client::planner::plan;
use stwo_verifier_contract::contract::{IStwoVerifierDispatcher, IStwoVerifierDispatcherTrait};

pub const CALLER: felt252 = 0x1234;

pub fn owner() -> ContractAddress {
    'owner'.try_into().unwrap()
}

pub fn declare_class(name: ByteArray) -> ClassHash {
    *declare(name).unwrap_syscall().contract_class().class_hash
}

pub fn deploy_verifier() -> IStwoVerifierDispatcher {
    let start = array![declare_class("StartLib"), declare_class("CircuitStartLib")].span();
    let compose = declare_class("ComposeLib");
    let queries = declare_class("QueriesLib");
    let main = declare("StwoVerifier").unwrap_syscall().contract_class();
    let mut data_classes = array![];
    for k in 0..stwo_verifier_contract::air_data::N_DATA_CLASSES {
        data_classes.append(declare_class(format!("AirData{}", k)));
    }
    let mut args = array![];
    owner().serialize(ref args);
    start.serialize(ref args);
    compose.serialize(ref args);
    queries.serialize(ref args);
    data_classes.span().serialize(ref args);
    let (address, _) = main.deploy(@args).unwrap_syscall();
    IStwoVerifierDispatcher { contract_address: address }
}

/// The planner's calls for `proof_path`, sent by `CALLER` with `salt`.
pub fn planned_calls(
    proof_path: ByteArray, salt: felt252,
) -> (Span<(felt252, Span<felt252>)>, felt252) {
    let air = read_txt(@FileTrait::new("tests/fixtures/cairo_air.program.txt"));
    let proof = read_txt(@FileTrait::new(proof_path));
    let mut input = array![CALLER, salt];
    for x in air {
        input.append(x);
    }
    input.append(stwo_verifier_contract::libs::AIR_CAIRO);
    for x in proof {
        input.append(x);
    }
    parse_plan(plan(input.span()).span())
}

/// A plan as output by the planner: n_calls, then (name, length, calldata) per call, then the
/// fact.
pub fn parse_plan(plan: Span<felt252>) -> (Span<(felt252, Span<felt252>)>, felt252) {
    let mut plan = plan;
    let n: u32 = (*plan.pop_front().unwrap()).try_into().unwrap();
    let mut calls = array![];
    for _ in 0..n {
        let name = *plan.pop_front().unwrap();
        let len: u32 = (*plan.pop_front().unwrap()).try_into().unwrap();
        calls.append((name, plan.slice(0, len)));
        plan = plan.slice(len, plan.len() - len);
    }
    let fact = *plan.pop_front().unwrap();
    assert!(plan.is_empty());
    (calls.span(), fact)
}

fn selector(name: felt252) -> felt252 {
    if name == 'start' {
        selector!("start")
    } else {
        assert!(name == 'step', "unknown function in the plan");
        selector!("step")
    }
}

/// Sends the calls from `CALLER`; returns the largest and the total calldata.
pub fn send(
    verifier: IStwoVerifierDispatcher, calls: Span<(felt252, Span<felt252>)>,
) -> (u32, u32) {
    let caller: ContractAddress = CALLER.try_into().unwrap();
    start_cheat_caller_address(verifier.contract_address, caller);
    let mut max_calldata = 0;
    let mut total_calldata = 0;
    for call in calls {
        let (name, calldata) = *call;
        total_calldata += calldata.len();
        if calldata.len() > max_calldata {
            max_calldata = calldata.len();
        }
        call_contract_syscall(verifier.contract_address, selector(name), calldata).unwrap_syscall();
    }
    stop_cheat_caller_address(verifier.contract_address);
    (max_calldata, total_calldata)
}

fn verify(proof_path: ByteArray, label: ByteArray) {
    let verifier = deploy_verifier();
    let (calls, fact) = planned_calls(proof_path, 'salt');
    let (max_calldata, total_calldata) = send(verifier, calls);
    println!(
        "{}: {} calls, calldata {} felts (largest {})",
        label,
        calls.len(),
        total_calldata,
        max_calldata,
    );
    assert!(verifier.is_verified(fact), "fact not registered");
    assert!(verifier.get_verification(fact).security_bits >= 96);
}

#[test]
fn contract_verifies_ret_opcode() {
    verify("tests/fixtures/ret_opcode.proof.txt", "ret_opcode");
}

/// Same program, proven with `fold_step` 3: three FRI folds per layer, packed FRI leaves.
#[test]
fn contract_verifies_ret_opcode_fold_step_3() {
    verify("tests/fixtures/ret_opcode_fold3.proof.txt", "ret_opcode fold_step 3");
}

#[test]
fn contract_verifies_all_opcode_components() {
    verify("tests/fixtures/all_opcode_components.proof.txt", "all_opcode_components");
}

#[test]
fn contract_verifies_all_opcode_components_fold_step_3() {
    verify(
        "tests/fixtures/all_opcode_components_fold3.proof.txt", "all_opcode_components fold_step 3",
    );
}

#[test]
#[should_panic(expected: "state differs from the job's")]
fn contract_rejects_a_state_that_is_not_the_jobs() {
    let verifier = deploy_verifier();
    let (calls, _) = planned_calls("tests/fixtures/ret_opcode.proof.txt", 'salt');
    send(verifier, calls.slice(0, 1));
    // The second call is a step: [job, step, state_len, state..., args...]. Change the state.
    let (name, calldata) = *calls.at(1);
    let mut tampered = array![];
    for i in 0..calldata.len() {
        let x = *calldata.at(i);
        tampered.append(if i == 3 {
            x + 1
        } else {
            x
        });
    }
    send(verifier, array![(name, tampered.span())].span());
}

/// A job can only be stepped by the account that started it: no one else can advance it with
/// bad data and make it fail.
#[test]
#[should_panic(expected: "state differs from the job's")]
fn contract_rejects_a_step_from_another_account() {
    let verifier = deploy_verifier();
    let (calls, _) = planned_calls("tests/fixtures/ret_opcode.proof.txt", 'salt');
    send(verifier, calls.slice(0, 1));
    let (_, calldata) = *calls.at(1);
    let other: ContractAddress = 'other'.try_into().unwrap();
    start_cheat_caller_address(verifier.contract_address, other);
    call_contract_syscall(verifier.contract_address, selector!("step"), calldata).unwrap_syscall();
}

/// Re-verifying a fact after an upgrade adds a record for the new version and keeps the old one,
/// so consumers that trust only the old version still find it.
#[test]
fn contract_keeps_a_record_per_version() {
    let verifier = deploy_verifier();
    let (calls, fact) = planned_calls("tests/fixtures/ret_opcode.proof.txt", 'salt');
    send(verifier, calls);
    let first = verifier.get_verification(fact);
    assert!(first.verifier_version == 1);

    // Same libraries, new version.
    let (start, compose, queries) = verifier.libraries();
    start_cheat_caller_address(verifier.contract_address, owner());
    verifier.set_libraries(start, compose, queries);
    stop_cheat_caller_address(verifier.contract_address);
    assert!(verifier.get_verification(fact) == first, "upgrade changed the record");

    let (calls, _) = planned_calls("tests/fixtures/ret_opcode.proof.txt", 'salt 2');
    send(verifier, calls);
    let second = verifier.get_verification(fact);
    assert!(second.verifier_version == 2);
    assert!(verifier.get_verification_at(fact, 2) == second);
    assert!(verifier.get_verification_at(fact, 1) == first, "old version's record lost");
    assert!(verifier.get_verification_at(fact, 3).verifier_version == 0);
}

/// A job started before an upgrade cannot continue on the new version.
#[test]
#[should_panic(expected: "verifier upgraded")]
fn contract_rejects_a_job_started_before_an_upgrade() {
    let verifier = deploy_verifier();
    let (calls, _) = planned_calls("tests/fixtures/ret_opcode.proof.txt", 'salt');
    send(verifier, calls.slice(0, 1));
    let (start, compose, queries) = verifier.libraries();
    start_cheat_caller_address(verifier.contract_address, owner());
    verifier.set_libraries(start, compose, queries);
    stop_cheat_caller_address(verifier.contract_address);
    send(verifier, calls.slice(1, 1));
}
