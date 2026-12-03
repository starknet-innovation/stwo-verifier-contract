//! Owner-only administration: ownership transfer, upgrades and library changes.
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    stop_cheat_caller_address,
};
use starknet::{ContractAddress, SyscallResultTrait};
use stwo_verifier_contract::contract::{IStwoVerifierDispatcher, IStwoVerifierDispatcherTrait};
use super::test_contract_e2e::{declare_class, deploy_verifier, owner};

fn other() -> ContractAddress {
    'other'.try_into().unwrap()
}

fn as_caller(verifier: IStwoVerifierDispatcher, caller: ContractAddress) {
    start_cheat_caller_address(verifier.contract_address, caller);
}

#[test]
fn ownership_moves_in_two_steps() {
    let verifier = deploy_verifier();
    as_caller(verifier, owner());
    verifier.transfer_ownership(other());
    assert!(verifier.owner() == owner(), "owner changed before acceptance");
    assert!(verifier.pending_owner() == other());
    as_caller(verifier, other());
    verifier.accept_ownership();
    stop_cheat_caller_address(verifier.contract_address);
    assert!(verifier.owner() == other());
    assert!(verifier.pending_owner() == 0.try_into().unwrap());
}

#[test]
#[should_panic(expected: "caller is not the pending owner")]
fn only_the_pending_owner_accepts() {
    let verifier = deploy_verifier();
    as_caller(verifier, owner());
    verifier.transfer_ownership(other());
    as_caller(verifier, 'third'.try_into().unwrap());
    verifier.accept_ownership();
}

#[test]
#[should_panic(expected: "caller is not the owner")]
fn only_the_owner_transfers_ownership() {
    let verifier = deploy_verifier();
    as_caller(verifier, other());
    verifier.transfer_ownership(other());
}

#[test]
#[should_panic(expected: "zero owner")]
fn ownership_cannot_go_to_zero() {
    let verifier = deploy_verifier();
    as_caller(verifier, owner());
    verifier.transfer_ownership(0.try_into().unwrap());
}

#[test]
#[should_panic(expected: "caller is not the owner")]
fn only_the_owner_upgrades() {
    let verifier = deploy_verifier();
    as_caller(verifier, other());
    verifier.upgrade(declare_class("StwoVerifier"));
}

#[test]
#[should_panic(expected: "caller is not the owner")]
fn only_the_owner_sets_libraries() {
    let verifier = deploy_verifier();
    let (start, compose, queries) = verifier.libraries();
    as_caller(verifier, other());
    verifier.set_libraries(start, compose, queries);
}

#[test]
fn setting_libraries_bumps_the_version() {
    let verifier = deploy_verifier();
    let (start, compose, queries) = verifier.libraries();
    as_caller(verifier, owner());
    verifier.set_libraries(start, queries, compose);
    assert!(verifier.version() == 2);
    let (_, new_compose, new_queries) = verifier.libraries();
    assert!(new_compose == queries && new_queries == compose);
}

#[test]
#[should_panic(expected: "zero class hash")]
fn libraries_cannot_be_zero() {
    let verifier = deploy_verifier();
    let (start, compose, _) = verifier.libraries();
    as_caller(verifier, owner());
    verifier.set_libraries(start, compose, 0.try_into().unwrap());
}

#[test]
fn constructor_rejects_a_zero_owner() {
    let verifier = deploy_verifier();
    let (start, compose, queries) = verifier.libraries();
    let mut args = array![];
    0_felt252.serialize(ref args);
    start.serialize(ref args);
    compose.serialize(ref args);
    queries.serialize(ref args);
    verifier.air_data_classes().serialize(ref args);
    let main = declare("StwoVerifier").unwrap_syscall().contract_class();
    assert!(main.deploy(@args).is_err(), "deployed with a zero owner");
}
