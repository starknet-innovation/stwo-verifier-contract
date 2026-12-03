//! Starknet contract around the split verifier. Per verification job it stores only the hash of
//! the job's state. Each step takes the state (raw felts), checks its hash, runs the step in a
//! library class and stores the new state's hash; callers get the new state by simulating the
//! call first. Facts of verified proofs are registered for other contracts to query.
//!
//! The AIR programs live in data classes (`air_data.cairo`), fixed at deployment.

/// What is recorded for a verified fact.
#[derive(Drop, Copy, Serde, PartialEq, Debug, starknet::Store)]
pub struct Verification {
    pub security_bits: u32,
    pub n_queries: u32,
    pub log_blowup_factor: u32,
    pub pow_bits: u32,
    /// Version of the verifier (incremented on each upgrade) that verified it.
    pub verifier_version: u32,
}

#[starknet::interface]
pub trait IStwoVerifier<TState> {
    // Fact registry.
    fn is_verified(self: @TState, fact: felt252) -> bool;
    /// The record of the newest verifier version that verified `fact` (the strongest
    /// verification under that version).
    fn get_verification(self: @TState, fact: felt252) -> Verification;
    /// The strongest verification of `fact` under `verifier_version` (zero if none), for
    /// consumers that trust only some versions.
    fn get_verification_at(self: @TState, fact: felt252, verifier_version: u32) -> Verification;
    fn fact_hash(self: @TState, program_hash: felt252, output_hash: felt252) -> felt252;

    /// Starts a job. `input`: the AIR (`libs::AIR_*`), then a serialized
    /// `verifier::start::StartInput` (Cairo AIR) or `verifier::start_circuit::CircuitStartInput`
    /// (circuit AIR). Returns the job id
    /// (poseidon(caller, salt)) and the serialized `StartOutput`, whose `state` is the job's
    /// first state.
    fn start(ref self: TState, salt: felt252, input: Span<felt252>) -> (felt252, Span<felt252>);
    /// Runs step `step` (`libs::STEP_*`) of job `job_id`. `state` is the job's current state
    /// (as returned by the previous call), `args` the step's serialized arguments (see
    /// `libs.cairo`). Returns the new state and the step's output.
    fn step(
        ref self: TState, job_id: felt252, step: u32, state: Span<felt252>, args: Span<felt252>,
    ) -> (Span<felt252>, Span<felt252>);

    // Administration.
    fn owner(self: @TState) -> starknet::ContractAddress;
    /// Proposes a new owner, who becomes owner by calling `accept_ownership`.
    fn transfer_ownership(ref self: TState, new_owner: starknet::ContractAddress);
    fn accept_ownership(ref self: TState);
    fn pending_owner(self: @TState) -> starknet::ContractAddress;
    fn version(self: @TState) -> u32;
    fn upgrade(ref self: TState, new_class_hash: starknet::ClassHash);
    /// The library classes holding the verifier logic: the start of each AIR (indexed by
    /// `libs::AIR_*`), compose, queries.
    fn libraries(
        self: @TState,
    ) -> (Span<starknet::ClassHash>, starknet::ClassHash, starknet::ClassHash);
    /// Replaces the library classes. Counts as an upgrade: unfinished jobs must restart.
    fn set_libraries(
        ref self: TState,
        start: Span<starknet::ClassHash>,
        compose: starknet::ClassHash,
        queries: starknet::ClassHash,
    );
    /// The data classes holding the AIR programs (src/air_data.cairo), fixed at deployment.
    fn air_data_classes(self: @TState) -> Span<starknet::ClassHash>;
}

#[starknet::contract]
pub mod StwoVerifier {
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ClassHash, ContractAddress, SyscallResultTrait, get_caller_address};
    use crate::libs::{
        IStartLibDispatcherTrait, IStartLibLibraryDispatcher, IStepLibDispatcherTrait,
        IStepLibLibraryDispatcher, STEP_COMPOSE, STEP_FINISH, STEP_MIX_SAMPLES,
    };
    use super::{IStwoVerifier, Verification};

    #[storage]
    struct Storage {
        owner: ContractAddress,
        pending_owner: ContractAddress,
        version: u32,
        /// Start library of each AIR (`libs::AIR_*`).
        start_lib: Map<u32, ClassHash>,
        n_airs: u32,
        compose_lib: ClassHash,
        queries_lib: ClassHash,
        n_data_classes: u32,
        /// Data classes holding the AIR programs as constants: reading code is free, while
        /// storing the AIR in storage would cost ~0.016 STRK per felt.
        air_data_class: Map<u32, ClassHash>,
        /// Per job: `poseidon(caller, poseidon(state))` for its current state and the account that
        /// started it (1 once finished), and the version it began on. Only that account can step
        /// the job, so no one else can advance it with bad data.
        job_hash: Map<felt252, felt252>,
        job_version: Map<felt252, u32>,
        /// Per fact, the record of the newest version that verified it.
        facts: Map<felt252, Verification>,
        /// Per (fact, version), the strongest verification under that version.
        facts_at: Map<(felt252, u32), Verification>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        JobStarted: JobStarted,
        FactRegistered: FactRegistered,
        Upgraded: Upgraded,
        LibrariesSet: LibrariesSet,
        OwnershipProposed: OwnershipProposed,
        OwnershipTransferred: OwnershipTransferred,
    }

    #[derive(Drop, starknet::Event)]
    pub struct JobStarted {
        #[key]
        pub job_id: felt252,
    }

    /// Emitted when a job's verification becomes the record of its fact under its version.
    #[derive(Drop, starknet::Event)]
    pub struct FactRegistered {
        #[key]
        pub fact: felt252,
        #[key]
        pub job_id: felt252,
        pub verification: Verification,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Upgraded {
        pub class_hash: ClassHash,
        pub version: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct LibrariesSet {
        pub start: Span<ClassHash>,
        pub compose: ClassHash,
        pub queries: ClassHash,
        pub version: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OwnershipProposed {
        pub owner: ContractAddress,
        pub pending_owner: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OwnershipTransferred {
        pub previous_owner: ContractAddress,
        pub owner: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        start_libs: Span<ClassHash>,
        compose_lib: ClassHash,
        queries_lib: ClassHash,
        air_data_classes: Span<ClassHash>,
    ) {
        assert!(
            air_data_classes.len() == crate::air_data::N_DATA_CLASSES,
            "wrong number of data classes",
        );
        let mut k = 0;
        for c in air_data_classes {
            self.air_data_class.write(k, *c);
            k += 1;
        }
        self.n_data_classes.write(k);
        assert!(owner.into() != 0_felt252, "zero owner");
        self.owner.write(owner);
        self.version.write(1);
        self.write_libraries(start_libs, compose_lib, queries_lib);
    }

    /// A job's stored hash: its state, bound to the calling account.
    fn state_hash(state: Span<felt252>) -> felt252 {
        poseidon_hash_span([get_caller_address().into(), poseidon_hash_span(state)].span())
    }

    #[generate_trait]
    impl Internal of InternalTrait {
        fn only_owner(self: @ContractState) {
            assert!(get_caller_address() == self.owner.read(), "caller is not the owner");
        }

        fn write_libraries(
            ref self: ContractState, start: Span<ClassHash>, compose: ClassHash, queries: ClassHash,
        ) {
            assert!(!start.is_empty(), "no start library");
            assert!(compose.into() != 0_felt252, "zero class hash");
            assert!(queries.into() != 0_felt252, "zero class hash");
            let mut k = 0;
            for c in start {
                assert!((*c).into() != 0_felt252, "zero class hash");
                self.start_lib.write(k, *c);
                k += 1;
            }
            self.n_airs.write(k);
            self.compose_lib.write(compose);
            self.queries_lib.write(queries);
        }

        fn start_libs(self: @ContractState) -> Span<ClassHash> {
            let mut out = array![];
            for k in 0..self.n_airs.read() {
                out.append(self.start_lib.read(k));
            }
            out.span()
        }

        fn data_classes(self: @ContractState) -> Span<ClassHash> {
            let mut out = array![];
            for k in 0..self.n_data_classes.read() {
                out.append(self.air_data_class.read(k));
            }
            out.span()
        }
    }

    #[abi(embed_v0)]
    impl StwoVerifierImpl of IStwoVerifier<ContractState> {
        fn is_verified(self: @ContractState, fact: felt252) -> bool {
            self.facts.read(fact).verifier_version != 0
        }

        fn get_verification(self: @ContractState, fact: felt252) -> Verification {
            self.facts.read(fact)
        }

        fn get_verification_at(
            self: @ContractState, fact: felt252, verifier_version: u32,
        ) -> Verification {
            self.facts_at.read((fact, verifier_version))
        }

        fn fact_hash(self: @ContractState, program_hash: felt252, output_hash: felt252) -> felt252 {
            poseidon_hash_span([program_hash, output_hash].span())
        }

        fn start(
            ref self: ContractState, salt: felt252, input: Span<felt252>,
        ) -> (felt252, Span<felt252>) {
            let job_id = poseidon_hash_span([get_caller_address().into(), salt].span());
            assert!(self.job_hash.read(job_id) == 0, "job exists");
            let air: u32 = (*input.at(0)).try_into().expect('bad AIR');
            assert!(air < self.n_airs.read(), "unknown AIR");
            let (output, state) = IStartLibLibraryDispatcher {
                class_hash: self.start_lib.read(air),
            }
                .start(input);
            self.job_hash.write(job_id, state_hash(state));
            self.job_version.write(job_id, self.version.read());
            self.emit(JobStarted { job_id });
            (job_id, output)
        }

        fn step(
            ref self: ContractState,
            job_id: felt252,
            step: u32,
            state: Span<felt252>,
            args: Span<felt252>,
        ) -> (Span<felt252>, Span<felt252>) {
            let stored = self.job_hash.read(job_id);
            assert!(stored != 0, "unknown job");
            assert!(self.job_version.read(job_id) == self.version.read(), "verifier upgraded");
            assert!(stored == state_hash(state), "state differs from the job's");
            let compose = step == STEP_MIX_SAMPLES || step == STEP_COMPOSE;
            let (class_hash, air_data) = if compose {
                (self.compose_lib.read(), self.data_classes())
            } else {
                (self.queries_lib.read(), [].span())
            };
            let (new_state, output) = IStepLibLibraryDispatcher { class_hash }
                .run(step, state, args, air_data);
            if step != STEP_FINISH {
                self.job_hash.write(job_id, state_hash(new_state));
                return (new_state, output);
            }
            // Finished: output is (fact, security bits, n_queries, log blowup, PoW bits).
            let fact = *output.at(0);
            let verification = Verification {
                security_bits: (*output.at(1)).try_into().unwrap(),
                n_queries: (*output.at(2)).try_into().unwrap(),
                log_blowup_factor: (*output.at(3)).try_into().unwrap(),
                pow_bits: (*output.at(4)).try_into().unwrap(),
                verifier_version: self.version.read(),
            };
            // The job is finished: its state can no longer be used.
            self.job_hash.write(job_id, 1);
            // Keep the strongest verification of the fact under each version. A job starts and
            // finishes on the current version, the newest, so a write here also makes it the
            // fact's newest record.
            let key = (fact, verification.verifier_version);
            let previous = self.facts_at.read(key);
            if previous.verifier_version == 0
                || previous.security_bits < verification.security_bits {
                self.facts_at.write(key, verification);
                self.facts.write(fact, verification);
                self.emit(FactRegistered { fact, job_id, verification });
            }
            (new_state, output)
        }

        fn owner(self: @ContractState) -> ContractAddress {
            self.owner.read()
        }

        fn transfer_ownership(ref self: ContractState, new_owner: ContractAddress) {
            self.only_owner();
            assert!(new_owner.into() != 0_felt252, "zero owner");
            self.pending_owner.write(new_owner);
            self.emit(OwnershipProposed { owner: self.owner.read(), pending_owner: new_owner });
        }

        fn accept_ownership(ref self: ContractState) {
            let caller = get_caller_address();
            assert!(caller == self.pending_owner.read(), "caller is not the pending owner");
            let previous_owner = self.owner.read();
            self.owner.write(caller);
            self.pending_owner.write(0.try_into().unwrap());
            self.emit(OwnershipTransferred { previous_owner, owner: caller });
        }

        fn pending_owner(self: @ContractState) -> ContractAddress {
            self.pending_owner.read()
        }

        fn version(self: @ContractState) -> u32 {
            self.version.read()
        }

        fn upgrade(ref self: ContractState, new_class_hash: ClassHash) {
            self.only_owner();
            let version = self.version.read() + 1;
            self.version.write(version);
            starknet::syscalls::replace_class_syscall(new_class_hash).unwrap_syscall();
            self.emit(Upgraded { class_hash: new_class_hash, version });
        }

        fn libraries(self: @ContractState) -> (Span<ClassHash>, ClassHash, ClassHash) {
            (self.start_libs(), self.compose_lib.read(), self.queries_lib.read())
        }

        fn set_libraries(
            ref self: ContractState, start: Span<ClassHash>, compose: ClassHash, queries: ClassHash,
        ) {
            self.only_owner();
            self.write_libraries(start, compose, queries);
            let version = self.version.read() + 1;
            self.version.write(version);
            self.emit(LibrariesSet { start, compose, queries, version });
        }

        fn air_data_classes(self: @ContractState) -> Span<ClassHash> {
            self.data_classes()
        }
    }
}
