# Brief: Stwo proof verifier as a Starknet contract

## Goal

Deploy a Starknet contract that verifies Stwo proofs, so that any contract can check on-chain
that a given proof is valid. The source is StarkWare's Cairo verifier,
[`stwo-cairo/stwo_cairo_verifier`](https://github.com/starkware-libs/stwo-cairo/tree/main/stwo_cairo_verifier).

## Where we start

The upstream verifier is already written in Cairo, but it is built to run off-chain and then be
proven (a proof checking another proof), not to run as a contract:

- It is a Scarb workspace of 9 crates. The entry point is the package `stwo_cairo_verifier`
  (`crates/cairo_verifier`), built as an executable with `cairo_execute`.
- `enable-gas = false`, and a `proving` profile turns on `unsafe-panic` to make the code smaller.
  Starknet contracts must have gas enabled.
- Its own tests run with `--max-n-steps 100000000`, which suggests that one verification costs
  far more than a single Starknet transaction allows. This has not been measured yet.
- It has a `poseidon252_verifier` feature. Poseidon is a cheap builtin on Starknet, so this is
  probably the variant to use on-chain.

## Before building: is a contract the right tool?

If the need is "prove some work off-chain and have Starknet accept the result", SNIP-36 virtual
block proving may already cover it, with no verifier contract. A contract is only needed if other
contracts must look up, on-chain, whether a given proof was verified. Settle this first.

## What decides whether it works

| Limit | Risk | Fallback if it doesn't fit |
| --- | --- | --- |
| Steps / L2 gas per transaction | One verification may cost more than one transaction allows | Split verification over several transactions and store progress between them (the pattern Herodotus' Integrity uses for Stone proofs) |
| Contract class size | The verifier may be bigger than a declared class is allowed to be | Split it into several classes and call them with `library_call` |
| Calldata size | Stwo proofs are large | Send the proof in chunks, or store a commitment and send only what each step needs |

The current limits must be checked against the Starknet version in force before we decide.

## Proposed approach

1. **Dependency, not a fork.** In this repo, depend on the upstream package pinned to a commit:
   ```toml
   stwo_cairo_verifier = { git = "https://github.com/starkware-libs/stwo-cairo", rev = "2b1fb4ded5496fb2db4e8261cd5ee5ef6b710839" }
   ```
   (`main` as of 2026-08-13.) Copy and change upstream code only if the dependency cannot
   compile with gas enabled.
2. **A thin contract.** Something like `verify(proof: Span<felt252>)`, which runs the verifier,
   saves the proof's hash as verified, and emits an event, plus `is_verified(hash) -> bool`.
3. **Real test proofs.** In a separate, untouched clone of `stwo-cairo`, build
   `stwo_cairo_prover` (`prove_from_compiled_program --proof-format cairo-serde`) to produce
   `proof.serde.json` files, and keep them here as test fixtures.
4. **Spike before design.** Verify one real proof in `snforge` and record steps, L2 gas, class
   size and calldata size, for both the Blake and Poseidon variants. Compare them with the
   Starknet limits.
5. **Choose the design from the numbers.** One contract if everything fits; otherwise
   multi-transaction or split classes (table above); or drop the contract in favour of SNIP-36.
6. **Then build, test, audit, and deploy on Sepolia first.** A verifier other contracts rely on
   needs a security audit before mainnet.

## Open questions

- Who uses this, and for which proofs (whose programs, how often)?
- Is SNIP-36 enough for that use?
- Does upstream's proof format change often? That decides how often we update the pin.
