# stwo-verifier-contract

A Starknet contract that verifies [Stwo](https://github.com/starkware-libs/stwo) proofs, built on
StarkWare's Cairo verifier in
[`stwo-cairo`](https://github.com/starkware-libs/stwo-cairo/tree/main/stwo_cairo_verifier), and
registers verified facts (`poseidon(program_hash, output_hash)`) for other contracts to query.
It takes two kinds of proof:

- proofs of Cairo programs (the Cairo AIR);
- proofs of stwo-circuits circuits (the circuit AIR), the AIR of Stwo's recursion: a recursive
  tree's root proof stands for every proof folded into it. The fact is then
  `poseidon(poseidon('stwo_circuit', circuit hash), poseidon(output words))`; see
  `src/verifier/start_circuit.cairo`.

Status: verified a real proof on Sepolia (see docs/SPIKE.md); not audited, not on mainnet. See
[docs/SPIKE.md](docs/SPIKE.md) for the design, the measurements and the known limitations,
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) for the AI-assisted reviews and what we fixed,
and [docs/BRIEF.md](docs/BRIEF.md) for the original goal.

## How it works

One verification does not fit in one transaction, so it runs as a sequence of calls (about 65
for a small proof). Each call takes the verification state, checks it against the hash stored
for the job, does one step and stores the new state's hash. The AIRs (the constraints of Cairo and
of the circuit) are kept as constants in data classes and evaluated by an interpreter, so the code
fits Starknet's class size limit and other AIRs can be added as data plus a start step.

| Path | What |
| --- | --- |
| `src/contract.cairo` | the contract: storage, fact registry, one entry point per step |
| `src/libs.cairo` | the logic, split into library classes: a start per AIR, compose, queries |
| `src/verifier/` | the steps |
| `src/air/` | the AIR interpreter |
| `src/cairo_air/layout.cairo`, `src/circuit_air/layout.cairo` | each AIR's components (generated) |
| `vendor/stwo-cairo` | upstream verifier crates plus `vendor/patches` (`scripts/vendor-upstream.sh`) |
| `tools/airexport`, `tools/circuitexport`, `tools/air_pack.py` | export the AIRs from upstream as data (`scripts/gen-air.sh`) |
| `tools/planner`, `tools/verify_proof.py` | client: plan the calls for a proof and send them |
| `tools/prove_recursive.py`, `src/recursion.cairo` | prove a Cairo program through the recursion; recompute its fact |

## Develop

```sh
./scripts/check.sh          # format, lint, build, tests
./scripts/check.sh --fast   # skips the tests
```

The tests verify real proofs (`tests/fixtures`) and need about 15 GB of memory and several
minutes.

## Verify a proof

```sh
python3 -I tools/verify_proof.py --proof proof.serde.json --caller 0xYOUR_ACCOUNT
```

prints the plan. Add `--send --contract 0xVERIFIER --account NAME --profile PROFILE` to send it
with `sncast`. Proofs must be made by `stwo-cairo`'s prover at the pinned revision with the
Blake2s channel and `--proof-format cairo-serde`. The prover chooses the PCS parameters
(`--params_json`); the contract needs at least 96 bits of security. `fold_step` 3 needs the fewest
calls for the gas: see `docs/SPIKE.md`.

A circuit proof must be in the format of upstream's Cairo circuit verifier (`CircuitProof`, the
`root.proof` of `stwo_run_and_prove_recursive_tree` in the
[proving](https://github.com/starkware-libs/proving) monorepo, tested at `5a7c5ed`). That format
leaves out the circuit's component log sizes, so pass the five variable ones:

```sh
python3 -I tools/verify_proof.py --proof root.proof --circuit 20,23,20,21,23 --caller 0xYOUR_ACCOUNT
```

### A Cairo program through the recursion

Wrapping a Cairo program in Stwo's recursion lifts the program-size limit of `start` (the run
must fit the registry's Cairo trace sizes) and fixes the cost:
upstream's `all_opcode_components` takes 18 calls (≈1.3B L2 gas, estimated) this way against 30–43
calls (≈6B) directly. `tools/prove_recursive.py` drives upstream's binaries (proving monorepo at
`5a7c5ed`, built with `cargo build --release -p leaf-prover -p circuit-params
-p stwo-run-and-prove-recursive-tree`):

```sh
python3 -I tools/prove_recursive.py registry --proving ../proving --out registry.json
python3 -I tools/prove_recursive.py prove --proving ../proving --registry registry.json \
    --program compiled.json [--input input.json] --out out/
```

It writes `out/root.proof` and `out/summary.json` (log sizes for `--circuit`, circuit hashes,
program hash, output). A consumer contract checks the fact with
`recursion::single_leaf_fact(leaf_circuit_hash, root_circuit_hash, program_hash, output)`, pinning
the circuit hashes of the registry it trusts.

The security recorded with a fact (`get_verification`) is the root proof's. The Cairo proof
inside the leaf is verified under parameters fixed by the leaf circuit hash: pin only hashes of
a registry whose Cairo parameters also reach 96 bits. `registry` refuses less (`--cairo-fri`,
default upstream's production 26,1,70,1; upstream's test data has 86 bits).
