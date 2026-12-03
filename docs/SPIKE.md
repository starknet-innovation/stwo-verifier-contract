# Spike notes: fitting the Stwo verifier on Starknet

Status (2026-12-02): a working first version, deployed on Sepolia, verifying proofs of Cairo
programs and of stwo-circuits circuits (the recursion AIR). Not audited; not for mainnet yet (see
"Limitations"). Read with [BRIEF.md](BRIEF.md), which this answers in part.

## Where it stands

**Deployed on Sepolia with both AIRs (2026-12-01, branch `circuit-air`).** Verifier
`0x04413ada53a14c9b832eb7e0d6fe88f1a30b700c4b46baf38f31cc2ada397e55` (owner: a development account). Real costs at 30.6 gwei-fri L2 gas:

| What | Transactions | L2 gas | STRK |
| --- | --- | --- | --- |
| Declare the 6 changed classes (AirData0/1 unchanged) | 6 | | 445.3 (StartLib 133.6, QueriesLib 101.5, ComposeLib 77.9, AirData2 76.2, CircuitStartLib 40.4, StwoVerifier 15.7) |
| Deploy | 1 | | 0.73 |
| Verify starked-bitcoin's mainnet chain seal root (blocks 935,001–972,500) | 17 | 2.23B | 70.25 |
| Verify `ret_opcode` (Cairo AIR, fold step 3) | 18 | 1.52B | 48.57 |

Both facts are registered: the seal root `0x184ee501…992d87`, `ret_opcode` `0x71824ddf…feb742`.
The estimates (snforge computation + 7,300 L2 gas per calldata felt) were within 1% of the real
gas. The most expensive transactions are `query_rows` (≈11 STRK each for the seal root).

**Verified on Sepolia (2026-11-30).** The `ret_opcode` proof verified in 65 transactions on the
verifier at `0x05591112e007b709d1e2e5aa4f9a5aaaf88087083476b4d9f11d49f745bbf850`; its fact
`0x71824ddf…feb742` is registered (`is_verified` = 1). Real costs at Sepolia prices that day
(L2 gas ≈ 3.05×10⁻⁸ STRK):

| Item | STRK |
| --- | --- |
| Declare the 3 libraries + main contract | ≈419 (≈2,100–3,250 L2 gas per class byte) |
| Declare the 3 AIR data classes (one time) | ≈285 |
| One verification (65 calls, 4.15B L2 gas) | ≈127: query_rows 48, merkle_step 35, fri_commit 15 (it stores ~2k felts), fri_layer_open 15, compose 9 |

**After optimization (2026-11-30, branch `optimize-gas`, not yet redeployed):** the small proof
takes 31 calls instead of 65, 44k calldata felts instead of 133k and ≈1.5B gas of computation
instead of 2.85B: ≈1.8B L2 gas, ≈55 STRK at the same price (estimated as snforge computation +
7,300 gas per calldata felt). The large proof takes 43 calls. Changes: no storage blob, packed
calldata, coefficients computed once per call, merged Merkle openings, and a main contract that
passes the state as raw felts (7,898 CASM felts instead of 85,189).

**Prover-chosen parameters (2026-12-01, branch `fri-fold-step`):** the proof carries its PCS
config and the contract accepts any with `pow_bits + log_blowup_factor × n_queries ≥ 96`, log
blowup 1–5 and any `fold_step` (FRI folds per layer; above 1, FRI leaves pack 4 values). The
prover trades proving work for calls. Measured with log blowup 2, 35 queries, 26 PoW bits
(estimated L2 gas = snforge computation + 7,300 per calldata felt):

| Proof | fold_step | Proof felts | Calls | Calldata felts | Computation | Est. L2 gas |
| --- | --- | --- | --- | --- | --- | --- |
| ret_opcode | 1 | 77,596 | 31 | 43,686 | ≈1.50B | ≈1.82B |
| ret_opcode | 2 | 59,648 | 21 | 30,534 | ≈1.31B | ≈1.53B |
| ret_opcode | 3 | 55,982 | 18 | 27,515 | ≈1.32B | ≈1.52B |
| ret_opcode | 4 | 56,622 | 16 | 26,475 | ≈1.42B | ≈1.62B |
| all_opcode_components | 1 | 173,920 | 43 | 94,463 | ≈5.70B | ≈6.39B |
| all_opcode_components | 3 | 154,162 | 30 | 77,643 | ≈5.53B | ≈6.10B |

`fold_step` 3 is the best of these: 42% fewer calls and ≈17% less gas on the small proof, and a
smaller proof. Its effect on proving time was not measured. The tests keep fold steps 1 and 3. Earlier blowup runs (fold step 1): log blowup 3 (24 queries) took ≈7× the
proving time of log blowup 2 on ret_opcode, and log blowup 4 more again, for a third fewer
queries; worth it only where calls matter more than proving time.

**Recursion: the circuit AIR (2026-12-01, branch `circuit-air`).** The contract also verifies
proofs of stwo-circuits circuits, the AIR of Stwo's recursion (11 components, 1,715 felts as
data, exported from `circuit_prover` at proving@5a7c5ed by `tools/circuitexport`). A recursive
tree's root proof stands for every proof folded into it, so one verification covers any number of
Cairo executions. Tested with upstream's golden four-leaf root proof (the one upstream's CI runs
through its Cairo `stwo_circuit_verifier`) and with a root proven here under another FRI config
and other component sizes:

| Proof | FRI (log blowup / queries / fold / PoW) | Proof felts | Calls | Calldata felts | Largest call | Computation | Est. L2 gas | Fold time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| upstream's golden four-leaf root | 1 / 70 / 4 / 26 | 94,741 | 17 | 35,651 | 341M | ≈1.97B | ≈2.23B | 63 s |
| two-leaf root, own registry | 2 / 36 / 3 / 24 | 55,771 | 18 | 25,185 | 341M | ≈1.08B | ≈1.26B | 188 s |
| all_opcode_components as a single leaf | 2 / 36 / 3 / 24 | 55,479 | 18 | 25,107 | 341M | ≈1.07B | ≈1.25B | 5.4 min total |

The last row is a Cairo program proven through the recursion with `tools/prove_recursive.py`
(leaf and fold, 15 GB peak): 18 calls against 30–43 and ≈6.1–6.4B gas directly. The program is
no longer limited by `start`'s calldata, only by the registry's Cairo trace sizes (2^20 here;
upstream's production definition covers 2^25–2^29), and the cost does not grow with it. Its fact is recomputable from the program hash and output
(`recursion::single_leaf_fact`), which `test_circuit.cairo` checks against the contract.

Fold time: `stwo_run_and_prove_recursive_tree` folding two leaves into the root, on the
development Mac (14 cores, 24 GB; peak memory 10–11 GB either way). The second root came from
upstream's binaries with a registry made by `circuit_params` for that FRI config (leaf: 147 s,
11 GB). As for Cairo proofs, the larger blowup costs about 3× the proving time for about 44% less
gas. Reproduce: `circuit-params --definition <def> --registry`, then `leaf-prover`, then
`stwo_run_and_prove_recursive_tree` (see `tests/integration/test_circuit.cairo`).

Its circuit hash and output digest match upstream's goldens (`root_packed.json`,
`root_outputs.json`), and wrong log sizes or a tampered output are rejected
(`tests/integration/test_circuit.cairo`, `test_planner_replay.cairo`). Design:

- `CircuitStartLib` (a separate class: with the Cairo start, `StartLib` went over the bytecode
  limit) follows upstream's `verify_circuit`. The other steps are shared; the main contract keeps
  a start library per AIR (`libs::AIR_*`, first felt of `start`'s input).
- Upstream hardcodes each circuit (component log sizes, preprocessed layout, FRI config). Here
  the prover gives the five variable log sizes and any config of at least 96 bits; the
  preprocessed layout follows from the log sizes (upstream's stable sort by log size), and the
  circuit hash, which binds log blowup, log sizes and preprocessed root, goes into the fact. A
  consumer must check the circuit hash it expects: the contract accepts any circuit of this AIR.
  The recorded security is the root proof's; proofs verified inside the recursion have the
  parameters fixed by their circuit hashes, which the consumer is trusting by pinning them.
- Fact: `poseidon(poseidon('stwo_circuit', circuit hash words), poseidon(output words))`.
  Upstream's verification output `blake2s(circuit hash ‖ output words)` is recomputable from the
  same values.
- The state carries the preprocessed column map (45 felts per call for circuit proofs).

Not yet: a starked-bitcoin
seal, which is in the internal recursion format (Blake2sM31 channel, per-query paths) and needs a
root-format wrap first (requested in starknet-innovation/starked-bitcoin#2).

Lessons: contract storage costs ~0.016 STRK per felt on Sepolia (≈535k L2 gas), so the AIR
lives in data classes (`src/air_data.cairo`), not storage; calldata costs ≈7,300 L2 gas per felt;
Sepolia only accepts Sierra 1.10.0 (Scarb 2.22.0) since 2026-11-25. snforge's cost model was far
below these numbers: estimate on the network (`starknet_estimateFee`) before planning spend.

- **The contract verifies real Stwo proofs end to end** (blowup 4, 35 queries, 96 bits), every
  call within Starknet's limits (`tests/integration/test_contract_e2e.cairo`,
  `snforge test --gas-report`):

  | Proof | Calls | Largest calldata (limit 5,000) | Most expensive call (limit 1B gas) | Total L2 gas |
  | --- | --- | --- | --- | --- |
  | ret_opcode (claim 390 felts) | 65 | 4,892 felts | 342M (`compose`) | ≈2.9B |
  | all_opcode_components (1,380 program words) | 99 | 4,896 felts | 722M (`start`) | ≈12.8B |

- Rejected: tampered samples, queried values, Merkle witness, FRI witness, proof-of-work nonce,
  and a state that is not the job's (`test_split_verifier.cairo`, `test_contract_e2e.cairo`).
- Client: `tools/verify_proof.py` plans the calls with `tools/planner` (same Cairo code, run with
  `scarb execute`) and sends them with `sncast`; `test_planner_replay.cairo` replays a plan
  against the contracts.
- Classes under the 81,920-felt bytecode limit (CASM felts, 2026-12-02): `StwoVerifier`
  (storage, fact registry, 8,859), `StartLib` (70,662), `CircuitStartLib` (23,555),
  `QueriesLib` (61,640), `ComposeLib` (44,412), called with `library_call`.
- The AIR is data (70,943 felts, uploaded once by the owner and then frozen), evaluated by an
  interpreter that matches upstream's compiled AIR exactly.

### Limitations, in priority order (2026-12-02)

1. **Not audited.** The split logic (state hashing, streamed mixing, quotient precomputation,
   resumable Merkle walk), the AIR interpreter, the circuit start and the three upstream patches
   (`vendor/patches`) are new code. A verifier that other contracts trust needs an external
   audit before mainnet. An AI-assisted review (2026-12-02: four pattern scanners and one
   adversarial soundness pass over the 14 source files of the contract and verifier) found no
   way to register a fact for a false or different claim. It found and we fixed:
   - anyone could step another account's job with bad data and make it fail, so jobs are now
     bound to the account that started them;
   - the preprocessed tree's Merkle walk rejected valid Cairo proofs whose trace is taller than
     that tree, so leaves are now sorted.
   A second round the same day (three AI tools) again found no false-fact path; we fixed what it
   raised: a record per (fact, verifier version) so a later job never erases an earlier
   version's (`get_verification_at`), `FactRegistered` only when a record is written, two-step
   ownership transfer, no zero owner or class hash, a `LibrariesSet` event naming every class,
   the recursion tool's 86-bit leaf default (now 96 bits, `--cairo-fri`), and explicit rejects
   where the verifier failed closed only by accident (component 41, a seq column in the circuit
   AIR, an evaluation domain above 2^31, log sizes of 32 or more, answers on inner FRI layers,
   a Merkle walk restarted). It is not a substitute for an audit.
2. **Owner powers.** One owner key can upgrade the class and swap the library classes at once,
   so it can change what "verified" means for future jobs (registered facts stay). Facts cannot
   be revoked and `is_verified` ignores the version. Mainnet needs a timelock and a multisig or
   council owner, and consumers that check `get_verification_at(fact, version)` for the versions
   they trust.
3. **Cost.** 48–70 STRK per verification at Sepolia's prices (1.5–2.2B L2 gas, 17–18
   transactions). `query_rows` is the largest part.
4. **Program size (Cairo AIR, direct).** The program goes in one `start` call: about 1,800 words
   in practice. Programs proven through the recursion have no such limit here; their size is
   bounded by the circuit registry's trace sizes.
5. **Chain checks of the starked-bitcoin seal** (header chain root, minimum work, assumeUTXO
   anchor) are not in the root proof; a consumer must redo them on-chain or trust whoever ran
   `verify-seal` (their STARKNET-PATH item).
6. `pedersen_points_table_window_bits_9` (only in the "small" preprocessed variant) is not in
   the packed AIR.

## Decisions taken

| Question | Decision |
| --- | --- |
| Contract or SNIP-36? | Contract. SNIP-36 is not enough for the use. |
| Scope | (b) eventually: any Stwo AIR, not only Cairo. Start with (a), proofs of Cairo programs, but build the shape (b) needs. |
| Hash | Blake2s (channel, Merkle, proof of work). |
| What is recorded | A fact registry: program hash + output hash, marked verified. Integrity compatibility not required. |
| Minimum security | 96 bits, set at deployment. Upstream already enforces `SECURITY_BITS = 96`. |
| Upgradeability | Upgradeable. |
| One verification over several transactions | Allowed. |

## Findings

All on upstream `stwo-cairo` at `2b1fb4ded5496fb2db4e8261cd5ee5ef6b710839`, scarb 2.18.0,
`dev` profile.

### Upstream layout

`stwo_cairo_verifier` is a workspace. The parts that matter:

- `verifier_core`: generic STARK verifier (channel, Merkle, PCS, FRI). `verify()` is generic over
  an `Air` trait with one method, `eval_composition_polynomial_at_point`.
- `cairo_air`: the Cairo AIR, about 96k lines, 173 components. `verify_cairo()` does the Cairo
  specific setup (claim checks, preprocessed root, interaction PoW, logup sum) then calls the core.
- `circuit_air`: a second AIR on the same core. Upstream itself already plugs several AIRs into
  one core, so (a) then (b) is the natural order: no wasted work.

### Compiling as a contract

- It compiles with gas enabled. No upstream code change needed for that.
- `cairo_air` requires one of two features. `qm31_opcode` is the Blake2s variant, but its
  `qm31_*` libfuncs are **not in Starknet's allowed list**. `poseidon252_verifier` is the other.
- Removing the feature check (one `compile_error!` in `cairo_air/src/features_check.cairo`)
  gives Blake2s + plain-Cairo QM31 arithmetic. That compiles with **only allowed libfuncs**
  (Blake2s libfuncs pass). So Blake2s needs a small patch of upstream, i.e. a vendored or forked
  copy rather than a plain git dependency.

### Class size (limits: 81,920 Sierra felts, 4,089,446 bytes)

| Contract | Sierra felts | Class bytes | vs felt limit |
| --- | --- | --- | --- |
| Full Cairo verifier, `qm31_opcode` | 2,846,860 | 179 MB | 35× |
| Full Cairo verifier, Blake2s + plain QM31 | 3,554,727 | 222 MB | 43× |
| Core only (trivial AIR) | 17,779 | 1.7 MB (with debug info) | 22% |

The core fits in one class. About 99.5% of the size is the Cairo AIR, so the AIR has to be
split across many classes, called by `library_call`. Not yet tried: `release` profile and
inlining settings, which may shrink it.

### Proof size and execution cost

Measured with `scarb execute --print-resource-usage` on the upstream executable (Blake2s, plain
QM31), on proofs freshly generated at this commit. Upstream's checked-in `test_data/*/proof.json`
fail to deserialise at this commit; regenerate instead.

| Proof (default params: blowup 2, 70 queries, 26 PoW bits) | Felts | Steps | Range checks |
| --- | --- | --- | --- |
| `test_prove_verify_ret_opcode` | 133,235 | 9.41M | 1.05M |
| `test_prove_verify_all_opcode_components` | 301,739 | 25.35M | 2.43M |

- Blowup 4 / 35 queries cut `ret_opcode` to 76,124 felts. Its verification failed only because
  the params used `canonical_without_pedersen`; the prover default is `canonical`. Rerun pending.
- Steps are not Starknet gas. Rough estimate at ~100 L2 gas per step: ~1B for the small proof,
  ~2.7B for the large one. To be measured in `snforge`.

### What the calldata is made of

From `tools/proof_breakdown.py`, in felts:

| Part | ret_opcode (b=2, 70 q) | ret_opcode (b=4, 35 q) | all_opcode (b=2, 70 q) |
| --- | --- | --- | --- |
| Claim and interaction claim | 390 | 390 | 12,414 |
| Sampled values (OODS) | 2,618 | 2,618 | 13,670 |
| Trace Merkle decommitments | 34,709 | 19,293 | 33,909 |
| Queried values | 37,875 | 18,940 | **186,555** |
| FRI first layer | 7,706 | 4,342 | 7,506 |
| FRI inner layers (19) | 49,891 | 31,967 | 47,639 |
| **Total** | 133,235 | 77,596 | 301,739 |

- Queried values are about `n_queries × columns` (70 × 2,665 columns for all_opcode). For any
  sizeable AIR they dominate, and they scale with the query count, so a larger blowup factor
  (fewer queries) is the strongest lever. Blowup 4 roughly halves everything query-related.
  (The b=4 proof above was generated with `canonical`; its verification run was interrupted.)
- The claim (12k) and the sampled values (14k) of a real program each exceed one transaction's
  calldata, so steps 1 and 4 below must stream too.
- Queried values are used twice: by the Merkle checks and by the FRI answers. Do both in the
  same transaction, per batch of queries, so the biggest part is sent once. That needs Merkle
  witnesses per batch of queries instead of one multi-proof for all queries: a calldata format
  of our own, built off-chain from the prover's proof, with some witness overhead to measure.
- Each FRI inner layer is ~2.5k felts, so one or two layers per transaction.

### Starknet limits (to re-verify before design sign-off)

| Limit | Value | Source |
| --- | --- | --- |
| Calldata per transaction | 5,000 felts | [chain info](https://docs.starknet.io/learn/cheatsheets/chain-info) |
| Sierra bytecode per class | 81,920 felts | chain info, and scarb's warning |
| Class size | 4,089,446 bytes | scarb's warning |
| L2 gas per transaction | 1B; 1.1B if SNIP 37 was adopted, not confirmed | [0.14.0 notes](https://community.starknet.io/t/sn-0-14-0-pre-release-notes/115618), [SNIP 37](https://community.starknet.io/t/snip-37-revisit-storage-access-cost/116143) |

**Calldata is the tightest limit**: 27 transactions minimum just to send the small proof, 61 for
the large one, before any verification work.

## AIR as data (decided, working)

Splitting upstream's compiled AIR across classes does not work: single generated functions are
bigger than a whole class (`partial_ec_mul_generic::lookup_constraints` ≈ 820k felts, 10× the
limit), and `inlining-strategy = "avoid"` changes nothing (3.58M felts). Instead:

- `tools/airexport` (Rust, in the scratchpad for now) runs stwo's symbolic `ExprEvaluator` on
  every Cairo AIR component and lowers the constraints to a flat op list with shared
  subexpressions. Claim-dependent values are found with sentinels: builtin segment starts and
  the `memory_id_to_big` offset become parameters; constants that change with the log size
  (found by exporting at two log sizes) become `column_size_mul(k)`.
- `tools/air_pack.py` packs each op into one u128 felt. **The whole Cairo AIR is 70,943 felts**
  (68 components; `pedersen_points_table_window_bits_9` needs the "small" preprocessed variant
  and is left out), against 3.55M Sierra felts compiled.
- `src/air/interpreter.cairo` evaluates a component program and folds its constraints into the
  composition sum; it checks mask shapes and preprocessed usage like upstream.
- `tools/gen_cairo_layout.py` generates `src/cairo_air/layout.cairo`: the component instances of
  a proof in canonical order (the field order of `CairoClaim`).
- Tests compare with upstream's compiled code: per component on synthetic samples
  (`tests/unit`), and component by component on two real proofs (`tests/integration`). **All
  match exactly.**

Bugs found on the way, worth knowing: the symbolic evaluator numbers interaction columns after
the trace columns; `memory_address_to_id` bakes `i << log_size` constants; Rust's
`memory_id_to_big` offset excludes the 2^30 base that upstream Cairo includes.

For scope (b), a new AIR is new data from the same exporter, plus a small "layout" for its
claim; the interpreter does not change.

## Split verifier: data-driven design (built)

Measured: upstream's full verification costs ~1.9B L2 gas on all_opcode (b=4) and ~0.6B on
ret_opcode, so compute needs 2–3 transactions while calldata needs 16–35. The split follows the
data. Stages, each one or more transactions, state passed in calldata and only its hash stored:

| Stage | Calldata | Work |
| --- | --- | --- |
| `start` | config, claim, interaction claim, commitments, salt | everything up to the OOD point (claim checks, mixing, interaction PoW, lookup elements, logup sum, composition coeff); claim must fit in one tx for now |
| `mix_samples` (×n) | sampled values in proof order | stream them into the channel (streamed Blake2s, prototype tested); running Poseidon hash per tree; then draw the quotient coefficient α |
| `composition` (×n) | per component: its trace and interaction samples; preprocessed samples | interpreter (`src/air`), checked against the per-tree hashes; also accumulates the FRI quotient sums Σαⁱ·c·Re(v), Σαⁱ·c·Im(v) per (degree bound, sample point) batch, which need α and so a second pass |
| `fri_commit` | FRI layer roots, last layer, PoW nonce | FRI commitment, PoW, query positions; stores the batch constants and column layout for the query steps |
| `query_rows` (×n) | the queried rows of a few queries (all four trees) | leaf hashes and FRI answers (from the precomputed sums, so only the row is needed); both chained into hashes |
| `merkle_tree_start` + `merkle_step` (×n) | leaves, then upstream's multi-proof witness in chunks | upstream's multi-proof walk, resumable: the pending queue (≤ n_queries nodes) is part of the state |
| `fri_layer_open` + `merkle_step` (per layer) | the layer's FRI witness, then its Merkle witness | upstream's `compute_decommitment_positions_and_rebuild_evals` and folding; last layer checked after the last walk |
| `finish` | — | registers the fact |

As built, the proof is used exactly as upstream serializes it: no off-chain recomputation of
Merkle paths. (An earlier idea, per-query Merkle paths, would have needed the FRI answers of
every query off-chain.) Code: `src/verifier/*.cairo`, contract `src/contract.cairo`, libraries
`src/libs.cairo`.

Upstream patches (`vendor/patches`, applied by `scripts/vendor-upstream.sh`): drop the
`qm31_opcode` feature check; make the Blake2s channel's fields public (save/restore); make the
FRI layer helpers, `SparseEvaluation` and `queries` public; make `verify_claim` public.

## How Integrity splits Stone verification

From [HerodotusDev/integrity](https://github.com/HerodotusDev/integrity) at `98807d2`
(`src/contracts/verifier.cairo`, `src/contracts/fact_registry.cairo`):

- **Entry points**: `verify_proof_initial(job_id, settings, proof)`,
  `verify_proof_step(job_id, state_constant, state_variable, witness)` (one FRI layer per call),
  `verify_proof_final(job_id, state_constant, state_variable, last_layer_coefficients)`, plus
  `verify_proof_full` when everything fits in one transaction.
- **State between steps is passed back in calldata; only its hash is stored**
  (`Map<JobId, Option<felt252>>` for the constant and the variable parts). Each step checks the
  supplied state against the stored hash, then stores the hash of the new state. Storage stays
  a few felts per job, whatever the state size.
- **Only FRI is split.** The initial call does the public input, the OODS check and the FRI
  commitment phase in one go; the FRI witness ("the biggest part of calldata") is spread over
  the step calls.
- **Class size**: the autogenerated AIR code (composition and OODS evaluation) lives in separate
  *deployed contracts* called by dispatcher, not `library_call`. The biggest layout spreads its
  composition over three contracts. Layout and hasher are chosen at compile time with features;
  one deployment per (layout, hasher).
- **Fact registry**: `fact_hash = poseidon(program_hash, output_hash)`;
  `verification_hash = poseidon(fact_hash, verifier_config_hash, security_bits)`. Queries:
  `get_all_verifications_for_fact_hash(fact_hash)` and `get_verification(verification_hash)`.
  Consumers must check `security_bits` and the config themselves. The owner can register new
  verifiers but cannot change existing ones; a proxy in front is upgradeable.
- **Job ids are chosen by the caller** and `initial` fails if one exists, so anyone can squat an
  id seen in the mempool. Steps are permissionless.

What carries over: hashed state in calldata, permissionless steps, a fact registry keyed on
`(program_hash, output_hash)`. What doesn't: a Stwo proof is far bigger, so splitting only FRI is
not enough. The setup data alone (claim, sampled values) exceeds the 5,000-felt calldata limit.

## Draft design (to be checked against measurements)

### Principle: stream the proof, hash the state

Each transaction is one *step* of a *job*. It takes `(job_id, state, next slice of the proof)`,
checks `hash(state)` against storage, does a bounded amount of verification work, and stores the
hash of the new state. Like Integrity, nothing large is stored.

The proof needs no separate upload or commitment, because the verifier itself binds every piece
it consumes:
- data mixed into the Fiat–Shamir channel (commitments, claim, sampled values) is bound by the
  channel state, which is part of the hashed state;
- queried values and FRI witnesses are bound by Merkle checks against roots already in the state.

Data that one step consumes and a *later* step needs again (sampled values, query positions,
queried values for the FRI answers) is hashed when first consumed, the hash goes into the state,
and the later step re-supplies it and checks the hash. This costs calldata twice; how much is
re-supplied must be measured.

Blake2s mixing can be carried across transactions: upstream's `mix_felts` is a plain streaming
`blake2s_compress` over 16-word blocks, so a step can stop on a block boundary (4 QM31 per block)
and carry `(compress state, byte count)` in the state. Our code must reproduce that exactly; test
it against the one-shot result.

### Steps of one verification (Cairo AIR)

Seams taken from upstream's `verify_cairo`, `verify` and `CommitmentSchemeVerifier::verify_values`:

| # | Step | Work | Splits further by |
| --- | --- | --- | --- |
| 1 | Claim | `verify_claim`, mix salt, PCS config, preprocessed root check, mix claim | claim chunks if over calldata |
| 2 | Interaction | trace commitment, interaction PoW, draw lookup elements, logup sum, interaction commitment | components (logup sum is a sum) |
| 3 | Composition | mix composition commitment, draw OODS point | none |
| 4 | Sampled values | mix sampled values into the channel (streamed) | 4-QM31 blocks |
| 5 | OODS check | `eval_composition_polynomial_at_point`, accumulated over components, then compare | component groups, each in an AIR class |
| 6 | FRI commit | draw coefficient, FRI layer commitments, query PoW, sample queries | none |
| 7–8 | Decommit and answer | per batch of queries: Merkle checks of queried values in all trees, then the quotients (FRI answers) at those points, so queried values are sent once | batches of queries |
| 9 | FRI layers | fold and check each inner layer | layers, then queries |
| 10 | Final | last-layer check, register the fact | none |

The number of transactions is set by whichever is tighter per step: calldata (5,000 felts) or
gas (1B). Calldata alone gives a floor of ~27 transactions for the small test proof.

### Contracts

1. **Registry + job manager** (upgradeable): job state hashes, the fact registry, events. Small.
2. **Core verifier class**: steps 1–4 and 6–10 are AIR-independent except for the claim and
   logup parts. 17,779 felts measured for the core, so it fits.
3. **AIR classes**: the Cairo AIR split by component group, about 45+ classes at today's size,
   each exposing "evaluate these components' contribution" for step 5 and the logup sum for step
   2. Called with `library_call` by class hash, which avoids deploying contracts, but either works.
   A custom AIR (scope b) is a new set of these classes plus its claim logic, registered under an
   AIR id.

### Security and upgrade rules (proposed)

- Job id = `hash(caller, salt)`, so ids cannot be squatted.
- A job records the class hashes it started with; a step fails if an upgrade changed them, so a
  job never mixes two verifier versions.
- Steps are permissionless: the hashed state is the only authority.
- The fact record stores AIR id, verifier version, security bits and PCS config, so consumers
  can apply their own policy. Registered facts are never removed by an upgrade.
- Minimum security of 96 bits checked in step 1, from a value fixed at deployment.

### Risks and open points

- **Code generation.** Splitting the Cairo AIR's 173 components into classes means generated
  code that must be regenerated on every upstream pin change.
- **Upstream patch.** Blake2s without the QM31 opcode needs a one-line change upstream. We can
  carry a patch, or ask StarkWare to support Blake2s + plain QM31 as a feature.
- **Cost.** Dozens of transactions per proof; total fee per verification is unknown until
  measured.
- **Re-supplied data.** If sampled values or queried values are large, re-sending them pushes up
  the calldata count.
- **Audit.** A verifier other contracts rely on needs one before mainnet, and the split logic
  (state hashing, streaming the channel) is new code.

## Next steps

1. Rerun the blowup comparison (2, 4, 8, 16) on both programs with `preprocessed_trace:
   canonical`: proof felts, steps, range checks.
2. ~~Break a proof down by part~~ done, see above. Next: measure the overhead of per-batch
   Merkle witnesses.
3. Profile where the steps go, per step of the table above.
4. Try the `release` profile to see how much the class size moves.
5. Measure real L2 gas in `snforge` for one step, to turn steps into gas.
6. Prototype the riskiest piece first: a streamed `mix_felts` across two calls, checked against
   the one-shot result.
7. Then settle the design: transaction sequence, state layout, class split, interfaces.

Watch memory: the full-class build and the prover are heavy. Peak usage has not been measured;
use `/usr/bin/time -l` next time.

## Reproduce

```sh
# Upstream at the pinned commit; build the prover (Rust nightly-2026-01-15, ~9 min)
git clone https://github.com/starkware-libs/stwo-cairo && cd stwo-cairo
git checkout 2b1fb4ded5496fb2db4e8261cd5ee5ef6b710839
RUSTFLAGS="-C target-cpu=native -C opt-level=3" cargo build --release --bin run_and_prove

# Prove (the README's prove_from_compiled_program is now run_and_prove)
./target/release/run_and_prove --program test_data/test_prove_verify_ret_opcode/compiled.json \
  --proof_path proof.serde.json --proof-format cairo-serde [--params_json params.json]

# Measure, from a copy of stwo_cairo_verifier with the feature check removed
scarb execute --package stwo_cairo_verifier --arguments-file proof.serde.json \
  --print-resource-usage --output none
```

`params.json` must list every field of `ProverParameters`
(`crates/prover/src/prover.rs`), for example:

```json
{"channel_hash":"blake2s","channel_salt":0,
 "pcs_config":{"pow_bits":26,"fri_config":{"log_last_layer_degree_bound":0,
   "log_blowup_factor":2,"n_queries":35,"fold_step":3},"min_lifting_log_size":0},
 "preprocessed_trace":"canonical","store_polynomials_coefficients":false,
 "include_all_preprocessed_columns":false,"opt_n_id_to_big_components":null}
```

Security bits = `pow_bits + log_blowup_factor × n_queries`, so keep that at 96 or more.

Environment: if scarb 2.18 fails with "cache is corrupted … missing field `kind`", another
project's older scarb is sharing the global cache. Set `SCARB_CACHE` to a separate directory
rather than running `scarb cache clean` under the other project.
