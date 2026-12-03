# Security review

**This contract has not been audited.** What follows is the record of two rounds of
AI-assisted review, run on 2026-12-02, and of what we changed in response. AI review can miss
problems and does not replace an external audit, which the contract needs before anyone relies
on it on mainnet.

## Result in one line

No review found a way to register a fact for a proof that is not valid. They found a
denial-of-service bug, a bug that rejected valid proofs, weaknesses in how facts and ownership
were recorded, an unsafe default in a tool, and places where bad input was rejected only by
accident. Those are fixed. The owner's power to change the verifier at once is not fixed, and is
the main open risk.

## How it was reviewed

| Round | Commit reviewed | Tools | Scope |
| --- | --- | --- | --- |
| 1 | before `20c2749` | A Cairo/Starknet auditing skill in deep mode: four pattern scanners and one adversarial soundness pass | The contract and verifier sources (14 files) |
| 2 | `bf71ff8` | Three independent tools: the same Cairo auditor (default mode), a 12-agent multi-pass Cairo audit (3 passes), and a general security audit that also covered the Python tools, scripts and CI | The whole repository |

The reviewers read the source; they did not run the code. Every fix below was tested by us
(`./scripts/check.sh`: formatting, lint, build, class sizes, 63 tests).

## Findings and what we did

### Fixed

| # | Finding | Severity given | Fix |
| --- | --- | --- | --- |
| 1 | `step` did not check the caller, so anyone could advance another account's job with bad data and make it fail (griefing; no false fact) | Low | The stored job hash now covers the account that started the job (`20c2749`) |
| 2 | The preprocessed tree's Merkle check rejected valid Cairo proofs whose trace is taller than that tree (query positions out of order) | Low | Merkle leaves are sorted before the walk (`20c2749`) |
| 3 | One record per fact: a later job with more security bits replaced the record's verifier version, so a consumer trusting only an older version could stop accepting a validly proven fact; `FactRegistered` was emitted even when nothing was stored | Low | One record per (fact, verifier version), read with `get_verification_at`; the event is emitted only when a record is written (`d150089`) |
| 4 | Single-step ownership transfer, and zero owner or zero class hashes accepted, so one mistake could lock the owner out | Low | Two-step transfer (`transfer_ownership` then `accept_ownership`); zero owner and zero class hashes rejected (`d150089`) |
| 5 | `set_libraries` emitted an event naming only the compose library, so a swap of another library was invisible to monitors | Low | `LibrariesSet` event naming every class (`d150089`) |
| 6 | `tools/prove_recursive.py` built registries with upstream's test settings for the Cairo proof inside the recursion: 86 bits, while the fact records the outer proof's 96 or more | Low | The tool takes `--cairo-fri`, defaults to upstream's production settings and refuses less than 96 bits; the README says the recorded security covers the outer proof only (`d150089`) |
| 7 | `tools/companion_send.py` would ask the wallet to sign any function named in a plan file, and followed redirects with the wallet token | Hardening | Only `start` and `step` are sent; redirects are refused (`d150089`) |
| 8 | Bad input rejected only by a later crash: component 41, a seq column in the circuit AIR, an evaluation domain above 2^31, log sizes of 32 or more, answers on inner FRI layers, a restarted Merkle walk | Hardening | Explicit checks with clear messages (`d150089`) |
| 9 | The Scarb template contract was still built with the verifier | Hardening | Removed with its test (`d150089`) |

### Open

| Finding | Severity given | Status |
| --- | --- | --- |
| The owner can upgrade the contract or swap the library classes immediately, so a compromised or malicious owner key could make the contract register false facts; facts cannot be revoked and `is_verified` ignores the version | High to Medium (privileged) | Not fixed. Mainnet needs a timelock and a multisig or council owner. Consumers should check `get_verification_at(fact, version)` for versions they trust |
| Upstream's checks on which components a Cairo proof must include are not ported; rejection of an incomplete claim rests on the lookup argument | Hardening | Not fixed; needs a change to the generated layout |
| No CI check that the generated AIR matches the export tools, and no test exercises the 22 builtin components (ids 26–47) | Needs validation | Not fixed |
| The committed recursive fixture was built with the 86-bit inner settings (finding 6) | Low | To regenerate with the corrected tool |
| The Sepolia deployment runs code from before these fixes | — | To redeploy |

Leads the reviewers could not turn into an attack (for example the circuit start accepting any
output count or any FRI configuration of at least 96 bits) are noted in `docs/SPIKE.md` where
they are design choices: a consumer must pin the circuit hash and check the recorded
parameters.

## Reporting a problem

Open an issue, or for anything that could let a false fact be registered, contact the
maintainers privately first.
