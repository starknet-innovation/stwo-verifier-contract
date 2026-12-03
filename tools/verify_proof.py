"""Verify a Stwo proof with the deployed verifier contract.

1. Plans the verification: runs every step locally with `tools/planner` (the same Cairo code as
   the contract) and gets the list of calls, each within Starknet's calldata limit.
2. With --send, sends the calls one by one with `sncast invoke` from your account, then checks
   that the fact is registered. Without --send it only prints the plan.

Usage:
  python3 -I tools/verify_proof.py --proof proof.serde.json --caller 0xYOUR_ACCOUNT_ADDRESS
      [--circuit LOG_SIZES] [--salt 1] [--send --contract 0xVERIFIER --account NAME [--profile PROFILE]]

The proof is a Cairo proof (`CairoProof`), or with --circuit a proof of a stwo-circuits circuit in
the format of upstream's Cairo circuit verifier (`CircuitProof`, e.g. a recursive tree's
root.proof). That format leaves out the circuit's component log sizes: --circuit gives the five
variable ones (eq, qm31_ops, triple_xor, m_31_to_u_32, blake_g_gate), comma-separated.

The caller address must be the account that will send the calls: the job id is derived from it.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
AIR = ROOT / "tests" / "fixtures" / "cairo_air.program.txt"
STARK_PRIME = 2**251 + 17 * 2**192 + 1
# AIRs of the contract's `start` (src/libs.cairo).
AIR_CAIRO = 0
AIR_CIRCUIT = 1
# Step numbers of the contract's `step` (src/libs.cairo).
STEP_NAMES = {1: "mix_samples", 2: "compose", 3: "fri_commit", 4: "query_rows", 5: "merkle_tree_start", 6: "merkle_step", 7: "fri_layer_open", 8: "finish"}


def to_felt(s: str) -> int:
    return int(s, 0)


def plan(proof_path: str, caller: int, salt: int,
         circuit_log_sizes: list[int] | None = None) -> tuple[list[tuple[str, list[int]]], int]:
    proof = [int(x, 16) for x in json.load(open(proof_path))]
    air = [int(x) for x in AIR.read_text().split()]
    if circuit_log_sizes is None:
        kind = [AIR_CAIRO]
    else:
        kind = [AIR_CIRCUIT, len(circuit_log_sizes)] + circuit_log_sizes
    args = [caller, salt] + air + kind + proof
    # `main` takes one Array<felt252>: serialized as its length, then its items.
    args = [len(args)] + args
    with tempfile.TemporaryDirectory() as tmp:
        args_file = os.path.join(tmp, "args.json")
        json.dump([hex(x) for x in args], open(args_file, "w"))
        result = subprocess.run(
            ["scarb", "--manifest-path", str(ROOT / "tools" / "planner" / "Scarb.toml"),
             "execute", "--arguments-file", args_file, "--print-program-output"],
            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"planner failed:\n{result.stdout}\n{result.stderr}")
    out = parse_output(result.stdout)
    # The executable returns an Array<felt252>, printed as its length followed by the items.
    n = out[0]
    items = out[1:1 + n]
    n_calls = items[0]
    calls = []
    i = 1
    for _ in range(n_calls):
        name = items[i].to_bytes(31, "big").lstrip(b"\0").decode()
        length = items[i + 1]
        calls.append((name, items[i + 2:i + 2 + length]))
        i += 2 + length
    fact = items[i]
    return calls, fact


def parse_output(stdout: str) -> list[int]:
    lines = stdout.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip().startswith("Program output"))
    values = []
    for line in lines[start + 1:]:
        line = line.strip()
        if not line:
            continue
        try:
            value = int(line, 0)
        except ValueError:
            break
        # Large felts are printed as negative numbers; bring them back into [0, P).
        values.append(value % STARK_PRIME)
    return values


def sncast(args: list[str], account: str, profile: str | None) -> str:
    cmd = ["sncast"]
    if profile:
        cmd += ["--profile", profile]
    cmd += ["--account", account] + args
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"sncast failed: {' '.join(cmd[:8])} ...\n{result.stdout}\n{result.stderr}")
    return result.stdout


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--proof", required=True, help="proof in cairo-serde JSON format")
    p.add_argument("--caller", required=True, type=to_felt, help="address of the sending account")
    p.add_argument("--circuit", help="the proof is a circuit proof with these variable component\n"
                   "log sizes, comma-separated (eq, qm31_ops, triple_xor, m_31_to_u_32, blake_g_gate)")
    p.add_argument("--salt", default=1, type=to_felt, help="job salt (one job per caller and salt)")
    p.add_argument("--write-plan", help="also write the planned calls to this file, one felt per\n"
                   "line: n_calls, then per call: name, calldata length, calldata; then the fact")
    p.add_argument("--send", action="store_true", help="send the calls (default: only plan)")
    p.add_argument("--contract", type=to_felt, help="verifier contract address (with --send)")
    p.add_argument("--account", help="sncast account name (with --send)")
    p.add_argument("--profile", help="sncast profile, e.g. for the Sepolia RPC (with --send)")
    a = p.parse_args()

    log_sizes = [int(x) for x in a.circuit.split(",")] if a.circuit else None
    calls, fact = plan(a.proof, a.caller, a.salt, log_sizes)
    if a.write_plan:
        felts = [len(calls)]
        for name, calldata in calls:
            felts += [int.from_bytes(name.encode(), "big"), len(calldata)] + calldata
        felts.append(fact)
        pathlib.Path(a.write_plan).write_text("\n".join(str(x) for x in felts) + "\n")
    sizes = [len(c) for _, c in calls]
    print(f"{len(calls)} calls, largest calldata {max(sizes)} felts, fact {hex(fact)}")
    counts: dict[str, int] = {}
    for name, calldata in calls:
        label = name if name == "start" else STEP_NAMES[calldata[1]]
        counts[label] = counts.get(label, 0) + 1
    for name, n in counts.items():
        print(f"  {n:3d} x {name}")
    if not a.send:
        print("Not sent (add --send --contract ... --account ... to send).")
        return
    if a.contract is None or a.account is None:
        sys.exit("--send needs --contract and --account")
    for k, (name, calldata) in enumerate(calls):
        print(f"[{k + 1}/{len(calls)}] {name} ({len(calldata)} felts)", flush=True)
        sncast(["invoke", "--contract-address", hex(a.contract), "--function", name,
                "--calldata", *[hex(x) for x in calldata], "--wait"], a.account, a.profile)
    out = sncast(["call", "--contract-address", hex(a.contract), "--function", "is_verified",
                  "--calldata", hex(fact)], a.account, a.profile)
    print("is_verified:", out.strip())


if __name__ == "__main__":
    main()
