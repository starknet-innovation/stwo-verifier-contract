"""Prove a Cairo program through Stwo's recursion, for the verifier contract's circuit AIR.

Runs upstream's binaries (the proving monorepo at the revision the contract is tested against,
5a7c5ed, built with `cargo build --release -p leaf-prover -p circuit-params
-p stwo-run-and-prove-recursive-tree`):

1. `registry`: builds a circuit registry with `circuit-params` (once per FRI config and range of
   Cairo trace sizes; minutes). Both the circuit proofs' FRI config and that of the Cairo proof
   inside the leaf must reach 96 bits: the contract checks only the root proof's, and the leaf's
   is fixed by the leaf circuit hash a consumer pins.
2. `prove`: proves the program as a task of the leaf simple bootloader with `leaf-prover`, then
   folds that single leaf into a root proof with `stwo_run_and_prove_recursive_tree`. Writes
   root.proof (for tools/verify_proof.py --circuit) and summary.json: the circuit's variable log
   sizes, the leaf and root circuit hashes, the task's program hash and output, and the root's
   output digest. A consumer contract recomputes the fact with
   `recursion::single_leaf_fact(leaf_circuit_hash, root_circuit_hash, program_hash, output)`.

Usage:
  python3 -I tools/prove_recursive.py registry --proving DIR --out registry.json
      [--fri POW,LOG_BLOWUP,N_QUERIES,FOLD_STEP] [--cairo-fri POW,LOG_BLOWUP,N_QUERIES,FOLD_STEP]
      [--trace-log-sizes MIN-MAX]
  python3 -I tools/prove_recursive.py prove --proving DIR --registry registry.json
      --program compiled.json [--input input.json] --out OUT_DIR

The program is a compiled Cairo 0 program run as a `RunProgramTask` (blake program hash). Its run
inside the bootloader must fit the registry's trace sizes. Proving needs about 11 GB of memory.
"""
import argparse
import json
import pathlib
import subprocess
import sys

# Our order of the circuit's variable components (src/circuit_air/layout.cairo) and the
# registry's names for them.
VARIABLE_COMPONENTS = ["eq", "qm31_ops", "triple_xor", "m31_to_u32", "blake_g_gate"]
TEST_DATA = "crates/stwo_run_and_prove_recursive_tree/test_data"


def run(cmd: list[str], log: pathlib.Path) -> None:
    with open(log, "w") as fh:
        result = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, check=False)
    if result.returncode != 0:
        sys.exit(f"{cmd[0]} failed, see {log}")


def binary(proving: pathlib.Path, name: str) -> str:
    path = proving / "target" / "release" / name
    if not path.exists():
        sys.exit(f"{path} not found: build the proving binaries first (see this file's docstring)")
    return str(path)


def fri_config(spec: str, flag: str) -> dict:
    pow_bits, log_blowup, n_queries, fold_step = (int(x) for x in spec.split(","))
    if pow_bits + log_blowup * n_queries < 96:
        sys.exit(f"{flag}: the contract needs pow_bits + log_blowup * n_queries >= 96")
    return {"pow_bits": pow_bits, "log_blowup_factor": log_blowup,
            "log_last_layer_degree_bound": 0, "n_queries": n_queries, "fold_step": fold_step}


def make_registry(a) -> None:
    proving = pathlib.Path(a.proving).resolve()
    out = pathlib.Path(a.out).resolve()
    work = out.parent / (out.stem + ".definition")
    work.mkdir(parents=True, exist_ok=True)
    (work / "circuit_fri_config.json").write_text(json.dumps(fri_config(a.fri, "--fri"), indent=4))
    # The Cairo proof inside the leaf is verified under these parameters, a constant of the leaf
    # circuit: the contract only checks the root proof's, so the floor is enforced here.
    cairo_params = json.load(open(proving / TEST_DATA / "cairo_prover_params.json"))
    cairo_params["fri_config"] = fri_config(a.cairo_fri, "--cairo-fri")
    (work / "cairo_prover_params.json").write_text(json.dumps(cairo_params, indent=4))
    lo, hi = (int(x) for x in a.trace_log_sizes.split("-"))
    definition = {
        "cairo_prover_params_json": str(work / "cairo_prover_params.json"),
        "circuit_fri_config_json": str(work / "circuit_fri_config.json"),
        "program": str(proving / TEST_DATA / "leaf_simple_bootloader_compiled.json"),
        "min_trace_log_size": lo,
        "max_trace_log_size": hi,
        "add_zk_blinding": False,
    }
    (work / "definition.json").write_text(json.dumps(definition, indent=4))
    run([binary(proving, "circuit-params"), "--definition", str(work / "definition.json"),
         "--registry", "--output-path", str(out)], work / "circuit_params.log")
    print(f"registry: {out}")


def prove(a) -> None:
    proving = pathlib.Path(a.proving).resolve()
    registry_path = pathlib.Path(a.registry).resolve()
    registry = json.load(open(registry_path))
    out = pathlib.Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    task = {"type": "RunProgramTask", "path": str(pathlib.Path(a.program).resolve()),
            "program_hash_function": "blake"}
    if a.input:
        task["program_input"] = json.load(open(a.input))
    bootloader_input = {"tasks": [task], "fact_topologies_path": None, "single_page": True,
                        "output_preimage_dump_path": str(out / "leaf_preimage.json")}
    (out / "bootloader_input.json").write_text(json.dumps(bootloader_input, indent=4))

    print("proving the leaf...", flush=True)
    run([binary(proving, "leaf-prover"),
         "--program", str(proving / TEST_DATA / "leaf_simple_bootloader_compiled.json"),
         "--program_input", str(out / "bootloader_input.json"),
         "--circuit_registry_json", str(registry_path),
         "--output_path", str(out / "leaf_proof.json")], out / "leaf_prover.log")

    preimage = [int(x, 16) for x in json.load(open(out / "leaf_preimage.json"))]
    leaf = json.load(open(out / "leaf_proof.json"))
    leaf["output_preimage"] = [str(x) for x in preimage]
    (out / "leaf_input.json").write_text(json.dumps(leaf))
    (out / "leaves.json").write_text(json.dumps({"leaves": [str(out / "leaf_input.json")]}))

    print("folding into the root...", flush=True)
    run([binary(proving, "stwo_run_and_prove_recursive_tree"),
         "--program_input", str(out / "leaves.json"),
         "--proof_path", str(out / "root.proof"),
         "--program_output", str(out / "root_outputs.json"),
         "--packed_output_path", str(out / "root_packed.json"),
         "--circuit_registry_json", str(registry_path)], out / "recursive_tree.log")

    sizes = registry["circuit_proof_configs"]["default"]["component_log_sizes"]
    log_sizes = [sizes[name] for name in VARIABLE_COMPONENTS]
    packed = json.load(open(out / "root_packed.json"))["Composite"]
    summary = {
        "log_sizes": log_sizes,
        "fri_config": registry["circuit_proof_configs"]["default"]["fri_config"],
        "root_circuit_hash": packed["circuit_hash"],
        "leaf_circuit_hash": packed["subtasks"][0]["Composite"]["circuit_hash"],
        "program_hash": hex(preimage[0]),
        "output": [hex(x) for x in preimage[1:]],
        "root_output": json.load(open(out / "root_outputs.json")),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=4))
    print(json.dumps(summary, indent=4))
    print(f"verify: python3 -I tools/verify_proof.py --proof {out / 'root.proof'} "
          f"--circuit {','.join(str(x) for x in log_sizes)} --caller 0xYOUR_ACCOUNT")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("registry", help="build a circuit registry")
    r.add_argument("--proving", required=True, help="proving monorepo checkout with built binaries")
    r.add_argument("--out", required=True, help="registry JSON to write")
    r.add_argument("--fri", default="24,2,36,3",
                   help="circuit proofs' FRI config: pow_bits,log_blowup,n_queries,fold_step\n"
                   "(default 24,2,36,3: about half the gas of upstream's 26,1,70,4)")
    r.add_argument("--cairo-fri", default="26,1,70,1",
                   help="FRI config of the Cairo proof inside the leaf (default: upstream's\n"
                   "production 26,1,70,1; upstream's test data uses 16 PoW bits, 86 in all)")
    r.add_argument("--trace-log-sizes", default="20-20",
                   help="range of Cairo trace log sizes the leaf circuit verifies (min-max)")
    r.set_defaults(func=make_registry)
    q = sub.add_parser("prove", help="prove a Cairo program as a single-leaf tree")
    q.add_argument("--proving", required=True, help="proving monorepo checkout with built binaries")
    q.add_argument("--registry", required=True, help="registry JSON (from `registry`)")
    q.add_argument("--program", required=True, help="compiled Cairo 0 program")
    q.add_argument("--input", help="the program's input JSON")
    q.add_argument("--out", required=True, help="output directory")
    q.set_defaults(func=prove)
    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
