"""Fail if a compiled contract class would be rejected by Starknet for its size.

scarb only warns about these limits, so a class could grow past them unnoticed.
Usage: python3 -I scripts/check-class-sizes.py [target/dev]
"""
import glob
import json
import os
import sys

# Starknet's limits (versioned constants, 0.14.x): bytecode felts and class size in bytes.
MAX_BYTECODE = 81_920
MAX_SIERRA = 81_920
MAX_CLASS_BYTES = 4_089_446


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "target/dev"
    failures = []
    files = sorted(glob.glob(os.path.join(target, "*.compiled_contract_class.json")))
    files = [f for f in files if ".test." not in f]
    if not files:
        sys.exit(f"no compiled contract classes in {target}")
    for casm_path in files:
        name = os.path.basename(casm_path).split(".")[0]
        casm = json.load(open(casm_path))
        sierra = json.load(open(casm_path.replace("compiled_contract_class", "contract_class")))
        sierra.pop("sierra_program_debug_info", None)
        sizes = {
            "CASM bytecode felts": (len(casm["bytecode"]), MAX_BYTECODE),
            "Sierra felts": (len(sierra["sierra_program"]), MAX_SIERRA),
            "class bytes": (len(json.dumps(sierra, separators=(",", ":"))), MAX_CLASS_BYTES),
        }
        for what, (size, limit) in sizes.items():
            if size > limit:
                failures.append(f"{name}: {what} {size:,} > {limit:,}")
    if failures:
        print("Classes over Starknet's limits:\n  " + "\n  ".join(failures), file=sys.stderr)
        sys.exit(1)
    print(f"class sizes OK ({len(files)} classes)")


if __name__ == "__main__":
    main()
