"""Write test fixtures as text files for snforge's `read_txt` (one decimal felt per line).

Usage:
  python3 -I tools/make_fixtures.py proof <proof.serde.json> <out.txt>
  python3 -I tools/make_fixtures.py air <packed.json>... <out.txt>

The AIR fixture is: n_components, then for each component its program length (0 when the
component is not supported by the canonical preprocessed trace) followed by the program. Several
packed AIRs share one sequence of component ids, in argument order (as in tools/gen_air_data.py).
"""
import json
import sys


def main():
    kind, *sources, out = sys.argv[1:]
    if kind == "proof":
        (src,) = sources
        felts = [int(x, 16) for x in json.load(open(src))]
    elif kind == "air":
        comps = [c for src in sources for c in json.load(open(src))["components"]]
        felts = [len(comps)]
        for c in comps:
            program = c["felts"] or []
            felts += [len(program)] + program
    else:
        raise SystemExit(f"unknown kind {kind}")
    with open(out, "w") as fh:
        fh.write("\n".join(str(f) for f in felts) + "\n")
    print(f"{out}: {len(felts)} felts")


if __name__ == "__main__":
    main()
