"""Pack an exported AIR (from tools/airexport) into the felts the on-chain interpreter reads.

Usage: python3 -I tools/air_pack.py <exported.json> <claims.cairo | -> <out.json>

`claims.cairo` is upstream's `cairo_air/src/claims.cairo`; the field order of `CairoClaim` is the
canonical component order (the order of the composition sum and of the claimed sums). With `-`,
the order is the export's `component_order` (tools/circuitexport), and its `circuit` section is
copied to the output.

Output JSON:
  components: [{name, id, felts}] in canonical order; `felts` is the component program:
      header: n_trace_cols, n_interaction_cols, then for each tree a bitmap-free list:
              n_cols_with_2_offsets, column indices...
      n_ops, ops...
  preprocessed_canonical: column names in canonical preprocessed order.
  claim_params: names of the claim-dependent parameters, by index.

Every op fits in a u128:
  bits 0..4   opcode
  then operands of 20 bits each (register indices / column indices / small args),
  or, for CONST, four 31-bit limbs.
"""
import json
import re
import sys

OP = {
    "const": 0, "col_trace": 1, "col_interaction": 2, "param": 3,
    "add": 4, "sub": 5, "mul": 6, "neg": 7, "inv": 8, "secure": 9, "constraint": 10,
}
PARAM = {"alpha": 0, "z": 1, "claimed_sum": 2, "column_size": 3, "seq_log_size": 4,
         "preprocessed": 5, "claim": 6, "column_size_mul": 7}
W = 20  # operand width in bits
P = 2**31 - 1


def canonical_order(claims_src: str) -> list[str]:
    body = claims_src.split("pub struct CairoClaim {", 1)[1].split("\n}", 1)[0]
    return re.findall(r"pub (\w+): Option<", body)


def pack_ops(comp, pp_index, claim_param_index):
    trace_offsets = comp["trace_offsets"]
    inter_offsets = comp["interaction_offsets"]
    for offs in trace_offsets + inter_offsets:
        assert offs in ([0], [-1, 0]), offs
    out = []

    def enc(op, *args):
        v = OP[op]
        for i, a in enumerate(args):
            assert 0 <= a < 2**W, (op, a)
            v |= a << (4 + W * i)
        return v

    for op in comp["ops"]:
        kind = op[0]
        if kind == "const":
            limbs = op[1:]
            assert all(0 <= x < P for x in limbs)
            v = OP["const"]
            for i, x in enumerate(limbs):
                v |= x << (4 + 31 * i)
            out.append(v)
        elif kind == "col":
            tree, idx, off = op[1:]
            # The symbolic evaluator numbers columns with one counter across trees.
            if tree == 2:
                idx -= len(trace_offsets)
            assert tree in (1, 2) and idx >= 0, op
            offsets = (trace_offsets if tree == 1 else inter_offsets)[idx]
            pos = offsets.index(off)
            out.append(enc("col_trace" if tree == 1 else "col_interaction", idx, pos))
        elif kind == "param":
            pk, arg = op[1], op[2]
            if pk == "alpha":
                a = int(arg)
            elif pk == "preprocessed":
                a = pp_index[arg]
            elif pk == "claim":
                a = claim_param_index[arg]
            elif pk == "column_size_mul":
                a = int(arg)
            else:
                a = 0
            out.append(enc("param", PARAM[pk], a))
        elif kind in ("add", "sub", "mul"):
            out.append(enc(kind, op[1], op[2]))
        elif kind in ("neg", "inv", "constraint"):
            out.append(enc(kind, op[1]))
        elif kind == "secure":
            out.append(enc("secure", *op[1:5]))
        else:
            raise ValueError(kind)
        assert out[-1] < 2**128
    header = [len(trace_offsets), len(inter_offsets)]
    for offsets in (trace_offsets, inter_offsets):
        two = [i for i, o in enumerate(offsets) if len(o) == 2]
        header += [len(two)] + two
    return header + [len(out)] + out


def merge_log_size_dependence(exported):
    """The AIR is exported at two sentinel log sizes. Ops must match except constants that are
    multiples of the column size (2^log_size); those become `column_size_mul` parameters."""
    lg_a, lg_b = exported["sentinel_log_sizes"]
    alt = {c["name"]: c for c in exported["components_alt"]}
    n_replaced = 0
    for c in exported["components"]:
        other = alt[c["name"]]
        assert len(c["ops"]) == len(other["ops"]), c["name"]
        assert c["trace_offsets"] == other["trace_offsets"]
        assert c["interaction_offsets"] == other["interaction_offsets"]
        for i, (x, y) in enumerate(zip(c["ops"], other["ops"])):
            if x == y:
                continue
            assert x[0] == y[0] == "const" and x[2:] == y[2:] == [0, 0, 0], (c["name"], x, y)
            k = x[1] * pow(pow(2, lg_a, P), -1, P) % P
            assert k * pow(2, lg_b, P) % P == y[1] and k < 2**W, (c["name"], x, y)
            c["ops"][i] = ["param", "column_size_mul", str(k)]
            n_replaced += 1
    return n_replaced


def main():
    exported = json.load(open(sys.argv[1]))
    print("log-size dependent constants:", merge_log_size_dependence(exported))
    if sys.argv[2] == "-":
        order = exported["component_order"]
    else:
        order = canonical_order(open(sys.argv[2]).read())
    by_name = {c["name"]: c for c in exported["components"]}
    pp = exported["preprocessed_canonical"]
    pp_index = {name: i for i, name in enumerate(pp)}
    claim_params = sorted({op[2] for c in exported["components"] for op in c["ops"]
                           if op[0] == "param" and op[1] == "claim"})
    claim_param_index = {n: i for i, n in enumerate(claim_params)}
    missing = [n for n in order if n not in by_name]
    extra = [n for n in by_name if n not in order]
    assert not missing and not extra, (missing, extra)
    comps = []
    for i, name in enumerate(order):
        c = by_name[name]
        # Components using columns outside the canonical preprocessed trace (the "small"
        # Pedersen variant) are packed only if all their columns resolve.
        unresolved = [op[2] for op in c["ops"]
                      if op[0] == "param" and op[1] == "preprocessed" and op[2] not in pp_index]
        felts = None if unresolved else pack_ops(c, pp_index, claim_param_index)
        comps.append({"name": name, "id": i, "felts": felts,
                      "unsupported_preprocessed": sorted(set(unresolved))[:3]})
    seq_index = {int(n[4:]): i for i, n in enumerate(pp) if re.fullmatch(r"seq_\d+", n)}
    packed = {"components": comps, "preprocessed_canonical": pp,
              "claim_params": claim_params, "seq_index": seq_index}
    if "circuit" in exported:
        packed["circuit"] = exported["circuit"]
    json.dump(packed, open(sys.argv[3], "w"))
    total = sum(len(c["felts"]) for c in comps if c["felts"])
    skipped = [c["name"] for c in comps if not c["felts"]]
    print(f"{len(comps)} components, {total} felts, unsupported: {skipped}")
    print("claim params:", claim_params)


if __name__ == "__main__":
    main()
