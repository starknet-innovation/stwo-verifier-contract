"""Break a cairo-serde Stwo proof (Blake2s) into parts by size.

Usage: python3 -I tools/proof_breakdown.py proof.serde.json
Spike tooling: finds the PCS config by pattern (26 PoW bits), so adjust for other params.
"""
import json, sys
f = [int(x, 16) for x in json.load(open(sys.argv[1]))]
n = len(f)
# Locate PcsConfig: pow_bits, log_blowup, log_last_layer, n_queries, fold_step, then commitments len 4.
starts = [i for i in range(n - 6) if f[i] == 26 and f[i + 2] == 0 and f[i + 4] == 1 and f[i + 5] == 4
          and f[i + 1] * f[i + 3] + 26 >= 96]
assert len(starts) == 1, starts
i = starts[0]
parts = {"claim + interaction (before stark proof)": i}
log_blowup, n_queries = f[i + 1], f[i + 3]
p = i + 5
parts["pcs config"] = 5
def take(k):
    global p
    p += k
mark = p
take(1 + 4 * 8); parts["commitments"] = p - mark
mark = p; ntrees = f[p]; take(1); ncols = []
for _ in range(ntrees):
    nc = f[p]; take(1); ncols.append(nc)
    for _ in range(nc):
        nv = f[p]; take(1 + 4 * nv)
parts["sampled_values (OODS)"] = p - mark
mark = p; nd = f[p]; take(1)
for _ in range(nd):
    nh = f[p]; take(1 + 8 * nh)
parts["trace decommitments (Merkle)"] = p - mark
mark = p; nq = f[p]; take(1)
for _ in range(nq):
    nv = f[p]; take(1 + nv)
parts["queried_values"] = p - mark
take(1); parts["pow nonce"] = 1
mark = p
def layer():
    nw = f[p]; take(1 + 4 * nw)
    nh = f[p]; take(1 + 8 * nh)
    take(8)
layer(); parts["fri first layer"] = p - mark
mark = p; nl = f[p]; take(1)
for _ in range(nl): layer()
parts[f"fri inner layers ({nl})"] = p - mark
mark = p; nc = f[p]; take(1 + 4 * nc + 1); parts["fri last layer poly"] = p - mark
parts["tail (channel salt)"] = n - p
print(f"{sys.argv[1].split('/')[-1]}: {n} felts, blowup 2^{log_blowup}, {n_queries} queries, "
      f"{ntrees} trees with {ncols} sampled columns")
for k, v in parts.items():
    print(f"  {v:8d}  {100 * v / n:5.1f}%  {k}")
assert sum(parts.values()) == n, (sum(parts.values()), n)
