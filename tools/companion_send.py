"""Deploy the verifier and send verifications through a local Bramble Companion wallet.

Signing goes through the companion (keys never leave it; it asks for approval unless the
client holds a grant). Reads (receipts, calls) go to a public Starknet RPC.

Commands (all print JSON):
  declare  NAME...                       declare scarb contracts (target/dev), prints class hashes
  deploy   OWNER STARTS COMPOSE QUERIES DATA...  deploy StwoVerifier through the UDC (STARTS: the
                                          start library class hashes, one per AIR in `libs::AIR_*`
                                          order, comma-separated; DATA: the AirData class hashes,
                                          in order), prints its address
  send-plan CONTRACT PLAN                 send the calls of a plan (tools/verify_proof.py --write-plan)
  call CONTRACT FUNCTION [FELT...]        read-only call

Environment: COMPANION_URL, COMPANION_TOKEN_FILE (pairing JSON), ACCOUNT, RPC_URL, CHAIN_ID.
"""
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request

from starknet_py.hash.casm_class_hash import compute_casm_class_hash
from starknet_py.hash.selector import get_selector_from_name
from starknet_py.net.schemas.rpc.contract import CasmClassSchema

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPANION = os.environ.get("COMPANION_URL", "http://127.0.0.1:64047/")
RPC = os.environ.get("RPC_URL", "https://api.zan.top/public/starknet-sepolia/rpc/v0_10")
CHAIN_ID = os.environ.get("CHAIN_ID", "0x534e5f5345504f4c4941")  # SN_SEPOLIA
ACCOUNT = os.environ["ACCOUNT"]
TOKEN = json.load(open(os.environ["COMPANION_TOKEN_FILE"]))["result"]["token"]
UDC = "0x041a78e741e5af2fec34b695679bc6891742439f7afb8484ecd7766661ad02bf"
MAX_CALLDATA = 4900


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects would resend the companion's bearer token to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


OPENER = urllib.request.build_opener(NoRedirect)


def post(url, body, headers):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", **headers})
    return json.load(OPENER.open(req, timeout=600))


def companion(method, params):
    r = post(COMPANION, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
             {"X-Companion-Client": "stwo-verifier-agent", "Authorization": f"Bearer {TOKEN}"})
    if "error" in r:
        sys.exit(f"companion {method} failed: {json.dumps(r['error'])}")
    return r["result"]


def rpc(method, params):
    r = post(RPC, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, {})
    if "error" in r:
        raise RuntimeError(json.dumps(r["error"]))
    return r["result"]


def wait(tx):
    for _ in range(240):
        try:
            res = rpc("starknet_getTransactionReceipt", {"transaction_hash": tx})
        except RuntimeError:
            time.sleep(3)
            continue
        if res.get("execution_status") == "REVERTED":
            sys.exit(f"transaction {tx} reverted: {res.get('revert_reason')}")
        return res
    sys.exit(f"transaction {tx} not found after waiting")


def resource_bounds(l2_max_amount):
    """Caps at twice the current gas prices; only the gas actually used is paid."""
    block = rpc("starknet_getBlockWithTxHashes", {"block_id": "latest"})
    l2 = int(block["l2_gas_price"]["price_in_fri"], 16)
    data = int(block["l1_data_gas_price"]["price_in_fri"], 16)
    l1 = int(block["l1_gas_price"]["price_in_fri"], 16)
    return {"l1_gas": {"max_amount": "0x0", "max_price_per_unit": hex(2 * l1)},
            "l2_gas": {"max_amount": hex(l2_max_amount), "max_price_per_unit": hex(2 * l2)},
            # A transaction's data gas is its state diff: a few thousand units at most here.
            "l1_data_gas": {"max_amount": hex(100_000), "max_price_per_unit": hex(2 * data)}}


def declare_gas_cap(sierra):
    """Declares cost 2,100-3,250 L2 gas per byte of class (measured on Sepolia): cap at 4,000."""
    cls = {k: v for k, v in sierra.items() if k != "sierra_program_debug_info"}
    return 4000 * len(json.dumps(cls, separators=(",", ":")))


def broadcast(method, key, signed):
    """The public RPC is load-balanced: a node may not have seen our previous transaction yet and
    reject the next nonce. Resubmit the same signed transaction until one accepts it."""
    for _ in range(18):
        try:
            return rpc(method, {key: signed})
        except RuntimeError as e:
            if "Invalid transaction nonce" not in str(e):
                raise
            time.sleep(10)
    sys.exit("nonce still rejected after retries")


def nonce():
    return rpc("starknet_getNonce", {"block_id": "pre_confirmed", "contract_address": ACCOUNT})


# The companion signs; we broadcast through the public RPC. (Its own submit:true path returned
# "Internal error" from its node for every declare, so we use its documented sign-only flow.)
def invoke(calls, l2_max_amount=1_000_000_000):
    res = companion("wallet_addInvokeTransaction",
                    {"account_address": ACCOUNT, "calls": calls, "submit": False, "nonce": nonce(),
                     "resource_bounds": resource_bounds(l2_max_amount), "chainId": CHAIN_ID})
    tx = broadcast("starknet_addInvokeTransaction", "invoke_transaction", res["signed_transaction"])
    receipt = wait(tx["transaction_hash"])
    return tx["transaction_hash"], receipt


def cmd_declare(names):
    out = {}
    for name in names:
        base = ROOT / "target" / "dev" / f"stwo_verifier_contract_{name}"
        sierra = json.load(open(f"{base}.contract_class.json"))
        casm_json = json.load(open(f"{base}.compiled_contract_class.json"))
        # Hints are not part of the compiled class hash, and starknet-py cannot parse some of them.
        casm_json["hints"] = []
        casm = CasmClassSchema().load(casm_json)
        compiled_hash = hex(compute_casm_class_hash(casm))
        res = companion("wallet_addDeclareTransaction", {
            "account_address": ACCOUNT, "compiled_class_hash": compiled_hash,
            "contract_class": sierra, "submit": False, "nonce": nonce(),
            "resource_bounds": resource_bounds(declare_gas_cap(sierra)), "chainId": CHAIN_ID})
        tx = broadcast("starknet_addDeclareTransaction", "declare_transaction", res["signed_transaction"])
        receipt = wait(tx["transaction_hash"])
        out[name] = {"class_hash": res["class_hash"], "tx": tx["transaction_hash"],
                     "fee": int(receipt["actual_fee"]["amount"], 16) / 1e18}
        print(name, json.dumps(out[name]), flush=True)
    return out


def cmd_deploy(owner, starts, compose, queries, *data_classes):
    starts = starts.split(",")
    ctor = [owner, hex(len(starts)), *starts, compose, queries, hex(len(data_classes)),
            *data_classes]
    calldata = [os.environ.get("MAIN_CLASS_HASH"), "0x1", "0x0", hex(len(ctor))] + ctor
    if calldata[0] is None:
        sys.exit("set MAIN_CLASS_HASH to the StwoVerifier class hash")
    tx, receipt = invoke([{"contract_address": UDC, "entry_point_selector": "deployContract",
                           "calldata": calldata}])
    address = None
    for ev in receipt.get("events", []):
        if ev["from_address"].lower().lstrip("0x") == UDC.lower().lstrip("0x"):
            address = ev["data"][0]
    return {"address": address, "tx": tx, "fee": int(receipt["actual_fee"]["amount"], 16) / 1e18}


def cmd_send_plan(contract, plan_file):
    felts = [int(x) for x in pathlib.Path(plan_file).read_text().split()]
    n_calls = felts[0]
    pos = 1
    total_fee = 0.0
    gas = 0
    for k in range(n_calls):
        name = felts[pos].to_bytes(31, "big").lstrip(b"\0").decode()
        length = felts[pos + 1]
        calldata = felts[pos + 2:pos + 2 + length]
        pos += 2 + length
        # A plan only starts and steps jobs; never let a plan file sign anything else.
        if name not in ("start", "step"):
            sys.exit(f"plan call {k + 1} is {name!r}, not start or step")
        _, receipt = invoke([{"contract_address": contract, "entry_point_selector": name,
                              "calldata": [hex(x) for x in calldata]}])
        fee = int(receipt["actual_fee"]["amount"], 16) / 1e18
        total_fee += fee
        gas += int(receipt.get("execution_resources", {}).get("l2_gas", 0))
        label = name if name == "start" else f"step {calldata[1]}"
        print(f"[{k + 1}/{n_calls}] {label}: {fee:.3f} STRK", flush=True)
    fact = felts[pos]
    verified = cmd_call(contract, "is_verified", [hex(fact)])
    return {"fact": hex(fact), "is_verified": verified, "fee": total_fee, "l2_gas": gas}


def cmd_call(contract, function, args):
    return rpc("starknet_call", {"request": {"contract_address": contract,
                                             "entry_point_selector": hex(get_selector_from_name(function)),
                                             "calldata": args}, "block_id": "latest"})


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "declare":
        print(json.dumps(cmd_declare(args)))
    elif cmd == "deploy":
        print(json.dumps(cmd_deploy(*args)))
    elif cmd == "send-plan":
        print(json.dumps(cmd_send_plan(args[0], args[1])))
    elif cmd == "call":
        print(json.dumps(cmd_call(args[0], args[1], args[2:])))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
