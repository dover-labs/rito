#!/usr/bin/env python3
"""Independent Rito core v1 conformance checker.

Written from spec/v1.md and testvectors/v1/README.md alone. Envelope primitives
(strict JSON, canonical form, digests, counted roots, strict Ed25519, Nitro) are
reused from the independent Envelope checker. RISC Zero receipts are verified with
this checker's own BN254 code against RISC Zero 3.0's published parameters
(risc0.py). Every expected value is recomputed and compared; nothing expected is
copied into the computation.

    python3 check.py [--vectors DIR] [--artifacts DIR] [--envelope DIR] [--zk DIR] [-v]

Exit status is non-zero when any item mismatches.
"""

import argparse
import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ENVELOPE_CHECKER = os.path.join(HERE, "envelope_primitives")
sys.path.insert(0, os.path.abspath(ENVELOPE_CHECKER))
sys.path.insert(0, HERE)

import strictjson  # noqa: E402
from strictjson import canonical  # noqa: E402
import wasmdet  # noqa: E402
import ledger as L  # noqa: E402
import risc0  # noqa: E402


class Results:
    def __init__(self, verbose):
        self.verbose = verbose
        self.passed = 0
        self.failed = []

    def item(self, name, got, want):
        ok = canonical(got) == canonical(want)
        if ok:
            self.passed += 1
            if self.verbose:
                print(f"  pass  {name}")
        else:
            self.failed.append((name, got, want))
            print(f"  FAIL  {name}\n        computed: {short(got)}\n        expected: {short(want)}")
        return ok


def short(v, n=400):
    s = canonical(v).decode("utf-8")
    return s if len(s) <= n else s[:n] + "..."


def b64(s):
    return base64.b64decode(s, validate=True)



def check_wasm(vec_dir, art_dir, R):
    print("wasm-det.json")
    d = strictjson.load(os.path.join(vec_dir, "wasm-det.json"))
    for c in d["calls"]:
        res, fuel = wasmdet.call(b64(c["module_b64"]), c["export"], [int(a) for a in c["args"]], int(c["fuel"]))
        if isinstance(res, list):
            res = [str(x) for x in res]
        R.item(f"wasm.call.{c['name']}.result", res, c["expect"]["result"])
        R.item(f"wasm.call.{c['name']}.fuel_used", str(fuel), c["expect"]["fuel_used"])
    for c in d["refused"]:
        try:
            wasmdet.decode(b64(c["module_b64"]))
            got = "loaded"
        except wasmdet.Refused:
            got = "refused"
        R.item(f"wasm.refused.{c['name']}", got, "refused")
    for p in d["programs"]:
        path = os.path.join(art_dir, os.path.basename(p["file"]))
        with open(path, "rb") as f:
            mod = f.read()
        nm = os.path.basename(p["file"])
        R.item(f"wasm.program.{nm}.artifact", hashlib.sha256(mod).hexdigest(), p["artifact"])
        inp = canonical({"inputs": p["inputs"]})
        out, fuel = wasmdet.run_abi(mod, inp, int(p["max_fuel"]), L.canonical_or_none)
        R.item(f"wasm.program.{nm}.output", out, p["output"])
        R.item(f"wasm.program.{nm}.fuel_used", str(fuel), p["fuel_used"])
        out, fuel = wasmdet.run_abi(mod, inp, 1000, L.canonical_or_none)
        R.item(f"wasm.program.{nm}.at_1000_fuel.output", out, p["at_1000_fuel"]["output"])
        R.item(f"wasm.program.{nm}.at_1000_fuel.fuel_used", str(fuel), p["at_1000_fuel"]["fuel_used"])



def load_artifacts(art_dir):
    out = {}
    if os.path.isdir(art_dir):
        for fn in sorted(os.listdir(art_dir)):
            if fn.endswith(".wasm"):
                with open(os.path.join(art_dir, fn), "rb") as f:
                    b = f.read()
                out[hashlib.sha256(b).hexdigest()] = b
    return out


def check_ledger(path, artifacts, test_root, R, notes, journals):
    name = os.path.basename(path)[:-5]
    print(name)
    d = strictjson.load(path)
    root = test_root if d.get("nitro_test_root") else None
    led = L.Ledger(d["deployment"], test_root_der=root,
                   artifacts={a: artifacts[a] for a in d["artifacts"] if a in artifacts})
    exp = d["expect"]
    for i, e in enumerate(d["entries"]):
        ok, why = led.apply(i, e["time"], e["origin"], e["record"])
        if R.verbose or ok != exp["entries"][i]:
            schema = e["record"].get("schema") if isinstance(e["record"], dict) else None
            if R.verbose:
                print(f"        entry {i} {schema} {'accepted' if ok else 'refused: ' + why}")
        R.item(f"{name}.entry.{i}", ok, exp["entries"][i])
        if ok != exp["entries"][i]:
            print(f"        (entry {i}: {why}; note: {e['note']})")
    qt = L.parse_timestamp(exp["query_time"])
    led.advance(qt)
    # Labels are not defined by the entries: a label is bound to the accepted case
    # whose recomputed id equals the expected id (the id is then checked for membership).
    for label, want in sorted(exp["cases"].items()):
        case = led.cases.get(want["id"])
        if case is None:
            R.item(f"{name}.case.{label}.id", sorted(led.cases), [want["id"]])
            continue
        rep = case.report()
        for k in sorted(want):
            R.item(f"{name}.case.{label}.{k}", rep.get(k), want[k])
        extra = sorted(set(rep) - set(want))
        if extra:
            notes.append(f"{name}.{label}: report keys not in the vector: {extra}")
    for i, q in enumerate(exp["roles"]):
        got = led.role_query(q["role"], q["subject"], L.parse_timestamp(q["at"]))
        R.item(f"{name}.role.{i}({q['subject']}@{q['at']})", got, q["answer"])
    for z in led.zk:
        journals.append((name, z))
    for inf in led.info:
        line = (f"{name}: E2 re-execution of step {inf['step']} round {inf['round']}: "
                f"{'agrees' if inf['agrees'] else 'DISAGREES'} "
                f"(claimed fuel {inf['claimed_fuel']}, re-executed {inf['reexecuted_fuel']}; "
                f"claimed output {short(inf['claimed_output'], 80)}, re-executed {short(inf['reexecuted_output'], 80)})")
        notes.append(line)


def check_receipts(zk_dir, R, notes, journals):
    """zk/risc0 data files: the claim digest is rebuilt from image id and journal (sec. 5.2.1)
    and the seal is verified; the receipt's journal is matched to one a ledger built."""
    rdir = os.path.join(zk_dir, "receipts")
    if not os.path.isdir(rdir):
        notes.append(f"no RISC Zero receipts at {rdir}")
        return
    print("zk/risc0 receipts")
    with open(os.path.join(zk_dir, "IMAGE_ID")) as f:
        image = f.read().strip()
    for fn in sorted(os.listdir(rdir)):
        if not fn.endswith(".json"):
            continue
        nm = fn[:-5]
        d = strictjson.load(os.path.join(rdir, fn))
        img = bytes.fromhex(d["image_id"])
        jb = d["journal"].encode("utf-8")
        R.item(f"zk.{nm}.image_id_is_IMAGE_ID", d["image_id"], image)
        R.item(f"zk.{nm}.claim_digest", risc0.claim_digest(img, jb).hex(), d["claim_digest"])
        R.item(f"zk.{nm}.seal_verifies", risc0.verify(bytes.fromhex(d["seal"]), img, jb)[0], True)
        built = [ln for ln, z in journals if z["journal"] == d["journal"] and z["image"] == d["image_id"]]
        notes.append(f"zk receipt {nm}: journal rebuilt by ledger(s) {sorted(set(built)) or 'none'}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", default=os.path.join(HERE, "..", "testvectors", "v1"))
    ap.add_argument("--artifacts", default=os.path.join(HERE, "..", "guests", "artifacts"))
    ap.add_argument("--nitro-fixture", default=os.path.join(HERE, "..", "testvectors", "v1", "fixtures", "nitro-synthetic.json"),
                    help="Self-contained synthetic Nitro attestation fixture (for the test root)")
    ap.add_argument("--zk", default=os.path.join(HERE, "..", "zk", "risc0"),
                    help="RISC Zero data: IMAGE_ID and receipts/*.json (data only)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    R = Results(a.verbose)
    notes = []
    check_wasm(a.vectors, a.artifacts, R)
    syn = strictjson.load(a.nitro_fixture)
    test_root = base64.b64decode(syn["test_root_der_b64"], validate=True)
    artifacts = load_artifacts(a.artifacts)
    ldir = os.path.join(a.vectors, "ledgers")
    journals = []
    for fn in sorted(os.listdir(ldir)):
        if fn.endswith(".json"):
            check_ledger(os.path.join(ldir, fn), artifacts, test_root, R, notes, journals)
    check_receipts(a.zk, R, notes, journals)
    if notes:
        print("\nInformative (not compared):")
        for n in notes:
            print("  " + n)
    total = R.passed + len(R.failed)
    print(f"\n{R.passed} of {total} items pass; {len(R.failed)} mismatch.")
    for n, got, want in R.failed:
        print(f"  {n}")
    sys.exit(1 if R.failed else 0)


if __name__ == "__main__":
    main()
