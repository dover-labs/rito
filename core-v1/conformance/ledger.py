"""Rito core ledger replay on a local deployment.

Written from spec/v1.md and testvectors/v1/README.md only. Each entry is
applied at its ledger time after every case has been advanced to that time
(README "Advancing time"). `apply` returns (accepted, reason).
"""

import hashlib
import re

from strictjson import canonical, parse, StrictJSONError
from primitives import (digest, Merkle, key_id, message, verify_sig_value,
                        b64decode_canonical, parse_timestamp, format_timestamp, is_id)
import ed25519_strict
import nitro
import wasmdet
import bn254
import risc0

PFX = b"rito/v1/"
ENV_PFX = b"envelope/v1/"
MERKLE = Merkle(PFX)

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}\Z")
AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]{0,23})\Z")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
KEYID_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
SCHEMA_ID_RE = re.compile(r"^[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+/[1-9][0-9]*\Z")
RITO_SCHEMA_RE = re.compile(r"^rito\.([a-z0-9][a-z0-9.-]{0,63})/1\Z")
MEAS_RE = re.compile(r"^nitro:sha384:[0-9a-f]{96}:[0-9a-f]{96}:[0-9a-f]{96}\Z")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")

HARDENING = ("H1", "H2", "H3", "H4", "H5", "H6")
CLASSES = ("E0", "E1", "E2", "E3", "E4")


class Refuse(Exception):
    pass


def need(cond, why):
    if not cond:
        raise Refuse(why)


def is_int(x, lo=None, hi=None):
    if not isinstance(x, int) or isinstance(x, bool):
        return False
    if lo is not None and x < lo:
        return False
    if hi is not None and x > hi:
        return False
    return True


def keys_exactly(obj, keys):
    return isinstance(obj, dict) and set(obj) == set(keys)


def kind_of(schema):
    m = RITO_SCHEMA_RE.match(schema) if isinstance(schema, str) else None
    return m.group(1) if m else None


def record_id(rec):
    body = {k: v for k, v in rec.items() if k not in ("sig", "sig_set")}
    return digest("rito", 1, kind_of(rec["schema"]), body)


def output_digest(value):
    return digest("rito", 1, "output", value)


FAILURE_OBJECTS = {output_digest({"failure": r}): {"failure": r} for r in wasmdet.FAILURES}
PRINTABLE_RE = re.compile(r'^[ !#-\[\]-~]*\Z')     # printable ASCII without " or \


def status_of(digest_):
    """sec. 6.4: a result is failed iff its output digest is a failure object's."""
    return "failed" if digest_ in FAILURE_OBJECTS else "ok"


def sha256(b):
    return hashlib.sha256(b).digest()


def json_pointer(doc, ptr):
    """RFC 6901. Raises Refuse when the pointer does not resolve."""
    need(isinstance(ptr, str), "pointer is not a string")
    if ptr == "":
        return doc
    need(ptr.startswith("/"), "pointer does not start with /")
    cur = doc
    for tok in ptr[1:].split("/"):
        need(re.fullmatch(r"(?:[^~]|~[01])*", tok) is not None, "bad pointer escape")
        tok = tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            need(tok in cur, "pointer member missing")
            cur = cur[tok]
        elif isinstance(cur, list):
            need(re.fullmatch(r"0|[1-9][0-9]*", tok) is not None, "bad array index")
            i = int(tok)
            need(i < len(cur), "array index out of range")
            cur = cur[i]
        else:
            raise Refuse("pointer through a scalar")
    return cur


def canonical_or_none(b):
    try:
        v = parse(b)
    except (StrictJSONError, ValueError):
        return None
    try:
        return v if canonical(v) == b else None
    except StrictJSONError:
        return None



class Res:
    """An accepted step result (or an upheld adjudication standing in for one)."""
    __slots__ = ("step", "rid", "output", "value", "status", "time", "kind")

    def __init__(self, step, rid, output, value, status, time, kind):
        self.step, self.rid, self.output, self.value = step, rid, output, value
        self.status, self.time, self.kind = status, time, kind


class Challenge:
    __slots__ = ("cid", "filed", "step", "claimed", "record", "round")


class Case:
    def __init__(self, ledger, cid, rec, proc_id, proc, opened, index):
        self.L = ledger
        self.id = cid
        self.rec = rec
        self.proc_id = proc_id
        self.proc = proc
        self.opened = opened
        self.index = index
        t = proc["timing"]
        self.step_s = t["step_seconds"]
        self.win_s = t["window_seconds"]
        self.adj_s = t["adjudication_seconds"]
        self.max_rounds = t["max_rounds"]
        self.max_chal = t["max_challenges"]
        self.deadline = opened + self.max_rounds * (self.step_s + self.win_s + self.max_chal * self.adj_s)
        self.steps = proc["steps"]
        self.step_index = {s["id"]: i for i, s in enumerate(self.steps)}
        self.inputs = {i["name"]: ci for i, ci in zip(proc["inputs"], rec["inputs"])}
        self.round = 1
        self.round_start = opened
        self.results = {}
        self.outcome = None
        self.window_start = None
        self.suspended = 0
        self.pending = None
        self.admitted = 0
        self.challenges = {}
        self.state = "open"
        self.final_at = None
        self.no_outcome = False
        self.bonds = []
        self.consumed = []

    def _next_event(self):
        s = self.state
        if s in ("final", "final-failed", "expired"):
            return None
        ev = [(self.deadline, 0, "expire")]
        if s == "open":
            ev.append((self.round_start + self.step_s, 1, "stall"))
        elif s == "windowed":
            end = self.window_start + self.win_s + self.suspended
            if end < self.deadline:
                ev.append((end, 1, "final"))
        elif s == "challenged":
            ev.append((self.pending.filed + self.adj_s, 1, "silence"))
        return min(ev)

    def advance(self, T):
        while True:
            ev = self._next_event()
            if ev is None or ev[0] > T:
                return
            at, _, kind = ev
            if kind == "expire":
                self.state = "expired"
            elif kind == "stall":
                self.state = "stalled"
            elif kind == "final":
                self.final_at = at
                st = self.results[self.proc["outcome_step"]].status
                self.state = "final" if st == "ok" else "final-failed"
            elif kind == "silence":
                ch = self.pending
                if self.proc["challenge"]["on_silence"] == "reject":
                    self.reject(at)
                else:
                    val = None
                    ev_ = ch.record.get("evidence")
                    if isinstance(ev_, dict) and "output" in ev_:
                        try:
                            if output_digest(ev_["output"]) == ch.claimed:
                                val = ev_["output"]
                        except Exception:  # noqa: BLE001
                            val = None
                    self.uphold(at, ch.claimed, val, digest("rito", 1, "silence", ch.cid))

    def all_done(self):
        return all(s["id"] in self.results for s in self.steps)

    def _maybe_window(self, t):
        if self.all_done():
            self.outcome = self.results[self.proc["outcome_step"]].output
            self.window_start = max(r.time for r in self.results.values())
            self.suspended = 0
            self.state = "windowed"

    def add_result(self, res):
        self.results[res.step] = res
        self._maybe_window(res.time)

    def bond_event(self, event, cid, at):
        if self.proc["challenge"]["bond"] is not None:
            self.bonds.append({"event": event, "challenge": cid, "at": format_timestamp(at)})

    def admit(self, ch):
        self.pending = ch
        self.admitted += 1
        self.challenges[ch.cid] = ch
        self.state = "challenged"
        self.bond_event("locked", ch.cid, ch.filed)

    def reject(self, at):
        ch = self.pending
        self.suspended += at - ch.filed
        self.pending = None
        self.state = "windowed"
        self.bond_event("forfeited", ch.cid, at)

    def uphold(self, at, correct_output, value, rid):
        ch = self.pending
        self.pending = None
        self.bond_event("returned", ch.cid, at)
        if self.round >= self.max_rounds:
            # sec. 8.3 last round: no round is left to carry the correction.
            self.state = "expired"
            self.no_outcome = True
            self.outcome = None
            return
        k = self.step_index[ch.step]
        status = status_of(correct_output)
        kept = {sid: r for sid, r in self.results.items() if self.step_index[sid] < k}
        kept[ch.step] = Res(ch.step, rid, correct_output, value, status, at, "adjudication")
        self.results = kept
        self.round += 1
        self.round_start = at
        self.admitted = 0
        self.outcome = None
        self.window_start = None
        self.suspended = 0
        self.state = "open"
        self._maybe_window(at)

    def finality(self):
        if self.state not in ("final", "final-failed"):
            return None
        return {
            "schema": "rito.finality/1",
            "deployment": self.L.dep_id,
            "case": self.id,
            "round": self.round,
            "outcome": self.outcome,
            "status": "ok" if self.state == "final" else "failed",
            "final_at": format_timestamp(self.final_at),
        }

    def consequences(self):
        out = {}
        if self.state != "final":
            return out
        for c in self.proc["consequences"]:
            r = self.results.get(c["payload_step"])
            if r is None or r.value is None:
                continue
            out[c["socket"]] = {
                "schema": "rito.consequence/1",
                "deployment": self.L.dep_id,
                "case": self.id,
                "socket": c["socket"],
                "payload": r.value,
                "expires_at": format_timestamp(self.final_at + c["lifetime_seconds"]),
            }
        return out

    def report(self):
        return {
            "id": self.id,
            "state": self.state,
            "round": self.round,
            "outcome": None if self.no_outcome else (self.outcome if self.all_done() else None),
            "finality": self.finality(),
            "bonds": list(self.bonds),
            "consumed": list(self.consumed),
            "consequences": self.consequences(),
        }


class Committee:
    def __init__(self, cid, rec, members, order, eligible, cap):
        self.id = cid
        self.rec = rec
        self.members = list(members)
        self.order = order
        self.eligible = eligible
        self.cap = cap
        self.recused = []



class Ledger:
    def __init__(self, deployment, test_root_der=None, artifacts=None):
        self.deployment = deployment
        self.dep_id = digest("rito", 1, "deployment", deployment)
        self.test_root_der = test_root_der
        self.artifacts = artifacts or {}
        self.keys = {}
        self.procedures = {}
        self.cases = {}
        self.vsets = {}
        self.roles = {}
        self.committees = {}        # (case id, purpose) -> Committee
        self.committee_ids = {}     # committee record id -> Committee
        self.samples = {}
        self.failures = []
        self.uses = set()
        self.index = -1
        self.now = None
        self.info = []              # informative findings (E2 re-execution)
        self.zk = []                # RISC Zero journals checked (informative)

    def advance(self, T):
        for c in self.cases.values():
            c.advance(T)
        self.now = T

    def apply(self, index, time_s, origin, rec):
        T = parse_timestamp(time_s)
        if T is None:
            return False, "bad ledger time"
        self.advance(T)
        self.index = index
        try:
            need(isinstance(rec, dict) and isinstance(rec.get("schema"), str), "not a record")
            kind = kind_of(rec["schema"])
            need(kind is not None, "not an rito/1 schema")
            binding_kinds = ("committee", "sample")
            if kind in binding_kinds:
                need(origin == "binding", "only the binding emits this record")
            else:
                need(origin == "submitted", "binding origin for a submitted record")
            h = getattr(self, "_on_" + kind.replace("-", "_"), None)
            need(h is not None, f"unknown record kind {kind}")
            h(rec, T)
            return True, "accepted"
        except Refuse as e:
            return False, str(e)

    def check_sig(self, rec, rid, signer=None):
        """`sig` member by a registered key (equal to `signer` when given)."""
        need("sig_set" not in rec, "sig_set on a single-signer record")
        s = rec.get("sig")
        need(keys_exactly(s, ("alg", "key_id", "value")) and s["alg"] == "ed25519", "bad signature object")
        need(isinstance(s["key_id"], str) and KEYID_RE.match(s["key_id"]), "bad key id")
        if signer is not None:
            need(s["key_id"] == signer, "signer is not the required key")
        pub = self.keys.get(s["key_id"])
        need(pub is not None, "signing key is not registered")
        ok, why = verify_sig_value(pub, message(PFX, "sig", rid), s["value"])
        need(ok, f"signature does not verify: {why}")
        return s["key_id"]

    def check_sig_set(self, rec, rid):
        need("sig" not in rec, "sig on a sig_set record")
        ss = rec.get("sig_set")
        need(isinstance(ss, list) and ss, "sig_set is not a non-empty array")
        ids = []
        counted = 0
        for s in ss:
            need(keys_exactly(s, ("alg", "key_id", "value")) and s["alg"] == "ed25519", "bad signature object")
            need(isinstance(s["key_id"], str) and KEYID_RE.match(s["key_id"]), "bad key id")
            ids.append(s["key_id"])
            pub = self.keys.get(s["key_id"])
            if pub is None:
                continue        # unresolved: ignored (Envelope sec. 5.1)
            ok, why = verify_sig_value(pub, message(PFX, "sig", rid), s["value"])
            need(ok, f"sig_set signature does not verify: {why}")
            counted += 1
        need(len(set(ids)) == len(ids), "repeated key id in sig_set")
        need(counted >= 1, "no registered signer in sig_set")

    def vote_tally(self, ev, members, statement):
        """sec. 5.5: every listed vote must be from a member not already in the list and
        verify; otherwise the whole evidence is refused."""
        need(keys_exactly(ev, ("votes",)) and isinstance(ev["votes"], list), "evidence is not {votes}")
        tally, seen = {}, set()
        for v in ev["votes"]:
            need(keys_exactly(v, ("member", "decision", "sig")), "malformed vote")
            m, d = v["member"], v["decision"]
            need(isinstance(m, str) and is_id(d), "malformed vote")
            need(m in members, "a vote from outside the committee")
            need(m not in seen, "a member voted twice")
            pub = self.keys.get(m)
            need(pub is not None, "voter key is not registered")
            vd = digest("rito", 1, "vote", {"statement": statement, "decision": d})
            ok, why = verify_sig_value(pub, message(PFX, "committee-sig", vd), v["sig"])
            need(ok, f"vote signature does not verify: {why}")
            seen.add(m)
            tally[d] = tally.get(d, 0) + 1
        return tally, seen

    def attested_entries(self, ev, att_type, measurements, statement_id, T, max_age):
        need(keys_exactly(ev, ("entries",)) and isinstance(ev["entries"], list) and ev["entries"],
             "evidence is not {entries} with at least one entry")
        for e in ev["entries"]:
            need(keys_exactly(e, ("attestation", "enclave_sig")), "malformed evidence entry")
            a = e["attestation"]
            need(keys_exactly(a, ("schema", "type", "subject", "binding", "evidence", "enclave_sig"))
                 and a["schema"] == "envelope.attestation/1", "attestation is not well-formed")
            need(a["type"] == att_type == "aws-nitro/1", "attestation type")
            need(a["binding"] == "enclave-key", "attestation is not an enclave-key binding")
            need(is_id(a["subject"]), "attestation subject is not an id")
            evb = b64decode_canonical(a["evidence"])
            need(evb is not None, "attestation evidence is not canonical base64")
            esig = b64decode_canonical(a["enclave_sig"])
            need(esig is not None and len(esig) == 64, "attestation enclave_sig")
            try:
                doc, meas = nitro.verify_document(evb, test_root_der=self.test_root_der)
            except nitro.NitroError as ex:
                raise Refuse(f"nitro: {ex}")
            pk = doc.public_key
            need(isinstance(pk, bytes) and len(pk) == 32, "document public_key is not 32 bytes")
            ok, why = ed25519_strict.verify(pk, message(ENV_PFX, "enclave-sig", a["subject"]), esig)
            need(ok, f"attestation enclave_sig: {why}")
            need(meas in measurements, "measurement is not listed")
            ok, why = verify_sig_value(pk, message(PFX, "enclave-statement", statement_id), e["enclave_sig"])
            need(ok, f"enclave statement signature: {why}")
            need(T <= doc.timestamp_ms // 1000 + max_age, "attestation too old at the result's ledger time")

    def _on_key(self, rec, T):
        need(keys_exactly(rec, ("schema", "public_key", "sig")), "closed schema")
        pk = rec["public_key"]
        need(isinstance(pk, str) and HEX64_RE.match(pk), "public_key is not 64 lowercase hex")
        pub = bytes.fromhex(pk)
        kid = key_id(pub)
        need(kid not in self.keys, "key already registered")
        s = rec["sig"]
        need(keys_exactly(s, ("alg", "key_id", "value")) and s["alg"] == "ed25519", "bad signature object")
        need(s["key_id"] == kid, "key record not self-signed")
        ok, why = verify_sig_value(pub, message(PFX, "sig", record_id(rec)), s["value"])
        need(ok, f"self-signature: {why}")
        self.keys[kid] = pub

    def _committee_spec(self, c):
        if keys_exactly(c, ("set", "size", "threshold")):
            need(is_id(c["set"]) and is_int(c["size"], 1) and is_int(c["threshold"], 1), "bad committee")
            n = c["size"]
        elif keys_exactly(c, ("keys", "threshold")):
            ks = c["keys"]
            need(isinstance(ks, list) and ks and all(isinstance(k, str) and KEYID_RE.match(k) for k in ks)
                 and len(set(ks)) == len(ks), "bad committee keys")
            need(is_int(c["threshold"], 1), "bad threshold")
            n = len(ks)
        else:
            raise Refuse("committee needs exactly one of set and keys")
        need(2 * c["threshold"] > n, "threshold is not more than half the committee")
        need(c["threshold"] <= n, "threshold above the committee size")
        return n

    def _program(self, cls, p):
        if cls == "E0":
            need(keys_exactly(p, ("chain", "package", "module", "function")), "E0 program shape")
            need(isinstance(p["chain"], str) and re.fullmatch(r"[a-z][a-z0-9-]*:[a-z0-9-]+", p["chain"]), "E0 chain")
            need(isinstance(p["package"], str) and re.fullmatch(r"0x[0-9a-f]+", p["package"]), "E0 package")
            need(all(isinstance(p[k], str) and IDENT_RE.match(p[k]) for k in ("module", "function")), "E0 names")
        elif cls == "E1":
            need(keys_exactly(p, ("system", "key")), "E1 program shape")
            need(p["system"] in ("groth16-bn254", "risc0", "sp1"), "E1 system")
            need(isinstance(p["key"], str) and HEX64_RE.match(p["key"]), "E1 key")
        elif cls == "E2":
            need(keys_exactly(p, ("runtime", "artifact", "source", "executors", "reexecutors")), "E2 program shape")
            need(p["runtime"] == "wasm-det/1", "E2 runtime")
            need(isinstance(p["artifact"], str) and HEX64_RE.match(p["artifact"]), "E2 artifact")
            need(p["source"] is None or is_id(p["source"]), "E2 source")
            for member in ("executors", "reexecutors"):
                rx = p[member]
                if rx is not None:
                    need(keys_exactly(rx, ("keys",)) and isinstance(rx["keys"], list) and rx["keys"]
                         and all(isinstance(k, str) and KEYID_RE.match(k) for k in rx["keys"])
                         and len(set(rx["keys"])) == len(rx["keys"]), f"E2 {member}")
        elif cls == "E3":
            need(keys_exactly(p, ("attestation", "measurements", "artifact")), "E3 program shape")
            need(p["attestation"] == "aws-nitro/1", "E3 attestation type")
            need(isinstance(p["measurements"], list) and p["measurements"]
                 and all(isinstance(m, str) and MEAS_RE.match(m) for m in p["measurements"]), "E3 measurements")
            need(isinstance(p["artifact"], str) and HEX64_RE.match(p["artifact"]), "E3 artifact")
        elif cls == "E4":
            need(keys_exactly(p, ("committee",)), "E4 program shape")
            self._committee_spec(p["committee"])

    def _adjudicator(self, step, a):
        cls = step["class"]
        if a is None:
            return
        need(cls not in ("E0", "E1"), "E0 and E1 steps cannot have an adjudicator")
        need(isinstance(a, dict) and "route" in a, "adjudicator shape")
        r = a["route"]
        if r == "e1":
            need(keys_exactly(a, ("route", "system", "key")), "e1 adjudicator shape")
            need(a["system"] in ("risc0", "sp1"), "e1 system is a zkVM")
            need(isinstance(a["key"], str) and HEX64_RE.match(a["key"]), "e1 key")
            need(cls == "E2", "e1 route only for E2")
        elif r == "committee":
            need(keys_exactly(a, ("route", "committee")), "committee adjudicator shape")
            n = self._committee_spec(a["committee"])
            need(cls in ("E2", "E3", "E4"), "committee route class")
            if cls == "E4":
                sc = step["program"]["committee"]
                sn = len(sc["keys"]) if "keys" in sc else sc["size"]
                ac = a["committee"]
                different = (("set" in sc and "set" in ac and sc["set"] != ac["set"])
                             or ("keys" in sc and "keys" in ac and set(sc["keys"]) != set(ac["keys"]))
                             or (("set" in sc) != ("set" in ac)))
                need(different or n > sn, "E4 adjudicator committee neither different nor larger")
        elif r == "attested":
            need(keys_exactly(a, ("route", "attestation", "measurements")), "attested adjudicator shape")
            need(a["attestation"] == "aws-nitro/1", "attested type")
            need(isinstance(a["measurements"], list) and a["measurements"]
                 and all(isinstance(m, str) and MEAS_RE.match(m) for m in a["measurements"]), "attested measurements")
            need(cls in ("E2", "E3"), "attested route class")
        else:
            raise Refuse("unknown adjudicator route")

    def validate_procedure(self, p):
        need(keys_exactly(p, ("schema", "name", "version", "maintainer", "inputs", "steps", "outcome_step",
                              "timing", "challenge", "consequences", "limits", "supersedes", "sig")),
             "closed schema")
        need(isinstance(p["name"], str) and NAME_RE.match(p["name"]), "name")
        need(is_int(p["version"], 1), "version")
        need(isinstance(p["maintainer"], str) and KEYID_RE.match(p["maintainer"]), "maintainer")
        names = []
        inputs = {}
        need(isinstance(p["inputs"], list), "inputs")
        for i in p["inputs"]:
            need(keys_exactly(i, ("name", "kind", "schema", "private", "provenance")), "input shape")
            need(isinstance(i["name"], str) and NAME_RE.match(i["name"]), "input name")
            need(i["kind"] in ("record", "case", "ref"), "input kind")
            need(isinstance(i["private"], bool), "input private")
            if i["kind"] == "case":
                need(not i["private"], "private case input")
                need(is_id(i["schema"]), "case input schema is a procedure id")
            elif i["kind"] == "record":
                need(isinstance(i["schema"], str) and SCHEMA_ID_RE.match(i["schema"]), "record input schema")
            else:
                need(isinstance(i["schema"], str), "ref input schema")
            names.append(i["name"])
            inputs[i["name"]] = i
        steps = p["steps"]
        need(isinstance(steps, list) and 1 <= len(steps) <= 64, "1 to 64 steps")
        seen_steps = {}
        for s in steps:
            need(keys_exactly(s, ("id", "class", "program", "hardening", "inputs", "output", "private_output",
                                  "public_layout", "adjudicator")), "step shape")
            need(isinstance(s["id"], str) and NAME_RE.match(s["id"]), "step id")
            need(s["class"] in CLASSES, "step class")
            self._program(s["class"], s["program"])
            h = s["hardening"]
            need(isinstance(h, list) and all(x in HARDENING for x in h) and h == sorted(set(h)), "hardening")
            need(isinstance(s["inputs"], list) and len(set(map(str, s["inputs"]))) == len(s["inputs"]),
                 "step inputs distinct")
            for n in s["inputs"]:
                need(isinstance(n, str) and (n in inputs or n in seen_steps), "step input refers to an unknown name")
            need(isinstance(s["output"], str) and SCHEMA_ID_RE.match(s["output"]), "step output schema")
            need(isinstance(s["private_output"], bool), "private_output")
            if s["class"] == "E1" and s["program"]["system"] == "groth16-bn254":
                lay = s["public_layout"]
                need(isinstance(lay, list) and lay, "E1 public_layout")
                for e in lay:
                    if isinstance(e, dict) and set(e) in ({"commitment"}, {"commitment", "scheme"}):
                        need(e["commitment"] in inputs, "layout commitment names an unknown input")
                        if "scheme" in e:
                            need(isinstance(e["scheme"], str), "layout scheme")
                    elif keys_exactly(e, ("field", "pointer")):
                        f = e["field"]
                        need(isinstance(e["pointer"], str), "layout pointer")
                        if f in inputs:
                            need(not inputs[f]["private"], "layout field in a private input")
                        else:
                            need(f in seen_steps and not seen_steps[f]["private_output"],
                                 "layout field is not a public input or earlier public output")
                    elif keys_exactly(e, ("output",)):
                        need(isinstance(e["output"], str), "layout output pointer")
                        need(not s["private_output"], "layout reads a private own output")
                    else:
                        raise Refuse("bad layout entry")
            else:
                need(s["public_layout"] is None, "public_layout only for Groth16 E1 steps")
            self._adjudicator(s, s["adjudicator"])
            if s["class"] == "E2":
                need(s["adjudicator"] is not None, "every E2 step needs an adjudicator")
            if s["class"] == "E2" and s["program"]["reexecutors"] is None:
                for n in s["inputs"]:
                    priv = inputs[n]["private"] if n in inputs else seen_steps[n]["private_output"]
                    need(not priv, "E2 step with private inputs must name reexecutors")
            names.append(s["id"])
            seen_steps[s["id"]] = s
        need(len(set(names)) == len(names), "names are not unique")
        # provenance after steps are known
        for i in p["inputs"]:
            pv = i["provenance"]
            if i["kind"] != "record":
                need(pv is None, "provenance only for record inputs")
            elif i["private"]:
                if pv is not None:
                    need(keys_exactly(pv, ("policy", "checked_by")) and is_id(pv["policy"]),
                         "private provenance shape")
                    cb = seen_steps.get(pv["checked_by"])
                    need(cb is not None and cb["class"] in ("E1", "E3"), "checked_by names an E1 or E3 step")
            else:
                need(pv is None or is_id(pv), "provenance is a policy digest or null")
        need(p["outcome_step"] in seen_steps, "outcome_step exists")
        t = p["timing"]
        need(keys_exactly(t, ("step_seconds", "window_seconds", "adjudication_seconds", "max_rounds",
                              "max_challenges")), "timing shape")
        any_adj = any(s["adjudicator"] is not None for s in steps)
        need(is_int(t["step_seconds"], 1), "step_seconds >= 1")
        need(is_int(t["window_seconds"], 0), "window_seconds >= 0")
        need(is_int(t["adjudication_seconds"], 0), "adjudication_seconds")
        if any_adj:
            need(t["window_seconds"] > 0, "window_seconds > 0 with an adjudicator")
            need(t["adjudication_seconds"] >= 1, "adjudication_seconds >= 1 with an adjudicator")
        need(is_int(t["max_rounds"], 1, 8), "max_rounds 1..8")
        need(is_int(t["max_challenges"], 1, 16), "max_challenges 1..16")
        c = p["challenge"]
        need(keys_exactly(c, ("bond", "on_silence")), "challenge shape")
        need(c["on_silence"] in ("reject", "uphold"), "on_silence")
        if c["bond"] is None:
            need(all(s["adjudicator"] is None or s["adjudicator"]["route"] in ("committee", "e1") for s in steps),
                 "null bond needs committee or e1 adjudicators")
        else:
            need(isinstance(c["bond"], str) and AMOUNT_RE.match(c["bond"]), "bond amount")
        need(isinstance(p["consequences"], list), "consequences")
        sockets = set()
        for q in p["consequences"]:
            need(keys_exactly(q, ("socket", "payload_step", "schema", "lifetime_seconds")), "consequence shape")
            need(isinstance(q["socket"], str) and NAME_RE.match(q["socket"]) and q["socket"] not in sockets,
                 "socket name")
            sockets.add(q["socket"])
            need(q["payload_step"] in seen_steps, "payload_step exists")
            need(isinstance(q["schema"], str) and SCHEMA_ID_RE.match(q["schema"]), "socket schema")
            need(is_int(q["lifetime_seconds"], 0), "lifetime_seconds")
        lim = p["limits"]
        need(keys_exactly(lim, ("max_input_bytes", "max_fuel", "e3_max_age_seconds")), "limits shape")
        need(all(is_int(lim[k], 0) for k in lim), "limits are integers")
        sup = p["supersedes"]
        if sup is not None:
            old = self.procedures.get(sup)
            need(old is not None, "superseded procedure is not registered")
            need(old["name"] == p["name"] and old["maintainer"] == p["maintainer"],
                 "supersession needs the same name and maintainer")
            need(p["version"] > old["version"], "a superseding version must be higher")

    def _on_procedure(self, rec, T):
        self.validate_procedure(rec)
        rid = record_id(rec)
        need(rid not in self.procedures, "procedure already registered")
        self.check_sig(rec, rid, rec["maintainer"])
        self.procedures[rid] = rec

    def _on_case(self, rec, T):
        need(keys_exactly(rec, ("schema", "procedure", "deployment", "inputs", "nonce", "sig_set")), "closed schema")
        proc = self.procedures.get(rec["procedure"])
        need(proc is not None, "procedure not registered")
        need(rec["deployment"] == self.deployment, "deployment is not this binding's")
        need(isinstance(rec["nonce"], str) and HEX64_RE.match(rec["nonce"]), "nonce")
        ins = rec["inputs"]
        need(isinstance(ins, list) and len(ins) == len(proc["inputs"]), "one input per procedure input")
        for pi, ci in zip(proc["inputs"], ins):
            need(keys_exactly(ci, ("name", "commitment", "value", "provenance")), "case input shape")
            need(ci["name"] == pi["name"], "inputs not in the procedure's order")
            need(is_id(ci["commitment"]), "commitment is not an id")
            if pi["private"]:
                need(ci["value"] is None, "private input with a value")
                need(ci["provenance"] is None, "private input provenance is checked by its step")
                continue
            v = ci["value"]
            if pi["kind"] == "record":
                need(isinstance(v, dict) and v.get("schema") == pi["schema"], "record input schema")
            elif pi["kind"] == "case":
                need(keys_exactly(v, ("schema", "deployment", "case", "round", "outcome", "status", "final_at")),
                     "case input is not a finality record")
                prior = self.cases.get(v["case"])
                need(prior is not None and prior.proc_id == pi["schema"], "case input names another procedure")
                need(prior.finality() == v and prior.state == "final", "case input is not final on this deployment")
            else:
                need(keys_exactly(v, ("digest", "size", "locators")) and isinstance(v["digest"], str)
                     and HEX64_RE.match(v["digest"]) and is_int(v["size"], 0) and isinstance(v["locators"], list)
                     and all(isinstance(x, str) for x in v["locators"]), "ref input value")
            need(ci["commitment"] == digest("rito", 1, "input", v), "commitment does not match the value")
            if pi["provenance"] is None:
                need(ci["provenance"] is None, "provenance without a policy")
            else:
                raise Refuse("provenance policies are not evaluated by this checker (no vector uses them)")
        cid = record_id(rec)
        need(cid not in self.cases, "duplicate case")
        self.check_sig_set(rec, cid)
        self.cases[cid] = Case(self, cid, rec, rec["procedure"], proc, T, self.index)

    def inputs_root(self, case, step):
        ids = []
        for n in step["inputs"]:
            if n in case.inputs:
                ids.append(case.inputs[n]["commitment"])
            else:
                ids.append(case.results[n].output)
        if not ids:
            return digest("rito", 1, "no-inputs", {})
        return MERKLE.counted_root(ids)

    def resolve_committee(self, case, spec, purpose):
        if "keys" in spec:
            return list(spec["keys"]), spec["threshold"], None
        com = self.committees.get((case.id, purpose))
        need(com is not None, f"no committee drawn for {purpose}")
        need(com.rec["set"] == spec["set"], "drawn committee is from another set")
        return list(com.members), spec["threshold"], com

    def _on_step_result(self, rec, T):
        need(keys_exactly(rec, ("schema", "statement", "output", "status", "evidence", "trace_root", "executor",
                                "sig")), "closed schema")
        st = rec["statement"]
        need(keys_exactly(st, ("deployment", "procedure", "case", "round", "step", "inputs_root", "output")),
             "statement shape")
        case = self.cases.get(st["case"])
        need(case is not None, "unknown case")
        need(st["deployment"] == self.dep_id, "statement names another deployment")
        need(st["procedure"] == case.proc_id, "statement names another procedure")
        need(case.state == "open", f"case is {case.state}, not in a step period")
        need(st["round"] == case.round, "statement names another round")
        k = case.step_index.get(st["step"])
        need(k is not None, "unknown step")
        step = case.steps[k]
        need(st["step"] not in case.results, "a result for this step and round was already accepted")
        need(all(s["id"] in case.results for s in case.steps[:k]), "earlier steps have no accepted result")
        need(st["inputs_root"] == self.inputs_root(case, step), "inputs_root mismatch")
        need(is_id(st["output"]), "statement output is not an id")
        status = status_of(st["output"])
        need(rec["status"] == status, "status does not follow the output (sec. 6.4)")
        out = rec["output"]
        if status == "failed":
            need(out == FAILURE_OBJECTS[st["output"]], "a failed result must publish its failure object")
        elif step["private_output"]:
            need(out is None, "private output published")
        else:
            need(out is not None and output_digest(out) == st["output"], "output does not hash to statement.output")
        need(rec["trace_root"] is None or is_id(rec["trace_root"]), "trace_root")
        need(isinstance(rec["executor"], str) and KEYID_RE.match(rec["executor"]), "executor")
        if step["class"] == "E2" and step["program"]["executors"] is not None:
            need(rec["executor"] in step["program"]["executors"]["keys"], "executor is not listed for this step")
        rid = record_id(rec)
        self.check_sig(rec, rid, rec["executor"])
        sid = digest("rito", 1, "step-statement", st)
        cls = step["class"]
        prog = step["program"]
        ev = rec["evidence"]
        voters = None
        if cls == "E0":
            raise Refuse("E0 needs a chain client: unconfirmed, never accepted")
        elif cls == "E1":
            self.check_e1(case, step, prog, ev, sid, out)
        elif cls == "E2":
            need(keys_exactly(ev, ("fuel_used",)) and is_int(ev["fuel_used"], 0), "E2 evidence is not {fuel_used}")
        elif cls == "E3":
            self.attested_entries(ev, prog["attestation"], prog["measurements"], sid, T,
                                  case.proc["limits"]["e3_max_age_seconds"])
        elif cls == "E4":
            members, thr, com = self.resolve_committee(case, prog["committee"],
                                                      f"step:{step['id']}:{case.round}")
            tally, voters = self.vote_tally(ev, members, sid)
            need(tally.get(st["output"], 0) >= thr, "decision lacks threshold votes from committee members")
        public = status == "failed" or not step["private_output"]
        case.add_result(Res(step["id"], rid, st["output"], out if public else None, status, T, "result"))
        if cls == "E2":
            self.reexecute(case, step, rec)

    def check_risc0(self, ev, image_hex, journal):
        """sec. 5.2.1: evidence {seal}; rebuild the claim from image id and journal."""
        need(keys_exactly(ev, ("seal",)), "evidence is not {seal}")
        seal = b64decode_canonical(ev["seal"])
        need(seal is not None, "seal is not canonical base64")
        ok, why = risc0.verify(seal, bytes.fromhex(image_hex), journal)
        self.zk.append({"image": image_hex, "journal": journal.decode("utf-8"), "ok": ok})
        need(ok, f"RISC Zero receipt: {why}")

    def check_e1(self, case, step, prog, ev, sid, out):
        if prog["system"] == "risc0":
            self.check_risc0(ev, prog["key"], canonical({"statement": sid}))
            return
        need(prog["system"] == "groth16-bn254", f"{prog['system']} is specified but not implemented")
        need(keys_exactly(ev, ("proof", "verifying_key")), "E1 evidence shape")
        vkb = b64decode_canonical(ev["verifying_key"])
        pb = b64decode_canonical(ev["proof"])
        need(vkb is not None and pb is not None, "E1 evidence is not canonical base64")
        need(hashlib.sha256(vkb).hexdigest() == prog["key"], "verifying key does not hash to key")
        try:
            vk = bn254.parse_vk(vkb)
            proof = bn254.parse_proof(pb)
        except bn254.BadEncoding as e:
            raise Refuse(f"E1 encoding: {e}")
        need(not any(bn254.is_inf(g) for g in vk.gamma_abc[1:]), "verifying key input point at infinity")

        def two(idstr):
            raw = bytes.fromhex(idstr[len("sha256:"):])
            return [int.from_bytes(raw[:16], "big"), int.from_bytes(raw[16:], "big")]

        def scalar(v):
            if is_int(v):
                need(v >= 0, "negative public value")
                return v
            need(isinstance(v, str) and AMOUNT_RE.match(v), "public value is not an integer or amount")
            return int(v)

        pub = two(sid)
        for e in step["public_layout"]:
            if "commitment" in e:
                need("scheme" not in e, "commitment schemes other than SHA-256 digests are not implemented")
                pub += two(case.inputs[e["commitment"]]["commitment"])
            elif "field" in e:
                f = e["field"]
                if f in case.inputs:
                    doc = case.inputs[f]["value"]
                else:
                    r = case.results.get(f)
                    need(r is not None and r.value is not None, "layout field has no public value")
                    doc = r.value
                pub.append(scalar(json_pointer(doc, e["pointer"])))
            else:
                need(out is not None, "layout reads a private output")
                pub.append(scalar(json_pointer(out, e["output"])))
        need(all(x < bn254.R for x in pub), "public input not below the scalar field modulus")
        need(len(pub) + 1 == len(vk.gamma_abc), "public input count does not match the verifying key")
        need(bn254.verify(vk, proof, pub), "Groth16 proof does not verify")

    def reexecute(self, case, step, rec):
        """Informative only (sec. 12): re-run an accepted E2 result when the artifact is available."""
        mod = self.artifacts.get(step["program"]["artifact"])
        if mod is None:
            return
        val = self.step_input_value(case, step)
        if val is None:
            return
        out, fuel = wasmdet.run_abi(mod, canonical(val), case.proc["limits"]["max_fuel"], canonical_or_none)
        claimed = rec["output"]
        agree = out == claimed and fuel == rec["evidence"]["fuel_used"]
        self.info.append({"case": case.id, "step": step["id"], "round": case.round,
                          "reexecuted_output": out, "reexecuted_fuel": fuel,
                          "claimed_output": claimed, "claimed_fuel": rec["evidence"]["fuel_used"],
                          "agrees": agree})

    def step_input_value(self, case, step):
        vals = {}
        for n in step["inputs"]:
            if n in case.inputs:
                v = case.inputs[n]["value"]
            else:
                r = case.results.get(n)
                v = r.value if r else None
            if v is None:
                return None
            vals[n] = v
        return {"inputs": vals}

    def _on_challenge(self, rec, T):
        need(keys_exactly(rec, ("schema", "case", "round", "step", "accepted_result", "claimed_output", "evidence",
                                "challenger", "sig")), "closed schema")
        case = self.cases.get(rec["case"])
        need(case is not None, "unknown case")
        need(rec["round"] == case.round, "challenge names another round")
        need(case.state == "windowed", f"case is {case.state}: no open window without a pending challenge")
        k = case.step_index.get(rec["step"])
        need(k is not None, "unknown step")
        step = case.steps[k]
        need(step["adjudicator"] is not None, "step has no adjudicator")
        res = case.results[step["id"]]
        need(rec["accepted_result"] == res.rid, "accepted_result is not the step's accepted result")
        need(is_id(rec["claimed_output"]) and rec["claimed_output"] != res.output,
             "claimed_output does not differ from the accepted output")
        need(case.admitted < case.max_chal, "max_challenges reached in this round")
        ev = rec["evidence"]
        need(isinstance(ev, dict), "evidence is not an object")
        if not step["private_output"] or rec["claimed_output"] in FAILURE_OBJECTS:
            need("output" in ev and output_digest(ev["output"]) == rec["claimed_output"],
                 "evidence lacks the value that hashes to claimed_output")
        need(isinstance(rec["challenger"], str) and KEYID_RE.match(rec["challenger"]), "challenger")
        cid = record_id(rec)
        self.check_sig(rec, cid, rec["challenger"])
        ch = Challenge()
        ch.cid, ch.filed, ch.step, ch.claimed, ch.record, ch.round = cid, T, step["id"], rec["claimed_output"], rec, case.round
        case.admit(ch)

    def _on_adjudication(self, rec, T):
        need(keys_exactly(rec, ("schema", "challenge", "decision", "correct_output", "output", "evidence", "sig")),
             "closed schema")
        case = None
        for c in self.cases.values():
            if c.pending is not None and c.pending.cid == rec["challenge"]:
                case = c
        need(case is not None, "no pending challenge with this id")
        ch = case.pending
        need(T < ch.filed + case.adj_s, "adjudication after adjudication_seconds")
        rid = record_id(rec)
        self.check_sig(rec, rid)
        need(rec["decision"] in ("upheld", "rejected"), "decision")
        need(is_id(rec["correct_output"]), "correct_output")
        step = case.steps[case.step_index[ch.step]]
        accepted = case.results[ch.step].output
        correct = rec["correct_output"]
        need((rec["decision"] == "upheld") == (correct != accepted),
             "decision must be upheld exactly when correct_output differs from the accepted output")
        if rec["decision"] == "upheld":
            if not step["private_output"] or correct in FAILURE_OBJECTS:
                need(rec["output"] is not None and output_digest(rec["output"]) == correct,
                     "upheld output does not hash to correct_output")
            else:
                need(rec["output"] is None, "private output published")
        else:
            need(rec["output"] is None or output_digest(rec["output"]) == correct, "rejected output")
        adj = step["adjudicator"]
        ev = rec["evidence"]
        stmt = digest("rito", 1, "adjudication-statement",
                      {"deployment": self.dep_id, "case": case.id, "round": ch.round, "step": ch.step,
                       "challenge": ch.cid, "accepted_output": accepted})
        if adj["route"] == "committee":
            members, thr, com = self.resolve_committee(case, adj["committee"], f"challenge:{ch.cid}")
            tally, voters = self.vote_tally(ev, members, stmt)
            need(tally.get(correct, 0) >= thr, "correct_output lacks threshold votes")
        elif adj["route"] == "attested":
            signed = digest("rito", 1, "vote", {"statement": stmt, "decision": correct})
            self.attested_entries(ev, adj["attestation"], adj["measurements"], signed, T,
                                  case.proc["limits"]["e3_max_age_seconds"])
        else:
            # sec. 8.2 e1 route: the runner's journal binds artifact, fuel budget and the
            # challenged round's statement with correct_output as its output.
            need(adj["system"] == "risc0", f"{adj['system']} is specified but not implemented")
            statement = {"deployment": self.dep_id, "procedure": case.proc_id, "case": case.id,
                         "round": ch.round, "step": ch.step, "inputs_root": self.inputs_root(case, step),
                         "output": correct}
            journal = canonical({"artifact": step["program"]["artifact"],
                                 "max_fuel": case.proc["limits"]["max_fuel"],
                                 "statement": digest("rito", 1, "step-statement", statement)})
            self.check_risc0(ev, adj["key"], journal)
        if rec["decision"] == "upheld":
            case.uphold(T, rec["correct_output"], rec["output"], rid)
        else:
            case.reject(T)

    def _on_consume(self, rec, T):
        need(keys_exactly(rec, ("schema", "case", "socket", "consumer", "sig")), "closed schema")
        case = self.cases.get(rec["case"])
        need(case is not None, "unknown case")
        need(isinstance(rec["consumer"], str) and KEYID_RE.match(rec["consumer"]), "consumer")
        self.check_sig(rec, record_id(rec), rec["consumer"])
        need(case.state == "final", f"case is {case.state}, not final ok")
        cons = case.consequences()
        need(rec["socket"] in cons, "socket not declared or no consequence")
        use = digest("rito", 1, "consequence-use",
                     {"deployment": self.dep_id, "case": case.id, "socket": rec["socket"]})
        need(use not in self.uses, "consequence already used")
        need(T < parse_timestamp(cons[rec["socket"]]["expires_at"]), "consequence expired")
        self.uses.add(use)
        case.consumed.append(rec["socket"])

    def _on_role(self, rec, T):
        need(keys_exactly(rec, ("schema", "name", "procedure", "validity_seconds", "sig")), "closed schema")
        need(isinstance(rec["name"], str) and NAME_RE.match(rec["name"]), "name")
        need(rec["procedure"] in self.procedures, "role procedure not registered")
        need(self.outcome_schema(rec["procedure"]) == "rito.role-outcome/1",
             "the procedure's outcome step does not output rito.role-outcome/1")
        need(is_int(rec["validity_seconds"], 0), "validity_seconds")
        rid = record_id(rec)
        need(rid not in self.roles, "role already registered")
        self.check_sig(rec, rid)
        self.roles[rid] = rec

    def outcome_schema(self, proc_id):
        p = self.procedures[proc_id]
        return next(s["output"] for s in p["steps"] if s["id"] == p["outcome_step"])

    def outcome_value(self, case):
        r = case.results.get(case.proc["outcome_step"])
        return r.value if r else None

    def role_query(self, role_id, subject, t):
        role = self.roles.get(role_id)
        if role is None:
            return "unknown"
        cands = []
        for c in self.cases.values():
            if c.proc_id != role["procedure"] or c.state != "final" or c.final_at > t:
                continue
            if t >= c.final_at + role["validity_seconds"]:
                continue
            v = self.outcome_value(c)
            if not (isinstance(v, dict) and v.get("subject") == subject and isinstance(v.get("holds"), bool)):
                continue
            cands.append((c.final_at, v["holds"]))
        if not cands:
            return "unknown"
        latest = max(f for f, _ in cands)
        answers = {h for f, h in cands if f == latest}
        if len(answers) != 1:
            return "unknown"
        return "true" if answers.pop() else "false"

    def _on_vset(self, rec, T):
        need(keys_exactly(rec, ("schema", "name", "admission", "removal", "recheck_seconds", "caps", "diversity",
                                "sig")), "closed schema")
        need(isinstance(rec["name"], str) and NAME_RE.match(rec["name"]), "name")
        need(rec["admission"] in self.procedures and rec["removal"] in self.procedures,
             "admission or removal procedure not registered")
        need(self.outcome_schema(rec["admission"]) == "rito.admission/1", "admission outcome schema")
        need(self.outcome_schema(rec["removal"]) == "rito.removal/1", "removal outcome schema")
        need(is_int(rec["recheck_seconds"], 1), "recheck_seconds")
        c = rec["caps"]
        need(keys_exactly(c, ("max_share_per_group_bp", "min_groups")) and is_int(c["max_share_per_group_bp"], 1, 10000)
             and is_int(c["min_groups"], 0), "caps")
        d = rec["diversity"]
        need(keys_exactly(d, ("min_vendors", "min_sites")) and is_int(d["min_vendors"], 0)
             and is_int(d["min_sites"], 0), "diversity")
        rid = record_id(rec)
        need(rid not in self.vsets, "vset already registered")
        self.check_sig(rec, rid)
        self.vsets[rid] = rec

    @staticmethod
    def admission_value(v, set_id):
        return (keys_exactly(v, ("set", "operator", "group", "vendor", "site", "stake", "admit"))
                and v["set"] == set_id and isinstance(v["operator"], str) and KEYID_RE.match(v["operator"])
                and all(isinstance(v[k], str) and PRINTABLE_RE.match(v[k]) for k in ("group", "vendor", "site"))
                and (v["stake"] is None or (isinstance(v["stake"], str) and AMOUNT_RE.match(v["stake"])))
                and isinstance(v["admit"], bool))

    def active_members(self, set_id, t):
        """sec. 11.2: per operator, the admission outcome with the latest final_at at or
        before t decides (ties: the case opened later); admit false ends a
        membership; recheck lapses it; a later removal at or before t ends it."""
        vs = self.vsets[set_id]
        latest = {}
        for c in self.cases.values():
            if c.proc_id != vs["admission"] or c.state != "final" or c.final_at > t:
                continue
            v = self.outcome_value(c)
            if not self.admission_value(v, set_id):
                continue
            key = (c.final_at, c.opened, c.index)
            if v["operator"] not in latest or key > latest[v["operator"]][0]:
                latest[v["operator"]] = (key, v)
        out = {}
        for op, (key, v) in latest.items():
            fa = key[0]
            if not v["admit"] or t >= fa + vs["recheck_seconds"]:
                continue
            removed = False
            for c in self.cases.values():
                if c.proc_id != vs["removal"] or c.state != "final" or not (fa < c.final_at <= t):
                    continue
                if self.outcome_value(c) == {"set": set_id, "operator": op, "remove": True}:
                    removed = True
            if not removed:
                out[op] = v
        return out

    def _on_failure(self, rec, T):
        need(keys_exactly(rec, ("schema", "set", "operator", "case", "kind", "evidence", "sig")), "closed schema")
        need(rec["set"] in self.vsets, "unknown set")
        self.check_sig(rec, record_id(rec))
        self.failures.append(rec)

    def draw(self, case, purpose, set_id, n, beacon):
        vs = self.vsets[set_id]
        elig = self.active_members(set_id, case.opened)
        seed = sha256(b"rito/v1/committee\x00" + case.id.encode("ascii") + purpose.encode("ascii") + beacon)
        order = sorted(elig, key=lambda op: sha256(seed + op.encode("ascii")))
        cap = max(1, n * vs["caps"]["max_share_per_group_bp"] // 10000)
        sel, groups = [], {}
        for op in order:
            g = elig[op]["group"]
            if groups.get(g, 0) + 1 > cap:
                continue
            sel.append(op)
            groups[g] = groups.get(g, 0) + 1
            if len(sel) == n:
                break
        ok = (len(sel) == n and len(groups) >= vs["caps"]["min_groups"]
              and len({elig[o]["vendor"] for o in sel}) >= vs["diversity"]["min_vendors"]
              and len({elig[o]["site"] for o in sel}) >= vs["diversity"]["min_sites"])
        return ok, sel, order, elig, cap

    def _on_committee(self, rec, T):
        need(keys_exactly(rec, ("schema", "case", "purpose", "set", "members", "beacon_round", "beacon",
                                "drawn_at")), "closed schema")
        case = self.cases.get(rec["case"])
        need(case is not None, "unknown case")
        need(case.index < self.index, "a draw must be in a later entry than its case")
        need(rec["drawn_at"] == format_timestamp(T), "drawn_at is not the ledger time")
        need(case.state not in ("final", "final-failed", "expired"), "case is closed")
        need(rec["set"] in self.vsets, "unknown set")
        need(is_int(rec["beacon_round"], 0), "beacon_round")
        need(isinstance(rec["beacon"], str) and HEX64_RE.match(rec["beacon"]), "beacon is not 64 hex")
        purpose = rec["purpose"]
        need(isinstance(purpose, str), "purpose")
        spec = None
        m = re.fullmatch(r"step:([a-z][a-z0-9-]{0,63}):([1-9][0-9]*)", purpose)
        if m:
            k = case.step_index.get(m.group(1))
            need(k is not None, "purpose names an unknown step")
            step = case.steps[k]
            need(step["class"] == "E4" and "set" in step["program"]["committee"], "step needs no drawn committee")
            need(int(m.group(2)) == case.round, "purpose names another round")
            spec = step["program"]["committee"]
        else:
            m = re.fullmatch(r"challenge:(sha256:[0-9a-f]{64})", purpose)
            need(m is not None, "bad purpose")
            ch = case.challenges.get(m.group(1))
            need(ch is not None, "purpose names an unknown challenge")
            adj = case.steps[case.step_index[ch.step]]["adjudicator"]
            need(adj["route"] == "committee" and "set" in adj["committee"], "challenge needs no drawn committee")
            spec = adj["committee"]
        need(spec["set"] == rec["set"], "committee drawn from another set")
        need((case.id, purpose) not in self.committees, "already drawn")
        ok, sel, order, elig, cap = self.draw(case, purpose, rec["set"], spec["size"], bytes.fromhex(rec["beacon"]))
        need(ok, "draw fails the caps or diversity check")
        need(rec["members"] == sel, "members differ from the recomputed draw")
        cid = digest("rito", 1, "committee", rec)
        com = Committee(cid, rec, sel, order, elig, cap)
        self.committees[(case.id, purpose)] = com
        self.committee_ids[cid] = com

    def _on_recusal(self, rec, T):
        need(keys_exactly(rec, ("schema", "committee", "member", "reason", "sig")), "closed schema")
        com = self.committee_ids.get(rec["committee"])
        need(com is not None, "unknown committee")
        need(isinstance(rec["reason"], str), "reason")
        m = rec["member"]
        need(m in com.members, "not a current member")
        case = self.cases[com.rec["case"]]
        need(case.state not in ("final", "final-failed", "expired"), "case is closed")
        purpose = com.rec["purpose"]
        if purpose.startswith("step:"):
            _, sid, rnd = purpose.split(":")
            need(int(rnd) == case.round and sid not in case.results, "the step is already decided")
        else:
            cid = purpose[len("challenge:"):]
            need(case.pending is not None and case.pending.cid == cid, "the challenge is already decided")
        self.check_sig(rec, record_id(rec), m)
        remaining = [o for o in com.members if o != m]
        groups = {}
        for o in remaining:
            g = com.eligible[o]["group"]
            groups[g] = groups.get(g, 0) + 1
        repl = None
        for o in com.order:
            if o in com.members or o in com.recused:
                continue
            if groups.get(com.eligible[o]["group"], 0) < com.cap:
                repl = o
                break
        need(repl is not None, "no replacement keeps the caps")
        com.members[com.members.index(m)] = repl
        com.recused.append(m)

    def _on_sample(self, rec, T):
        need(keys_exactly(rec, ("schema", "candidates", "candidates_root", "purpose", "beacon_round", "beacon",
                                "selected", "size")), "closed schema")
        cands = rec["candidates"]
        need(isinstance(cands, list) and cands and all(isinstance(c, str) for c in cands)
             and len(set(cands)) == len(cands), "candidates")
        ids = [digest("rito", 1, "candidate", c) for c in cands]
        root = MERKLE.counted_root(ids)
        need(rec["candidates_root"] == root, "candidates_root mismatch")
        need(isinstance(rec["purpose"], str), "purpose")
        need(is_int(rec["beacon_round"], 0), "beacon_round")
        need(isinstance(rec["beacon"], str) and HEX64_RE.match(rec["beacon"]), "beacon")
        need(is_int(rec["size"], 1, len(cands)), "size")
        seed = sha256(b"rito/v1/sample\x00" + root.encode("ascii") + rec["purpose"].encode("ascii")
                      + bytes.fromhex(rec["beacon"]))
        order = sorted(cands, key=lambda c: sha256(seed + c.encode("ascii")))
        need(rec["selected"] == order[:rec["size"]], "selection differs from the recomputed sample")
        sid = digest("rito", 1, "sample", rec)
        need(sid not in self.samples, "sample already recorded")
        self.samples[sid] = rec
