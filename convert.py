#!/usr/bin/env python3
"""Convert the SHRINCS vectors.json into per-API vector files laid out like the
BIP-445 (FROST) test vectors.

Usage:
    python3 -I convert.py path/to/vectors.json [output_dir]

output_dir defaults to the `vectors` directory next to this script. The script
writes keygen_vectors.json, leaf_select_vectors.json, sign_verify_vectors.json,
primitives_vectors.json and test_vectors_summary.md there, and the cases of the
large keys (meta.large_keys: BXMSS depth 16 and 20, whose key generation and
signing take minutes) to output_dir/large/keygen_vectors.json and
output_dir/large/sign_verify_vectors.json. Only the Python standard library is
used, and the output is deterministic: running it twice on the same input gives
byte-identical files.

No test case is added, removed or changed. Every case of the input is checked
against the rules this layout relies on (for example that each valid
signature has exactly one matching positive verification case), and the
script stops with an error if any rule does not hold. roundtrip.py rebuilds
the input cases from the output files and compares them one by one.
"""

import hashlib
import json
import os
import re
import sys

# --------------------------------------------------------------------------
# Constants of the input generator (stored in vectors.json "meta.derivation")
# --------------------------------------------------------------------------

DERIVATION_PREFIX = b"SHRINCS-indep-vectors/v1/"

# Named messages and contexts of the input, in pool order (version 1 names first).
NAMED_MSGS = ["empty", "abc", "m32", "m1000", "m1"]
NAMED_CTXS = ["empty", "btc", "c255", "c1", "other"]
MSG_LABELS = ["msg/m32", "msg/m1000", "msg/m1"]
CTX_LABELS = ["ctx/c255", "ctx/c256", "ctx/c1"]

# Number of cases per section of the input (version 1 counts in comments).
EXPECTED_COUNTS = {"keygen": 29, "leaf_select": 51, "primitives": 10, "sign": 130, "verify": 553}
# version 1: keygen 19, leaf_select 22, primitives 10, sign 60, verify 87
# version 2: keygen 27, leaf_select 42, primitives 10, sign 118, verify 492
# version 3: keygen 29, leaf_select 51, primitives 10, sign 124, verify 529
# version 3.3: keygen 29, leaf_select 51, primitives 10, sign 130, verify 536

V2_FAIL_PREFIX = "verify-bad-v2-"
V3_FAIL_PREFIX = "verify-bad-v3-"
FAIL_PREFIXES = (V2_FAIL_PREFIX, V3_FAIL_PREFIX)
# valid signatures made by changing a valid signature of the same group (version 3.3)
V33_PASS_PREFIX = "verify-ok-v3.3-"
# signatures on public keys whose roots were chosen, in a group of their own (version 3.4)
V34_PREFIXES = ("verify-ok-v3.4-", "verify-bad-v3.4-")
CHOSEN_GROUP = "chosen-roots"

SHAPE_NAMES = {0: "UXMSS", 1: "BXMSS"}
FXMSS_HEIGHT = 255
BXMSS_MAX_DEPTH = 32
FXMSS_INDEX_BITS = 32

# Hex-valued fields of the input, by section. Everything else is kept as is.
HEX_PRIMITIVE_FIELDS = {"M", "R", "adrs", "digest", "input", "message", "opt_rand",
                        "pk_seed", "sf_root", "sk_prf", "sk_seed", "sl_root"}

# Field order of each primitive (the argument order of the function).
PRIMITIVE_ARGS = {
    "wots_tw_message_to_indexes": ["message"],
    "F": ["pk_seed", "adrs", "input"],
    "PRF": ["pk_seed", "sk_seed", "adrs"],
    "H_grind": ["pk_seed", "adrs", "digest", "counter"],
    "PRF_msg_sf": ["sk_prf", "pk_seed", "leaf_height", "leaf_index", "M"],
    "PRF_msg_sl": ["sk_prf", "opt_rand", "M"],
    "H_msg_sf": ["R", "pk_seed", "sf_root", "leaf_height", "leaf_index", "M"],
    "H_msg_sl": ["R", "pk_seed", "sl_root", "M"],
}


class ConversionError(Exception):
    pass


def require(cond, msg):
    if not cond:
        raise ConversionError(msg)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def bytes_n(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(DERIVATION_PREFIX + label.encode() + bytes([i])).digest()
        i += 1
    return out[:n]


def up(h):
    """Hex string as stored in the output files (uppercase, as in BIP-445)."""
    require(isinstance(h, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", h) is not None,
            "input hex must be lowercase and of even length: %r" % (h[:40],))
    return h.upper()


def up_or_none(h):
    return None if h is None else up(h)


def describe_structure(sf_hex):
    shape, depth = bytes.fromhex(sf_hex)
    if shape in SHAPE_NAMES:
        return "%s depth %d" % (SHAPE_NAMES[shape], depth)
    return "shape %d, depth %d" % (shape, depth)


def structure_problem(sf_hex):
    """Why a structure is invalid, or None if it is valid (spec shrincs_keygen)."""
    shape, depth = bytes.fromhex(sf_hex)
    if shape not in SHAPE_NAMES:
        return "unknown shape %d" % shape
    if depth == 0:
        return "%s depth 0" % SHAPE_NAMES[shape]
    if shape == 1 and depth > BXMSS_MAX_DEPTH:
        return "BXMSS depth %d > BXMSS_MAX_DEPTH" % depth
    return None


def leaf_count(sf_hex):
    shape, depth = bytes.fromhex(sf_hex)
    return depth + 1 if shape == 0 else 2 ** depth


def index_width(leaf_depth):
    return (min(leaf_depth, FXMSS_INDEX_BITS) + 7) // 8


def short_len(n, what):
    return "empty %s" % what if n == 0 else "%d-byte %s" % (n, what)


def adrs_text(adrs_hex):
    a = bytes.fromhex(adrs_hex)
    return "ADRS height %d, index %d, type %d" % (a[0], int.from_bytes(a[1:9], "big"), a[9])


def bit_diff(a, b):
    """(byte, bit) of the single differing bit between equal-length a and b, else None."""
    if len(a) != len(b):
        return None
    diffs = [(i, x ^ y) for i, (x, y) in enumerate(zip(a, b)) if x != y]
    if len(diffs) != 1 or diffs[0][1] & (diffs[0][1] - 1):
        return None
    return diffs[0][0], diffs[0][1].bit_length() - 1


PK_FIELDS = [(0, 16, "pk_seed"), (16, 32, "sl_root"), (32, 48, "sf_root")]


def pk_field(i):
    return next(name for lo, hi, name in PK_FIELDS if lo <= i < hi)


# --------------------------------------------------------------------------
# JSON output, exactly like bip-0445/python/generators/common.py
# --------------------------------------------------------------------------

_SCALAR_TOKEN = r"-?\d+|true|false|null"
_SCALAR_ARRAY_RE = re.compile(
    rf"\[\s*(?:(?:{_SCALAR_TOKEN})(?:\s*,\s*(?:{_SCALAR_TOKEN}))*)?\s*\]"
)


def _inline_scalar_array(match):
    tokens = re.findall(_SCALAR_TOKEN, match.group(0))
    return "[" + ", ".join(tokens) + "]"


def render_json(obj):
    text = _SCALAR_ARRAY_RE.sub(_inline_scalar_array, json.dumps(obj, indent=4))
    require(json.loads(text) == obj, "inlining changed the JSON value")
    return text


def write_file(path, text):
    data = text.encode("ascii")
    with open(path, "wb") as f:
        f.write(data)
    return hashlib.sha256(data).hexdigest()


def assign_tc_ids(case_lists):
    """Number cases 1, 2, ... across the whole file, in file order (BIP-445)."""
    tc_id = 1
    for cases in case_lists:
        for i, case in enumerate(cases):
            cases[i] = {"tc_id": tc_id, **case}
            tc_id += 1


def group_case_lists(groups, names):
    return [g[n] for g in groups for n in names if n in g]


# --------------------------------------------------------------------------
# Pools of messages and contexts
# --------------------------------------------------------------------------

class Pool:
    def __init__(self):
        self.items = []

    def index(self, hx, add=True):
        if hx not in self.items:
            require(add, "value not in pool: %s" % hx[:40])
            self.items.append(hx)
        return self.items.index(hx)


ROOT_NAMES = {}                     # 16-byte root hex -> "sl_root of keygen-X", filled by convert()


def describe_pool_entry(hx, earlier, kind_labels):
    """Plain description of a message/context, checked against the bytes."""
    b = bytes.fromhex(hx)
    if len(b) == 256 and b[16:] == bytes_n("v2/ctx-tail", 240) and b[:16].hex() in ROOT_NAMES:
        return "%s followed by bytes_n('v2/ctx-tail', 240) (256 bytes)" % ROOT_NAMES[b[:16].hex()]
    for label in kind_labels:
        if b and b == bytes_n(label, len(b)):
            return "bytes_n('%s', %d)" % (label, len(b))
    if not b:
        return "empty"
    if all(0x20 <= c < 0x7F for c in b) and b.decode() == b.decode().strip():
        return "ASCII '%s' (%d bytes)" % (b.decode(), len(b))
    if b == bytes(len(b)):
        return "%d zero byte%s" % (len(b), "" if len(b) == 1 else "s")
    for j, (other, _) in enumerate(earlier):
        o = bytes.fromhex(other)
        if b == o + b"\x00" and o:
            return "entry %d followed by one 0x00 byte (%d bytes)" % (j, len(b))
        d = bit_diff(b, o)
        if d is not None and o:
            return "entry %d with bit %d of byte %d flipped (%d bytes)" % (j, d[1], d[0], len(b))
    raise ConversionError("cannot describe pool entry %s" % hx[:40])


# --------------------------------------------------------------------------
# Conversion
# --------------------------------------------------------------------------

def convert(V):
    meta = V["meta"]
    for sec, n in EXPECTED_COUNTS.items():
        require(len(V[sec]) == n, "unexpected count in %s: %d" % (sec, len(V[sec])))
    large_keys = meta["large_keys"]
    require(sorted(meta["messages"]) == sorted(NAMED_MSGS), "unexpected meta.messages")
    require(sorted(meta["contexts"]) == sorted(NAMED_CTXS), "unexpected meta.contexts")

    def msg_hex(name):
        return meta["messages"][name]["hex"]

    def ctx_hex(name):
        return meta["contexts"][name]["hex"]

    # Every derivation label in meta must reproduce its bytes.
    for table in ("messages", "contexts"):
        for name, entry in meta[table].items():
            if entry["label"] is not None:
                b = bytes.fromhex(entry["hex"])
                require(bytes_n(entry["label"], len(b)) == b, "meta label mismatch: " + name)

    # ---------------- keygen ----------------
    kg_valid, kg_error, kg_large = [], [], []
    keys = {}                       # tg_id -> keygen case
    for c in V["keygen"]:
        seed = bytes.fromhex(c["seed"])
        require(bytes_n(c["seed_label"], 48) == seed, "seed label mismatch: " + c["id"])
        problem = structure_problem(c["sf_structure"])
        if "result" in c:
            require(set(c) == {"id", "seed_label", "seed", "sf_structure", "result"}, c["id"])
            require(set(c["result"]) == {"error"}, c["id"])
            require(problem is not None, "error case with a valid structure: " + c["id"])
            kg_error.append({
                "tc_name": c["id"],
                "comment": "Invalid sf_structure %s (%s)" % (up(c["sf_structure"]), problem),
                "seed_label": c["seed_label"],
                "seed": up(c["seed"]),
                "sf_structure": up(c["sf_structure"]),
                "error": {"type": c["result"]["error"]},
            })
        else:
            require(set(c) == {"id", "seed_label", "seed", "sf_structure", "seckey", "pubkey"}, c["id"])
            require(problem is None, "valid case with an invalid structure: " + c["id"])
            require(c["id"].startswith("keygen-"), c["id"])
            sk = bytes.fromhex(c["seckey"])
            require(len(sk) == 82 and sk[:48] == seed and sk[64:66].hex() == c["sf_structure"]
                    and sk[32:64] + sk[66:82] == bytes.fromhex(c["pubkey"]),
                    "seckey/pubkey layout: " + c["id"])
            keys[c["id"][len("keygen-"):]] = c
            (kg_large if c["id"][len("keygen-"):] in large_keys else kg_valid).append({
                "tc_name": c["id"],
                "comment": "Valid sf_structure %s (%s)" % (up(c["sf_structure"]),
                                                          describe_structure(c["sf_structure"])),
                "seed_label": c["seed_label"],
                "seed": up(c["seed"]),
                "sf_structure": up(c["sf_structure"]),
                "expected": [up(c["seckey"]), up(c["pubkey"])],
            })
    require(sorted(k for k in keys if k in large_keys) == sorted(large_keys), "large keys missing")
    for kid, kc in keys.items():
        pk = kc["pubkey"]
        ROOT_NAMES[pk[32:64]] = "the sl_root of keygen-" + kid
        ROOT_NAMES[pk[64:96]] = "the sf_root of keygen-" + kid
    keygen_out = {"valid_tests": kg_valid, "error_tests": kg_error}
    assign_tc_ids([kg_valid, kg_error])
    keygen_large_out = {"valid_tests": kg_large, "error_tests": []}
    assign_tc_ids([kg_large])

    # ---------------- leaf_select ----------------
    ls_groups = []
    for c in V["leaf_select"]:
        require(set(c) == {"sf_structure", "state_ctr", "result"}, "leaf_select fields")
        sf = c["sf_structure"]
        require(structure_problem(sf) is None, "leaf_select with invalid structure")
        # one group per structure, in order of first appearance; a structure seen
        # again later (version 2 cases) adds its cases to the existing group
        grp = next((g for g in ls_groups if g["sf_structure"] == up(sf)), None)
        if grp is None:
            shape, depth = bytes.fromhex(sf)
            tg_id = "%s%d" % ("U" if shape == 0 else "B", depth)
            require(all(g["tg_id"] != tg_id for g in ls_groups), "duplicate leaf_select tg_id")
            grp = {"tg_id": tg_id, "sf_structure": up(sf), "valid_tests": []}
            ls_groups.append(grp)
        require(all(x["state_ctr"] != c["state_ctr"] for x in grp["valid_tests"]),
                "repeated leaf_select case %s %r" % (sf, c["state_ctr"]))
        ctr, res = c["state_ctr"], c["result"]
        shape, depth = bytes.fromhex(sf)
        sname = describe_structure(sf)
        if ctr is None:
            require(res is None, "null counter must give null")
            comment = "state_ctr null (stateless signing): no leaf"
        elif res is None:
            require(ctr >= leaf_count(sf), "null result for an in-range counter")
            comment = "state_ctr %d with %d leaves in %s: counter past the last leaf, no leaf" % (
                ctr, leaf_count(sf), sname)
        else:
            idx, height = res
            if shape == 0 and ctr < depth:
                require(res == [1, FXMSS_HEIGHT - 1 - ctr], "UXMSS rule")
                comment = "%s, state_ctr %d: right-hand leaf at depth %d" % (sname, ctr, ctr + 1)
            elif shape == 0:
                require(ctr == depth and res == [0, FXMSS_HEIGHT - depth], "UXMSS last leaf rule")
                comment = "%s, state_ctr %d: last leaf, the left-most leaf at depth %d" % (
                    sname, ctr, depth)
            else:
                require(res == [ctr, FXMSS_HEIGHT - depth], "BXMSS rule")
                comment = "%s, state_ctr %d: leaf index equals state_ctr" % (sname, ctr)
        grp["valid_tests"].append({"comment": comment, "state_ctr": ctr, "expected": res})
    leaf_out = {"test_groups": ls_groups}
    assign_tc_ids(group_case_lists(ls_groups, ["valid_tests"]))

    # ---------------- primitives ----------------
    pr_groups = []
    prim_pk_seed = bytes_n("prim/pk_seed", 16).hex()
    prim_sk_seed = bytes_n("prim/sk_seed", 16).hex()
    prim_digest = bytes_n("prim/digest", 32).hex()
    prim_names = {prim_pk_seed: "bytes_n('prim/pk_seed', 16)",
                  prim_sk_seed: "bytes_n('prim/sk_seed', 16)",
                  prim_digest: "bytes_n('prim/digest', 32)",
                  prim_digest[:32]: "the first 16 bytes of bytes_n('prim/digest', 32)",
                  "616263": "ASCII 'abc'"}
    for n, c in enumerate(V["primitives"]):
        fn = c["fn"]
        require(fn in PRIMITIVE_ARGS, "unknown primitive " + fn)
        args = PRIMITIVE_ARGS[fn]
        allowed = {"fn", "result"} | set(args) | ({"comment"} if "comment" in c else set())
        require(set(c) == allowed, "primitive fields: %s" % fn)
        if not pr_groups or pr_groups[-1]["tg_id"] != fn:
            require(all(g["tg_id"] != fn for g in pr_groups),
                    "primitive cases of one function must be consecutive")
            pr_groups.append({"tg_id": fn, "valid_tests": []})
        case = {}
        if fn == "wots_tw_message_to_indexes":
            if "comment" in c:
                comment = c["comment"]
            else:
                m = bytes.fromhex(c["message"])
                label = next((lb for lb in ("tw/0", "tw/1") if bytes_n(lb, 16) == m), None)
                require(label is not None, "unknown wots_tw message")
                comment = "Message bytes_n('%s', 16)" % label
        else:
            require("comment" not in c, "unexpected comment")
            parts = []
            for a in args:
                v = c[a]
                if a == "adrs":
                    parts.append(adrs_text(v))
                elif a in HEX_PRIMITIVE_FIELDS:
                    require(v in prim_names, "unknown provenance of %s.%s" % (fn, a))
                    parts.append("%s = %s" % (a, prim_names[v]))
                else:
                    parts.append("%s = %d" % (a, v))
            comment = "%s with %s" % (fn, "; ".join(parts))
        case["comment"] = comment
        for a in args:
            v = c[a]
            case[a] = up(v) if a in HEX_PRIMITIVE_FIELDS else v
        res = c["result"]
        case["expected"] = up(res) if isinstance(res, str) else res
        pr_groups[-1]["valid_tests"].append(case)
    prim_out = {"test_groups": pr_groups}
    assign_tc_ids(group_case_lists(pr_groups, ["valid_tests"]))

    # ---------------- sign / verify ----------------
    msgs, ctxs = Pool(), Pool()
    for name in NAMED_MSGS:
        msgs.index(msg_hex(name))
    for name in NAMED_CTXS:
        ctxs.index(ctx_hex(name))

    groups = {}
    for tg_id, kc in keys.items():
        groups[tg_id] = {
            "tg_id": tg_id,
            "sf_structure": up(kc["sf_structure"]),
            "seckeys": [kc["seckey"]],
            "pubkeys": [kc["pubkey"]],
            "valid_tests": [],
            "sign_error_tests": [],
            "verify_pass_tests": [],
            "verify_fail_tests": [],
        }
    synthetic = {"tg_id": "synthetic", "pubkeys": [], "verify_pass_tests": [], "verify_fail_tests": []}
    chosen = {"tg_id": CHOSEN_GROUP, "pubkeys": [], "verify_pass_tests": [], "verify_fail_tests": []}
    keyless = (synthetic, chosen)

    sign_by_id = {}
    valid_sigs = {}                 # signature hex -> tg_id
    for c in V["sign"]:
        require(c["id"] not in sign_by_id, "duplicate id " + c["id"])
        sign_by_id[c["id"]] = c
        msg = msg_hex(c["message"])
        if "ctx_hex" in c:
            require("ctx" not in c, c["id"])
            ctx = c["ctx_hex"]
        else:
            ctx = ctx_hex(c["ctx"])
        if "result" in c:
            # signing error: find the key group this secret key comes from
            require(set(c) == {"id", "seckey", "message", "state_ctr", "opt_rand", "result"}
                    | ({"ctx_hex"} if "ctx_hex" in c else {"ctx"}), c["id"])
            sk = bytes.fromhex(c["seckey"])
            owners = [g for g in groups.values()
                      if bytes.fromhex(g["seckeys"][0])[:64] == sk[:64]
                      and bytes.fromhex(g["seckeys"][0])[66:] == sk[66:]]
            require(len(owners) == 1, "cannot place sign error " + c["id"])
            g = owners[0]
            if c["seckey"] not in g["seckeys"]:
                g["seckeys"].append(c["seckey"])
            sf_used = sk[64:66].hex()
            path = "stateless" if c["state_ctr"] is None else "stateful"
            err = c["result"]["error"]
            problem = structure_problem(sf_used)
            clen = len(bytes.fromhex(ctx))
            if clen > 255 and problem is not None:
                require(err == "ContextTooLong", c["id"])
                comment = ("%d-byte context and a secret key carrying the invalid sf_structure %s (%s): "
                           "the context check comes first (%s path)" % (clen, up(sf_used), problem, path))
            elif clen > 255:
                require(err == "ContextTooLong", c["id"])
                comment = "%d-byte context is rejected (%s path)" % (clen, path)
            else:
                require(problem is not None and err == "InvalidFxmssStructure", c["id"])
                comment = ("Secret key carrying the invalid sf_structure %s (%s) is rejected (%s path)"
                           % (up(sf_used), problem, path))
            g["sign_error_tests"].append({
                "tc_name": c["id"],
                "comment": comment,
                "seckey_index": g["seckeys"].index(c["seckey"]),
                "msg_index": msgs.index(msg),
                "ctx_index": ctxs.index(ctx),
                "state_ctr": c["state_ctr"],
                "opt_rand": up_or_none(c["opt_rand"]),
                "error": {"type": err},
            })
            continue

        # valid signature
        expected_keys = {"id", "kind", "key", "seckey", "message", "ctx", "state_ctr", "opt_rand",
                         "leaf", "signature_len", "signature", "intermediates"}
        if c["state_ctr"] is None or c["opt_rand"] is not None:
            expected_keys = expected_keys | {"opt_rand_label"}
        require(set(c) == expected_keys, "sign fields: " + c["id"])
        require(c["key"].startswith("keygen-") and c["key"][len("keygen-"):] in groups, c["id"])
        tg_id = c["key"][len("keygen-"):]
        g = groups[tg_id]
        require(c["seckey"] == g["seckeys"][0], "seckey differs from keygen: " + c["id"])
        sig = bytes.fromhex(c["signature"])
        require(c["signature_len"] == len(sig), "signature_len: " + c["id"])
        kind = ("stateless" if c["state_ctr"] is None
                else "stateless-fallback" if c["leaf"] is None else "stateful")
        require(c["kind"] == kind, "kind: " + c["id"])
        require(c["signature"] not in valid_sigs or c.get("opt_rand_label") == "pk_seed"
                or (kind == "stateful" and c["opt_rand"] is not None),
                "repeated signature: " + c["id"])
        valid_sigs.setdefault(c["signature"], tg_id)
        im = c["intermediates"]
        sname = describe_structure(g["sf_structure"].lower())
        md = "%s, %s" % (short_len(len(bytes.fromhex(msg)), "message"),
                         short_len(len(bytes.fromhex(ctx)), "context"))
        if kind == "stateful":
            require(set(im) == {"R", "message_digest", "wots_c_counter", "wots_c_indexes"}, c["id"])
            if c["opt_rand"] is None:
                how = ""
            else:
                # opt_rand on the stateful path: the bytes of the deterministic case
                orl = c["opt_rand_label"]
                require(isinstance(orl, str) and orl != "pk_seed" and bytes_n(orl, 16).hex() == c["opt_rand"],
                        "opt_rand label: " + c["id"])
                twin = [o["tc_name"] for o in g["valid_tests"]
                        if o["expected"] == up(c["signature"]) and o["opt_rand"] is None
                        and o["state_ctr"] == c["state_ctr"]]
                require(len(twin) == 1, "stateful opt_rand case without its deterministic twin: " + c["id"])
                how = ("; opt_rand = bytes_n('%s', 16), which the stateful path ignores: the same bytes as "
                       "the deterministic case %s" % (orl, twin[0]))
            idx, height = c["leaf"]
            depth = FXMSS_HEIGHT - height
            w = index_width(depth)
            require(sig[0] == height and sig[1:17].hex() == im["R"]
                    and int.from_bytes(sig[17:17 + w], "big") == idx
                    and int.from_bytes(sig[17 + w:19 + w], "big") == im["wots_c_counter"],
                    "signature header vs intermediates: " + c["id"])
            inter = {"R": up(im["R"]), "message_digest": up(im["message_digest"]),
                     "wots_c_counter": im["wots_c_counter"], "wots_c_indexes": im["wots_c_indexes"]}
            comment = ("Stateful signature, %s, state_ctr %d: leaf index %d at height %d "
                       "(depth %d, %d-byte index), %d-byte signature; %s%s"
                       % (sname, c["state_ctr"], idx, height, depth, w, len(sig), md, how))
        else:
            require(set(im) == {"R", "fors_digest", "tree_index", "leaf_index"}, c["id"])
            require(sig[0] == FXMSS_HEIGHT and sig[1:17].hex() == im["R"],
                    "stateless signature header: " + c["id"])
            inter = {"R": up(im["R"]), "fors_digest": up(im["fors_digest"]),
                     "tree_index": im["tree_index"], "leaf_index": im["leaf_index"]}
            if kind == "stateless-fallback":
                require(c["state_ctr"] >= leaf_count(g["sf_structure"].lower()), c["id"])
                if c["opt_rand"] is None:
                    tail = md
                else:
                    # (version 3.3) the fallback is a stateless signature, which uses opt_rand
                    orl = c["opt_rand_label"]
                    require(isinstance(orl, str) and orl != "pk_seed" and bytes_n(orl, 16).hex() == c["opt_rand"],
                            "opt_rand label: " + c["id"])
                    tail = "hedged, opt_rand = bytes_n('%s', 16); %s" % (orl, md)
                comment = ("state_ctr %d is past the last leaf of %s (%d leaves): signing falls back "
                           "to a stateless signature, without an error; %s"
                           % (c["state_ctr"], sname, leaf_count(g["sf_structure"].lower()), tail))
            else:
                orl = c["opt_rand_label"]
                if orl is None:
                    require(c["opt_rand"] is None, c["id"])
                    how = "deterministic (opt_rand null)"
                elif orl == "pk_seed":
                    require(c["opt_rand"] == g["pubkeys"][0][:32], c["id"])
                    twin = [o["tc_name"] for o in g["valid_tests"]
                            if o["expected"] == up(c["signature"])]
                    require(len(twin) == 1, "pk_seed case without its deterministic twin")
                    how = ("opt_rand equal to pk_seed, which gives the same bytes as the "
                           "deterministic case %s" % twin[0])
                else:
                    require(bytes_n(orl, 16).hex() == c["opt_rand"], "opt_rand label: " + c["id"])
                    how = "hedged, opt_rand = bytes_n('%s', 16)" % orl
                comment = "Stateless signature (state_ctr null), %s; %s" % (how, md)
        g["valid_tests"].append({
            "tc_name": c["id"],
            "comment": comment,
            "seckey_index": 0,
            "pubkey_index": 0,
            "msg_index": msgs.index(msg),
            "ctx_index": ctxs.index(ctx),
            "state_ctr": c["state_ctr"],
            "opt_rand": up_or_none(c["opt_rand"]),
            "opt_rand_label": c.get("opt_rand_label"),
            "expected": up(c["signature"]),
            "leaf": c["leaf"],
            "intermediates": inter,
        })

    # verification cases
    folded = set()
    for c in V["verify"]:
        require(set(c) == {"id", "pubkey", "message", "ctx", "signature", "expected", "comment"},
                "verify fields: " + c["id"])
        if c["id"].startswith("verify-ok-") and ("sign-" + c["id"][len("verify-ok-"):]) in sign_by_id:
            # positive verification of a valid signature: folded into its valid test
            s = sign_by_id["sign-" + c["id"][len("verify-ok-"):]]
            sctx = s["ctx_hex"] if "ctx_hex" in s else ctx_hex(s["ctx"])
            require(c["expected"] is True and c["pubkey"] == keys[s["key"][len("keygen-"):]]["pubkey"]
                    and c["message"] == msg_hex(s["message"]) and c["ctx"] == sctx
                    and c["signature"] == s["signature"]
                    and c["comment"] == "output of " + s["id"],
                    "verify-ok case does not match its signing case: " + c["id"])
            require(s["id"] not in folded, "two verify-ok cases for " + s["id"])
            folded.add(s["id"])
            continue
        owner = next((g for g in groups.values() if g["pubkeys"][0] == c["pubkey"]), None)
        if owner is None and c["signature"] in valid_sigs:
            owner = groups[valid_sigs[c["signature"]]]
        if c["id"].startswith(V34_PREFIXES):
            require(owner is None, "version 3.4 case on the key or the signature of a key group: " + c["id"])
            stage = re.fullmatch(r".+; rejected at ([a-z-]+): [^;]+", c["comment"])
            require(c["id"].startswith("verify-ok-") is c["expected"]
                    and (re.fullmatch(r".+; accepted: [^;]+", c["comment"]) is not None if c["expected"]
                         else stage is not None and stage.group(1) in meta["v2_reject_stages"]),
                    "comment format: " + c["id"])
            g = chosen
        elif owner is None:
            g = synthetic
        else:
            g = owner
        require(g in keyless or c["expected"] is False or c["id"].startswith(V33_PASS_PREFIX),
                "positive verification outside the synthetic group: " + c["id"])
        if c["id"].startswith(V33_PASS_PREFIX):
            # "From <signing id>: <what changed>; accepted: <why>"
            m = re.fullmatch(r"From (sign-[^:]+): (.+); accepted: ([^;]+)", c["comment"])
            require(m is not None, "comment format: " + c["id"])
            base = sign_by_id.get(m.group(1))
            require(base is not None and base.get("kind") == "stateful", "unknown base signature: " + c["id"])
            require(c["id"].startswith(V33_PASS_PREFIX + m.group(1)[len("sign-"):] + "-"), "id vs base: " + c["id"])
            require(g is not synthetic and base["key"] == "keygen-" + g["tg_id"]
                    and c["pubkey"] == g["pubkeys"][0] and c["signature"] != base["signature"]
                    and c["message"] == msg_hex(base["message"]) and c["ctx"] == ctx_hex(base["ctx"]),
                    "case not on the key, message and context of its base signature: " + c["id"])
            require(c["expected"] is True, c["id"])
        if c["id"].startswith(FAIL_PREFIXES):
            prefix = V2_FAIL_PREFIX if c["id"].startswith(V2_FAIL_PREFIX) else V3_FAIL_PREFIX
            # "From <signing id>: <what changed>; rejected at <stage>: <stage text>"
            m = re.fullmatch(r"From (sign-[^:]+): (.+); rejected at ([a-z0-9-]+): ([^;]+)"
                             r"(; isolated: it verifies if this check alone is removed)?", c["comment"])
            require(m is not None, "comment format: " + c["id"])
            base = sign_by_id.get(m.group(1))
            require(base is not None and "signature" in base, "unknown base signature: " + c["id"])
            require(c["id"].startswith(prefix + m.group(1)[len("sign-"):] + "-"), "id vs base: " + c["id"])
            require(g is not synthetic and base["key"] == "keygen-" + g["tg_id"],
                    "case not in the group of its base signature: " + c["id"])
            require(meta["v2_reject_stages"].get(m.group(3)) == m.group(4), "rejection stage: " + c["id"])
            require(c["expected"] is False, c["id"])
            iso = c["id"] in meta["v2_isolation"]["isolating_cases"].get(m.group(3), [])
            require(iso == (m.group(5) is not None), "isolation note: " + c["id"])
        if c["pubkey"] not in g["pubkeys"]:
            g["pubkeys"].append(c["pubkey"])
        case = {
            "tc_name": c["id"],
            "comment": c["comment"],
            "pubkey_index": g["pubkeys"].index(c["pubkey"]),
            "msg_index": msgs.index(c["message"]),
            "ctx_index": ctxs.index(c["ctx"]),
            "signature": up(c["signature"]),
        }
        g["verify_pass_tests" if c["expected"] else "verify_fail_tests"].append(case)
    valid_ids = {c["id"] for c in V["sign"] if "result" not in c}
    require(folded == valid_ids, "every valid signature needs exactly one verify-ok case")
    require(len(synthetic["verify_pass_tests"]) == 6 and len(synthetic["verify_fail_tests"]) == 3,
            "unexpected synthetic split")
    require(len(chosen["verify_pass_tests"]) == 2 and len(chosen["verify_fail_tests"]) == 15,
            "unexpected split of the chosen-roots group")

    key_desc = {}                    # (tg_id, "seckeys"/"pubkeys", index) -> text
    for g in list(groups.values()) + [synthetic, chosen]:
        if g is chosen:
            require(len({pk[:32] for pk in g["pubkeys"]} | {synthetic["pubkeys"][0][:32]}) == 1,
                    "the chosen-roots pubkeys share the pk_seed of the synthetic ones")
            continue
        if g is synthetic:
            base = bytes.fromhex(g["pubkeys"][0])
            for i, pk in enumerate(g["pubkeys"]):
                b = bytes.fromhex(pk)
                require(len(b) == 48 and b[:32] == base[:32], "synthetic pubkeys share pk_seed and sl_root")
                key_desc[(g["tg_id"], "pubkeys", i)] = "synthetic public key (own sf_root)"
            continue
        for i, sk in enumerate(g["seckeys"]):
            if i == 0:
                key_desc[(g["tg_id"], "seckeys", 0)] = "keygen output (%s)" % ("keygen-" + g["tg_id"])
            else:
                key_desc[(g["tg_id"], "seckeys", i)] = (
                    "seckeys[0] with the sf_structure bytes (bytes 64 and 65) replaced by %s" % up(sk[128:132]))
        pk0 = bytes.fromhex(g["pubkeys"][0])
        for i, pk in enumerate(g["pubkeys"]):
            b = bytes.fromhex(pk)
            if i == 0:
                text = "keygen output (%s)" % ("keygen-" + g["tg_id"])
            elif not b:
                text = "empty (0 bytes)"
            elif b == pk0[:len(b)]:
                text = "the first %d bytes of pubkeys[0]" % len(b)
            elif b == pk0 + b"\x00":
                text = "pubkeys[0] followed by one 0x00 byte (49 bytes)"
            else:
                d = bit_diff(b, pk0)
                require(d is not None, "cannot describe pubkey")
                text = "pubkeys[0] with bit %d of byte %d flipped (%s)" % (d[1], d[0], pk_field(d[0]))
            key_desc[(g["tg_id"], "pubkeys", i)] = text

    def build_file(group_list):
        """One sign_verify file: its groups and its own msgs/ctxs pools. The
        cases above hold indices into the global pools; they are renumbered
        into the pools of this file (named entries first, then by first use)."""
        out_groups = []
        for g in group_list:
            og = {"tg_id": g["tg_id"]}
            if g not in keyless:
                og["sf_structure"] = g["sf_structure"]
                og["seckeys"] = [up(x) for x in g["seckeys"]]
            og["pubkeys"] = [up(x) for x in g["pubkeys"]]
            # a key group has verify_pass_tests only if it holds some (version 3.3)
            names = (["valid_tests", "sign_error_tests"] + (["verify_pass_tests"] if g["verify_pass_tests"] else [])
                     + ["verify_fail_tests"] if g not in keyless
                     else ["verify_pass_tests", "verify_fail_tests"])
            for n in names:
                og[n] = [dict(c) for c in g[n]]
            out_groups.append(og)
        cases = [c for og in out_groups for n in ("valid_tests", "sign_error_tests", "verify_pass_tests",
                                                    "verify_fail_tests") for c in og.get(n, [])]
        used_m = sorted({c["msg_index"] for c in cases})
        used_c = sorted({c["ctx_index"] for c in cases})
        remap_m = {gi: i for i, gi in enumerate(used_m)}
        remap_c = {gi: i for i, gi in enumerate(used_c)}
        for c in cases:
            c["msg_index"] = remap_m[c["msg_index"]]
            c["ctx_index"] = remap_c[c["ctx_index"]]
        mitems = [msgs.items[i] for i in used_m]
        citems = [ctxs.items[i] for i in used_c]
        assign_tc_ids(group_case_lists(out_groups, ["valid_tests", "sign_error_tests",
                                                    "verify_pass_tests", "verify_fail_tests"]))
        # pool descriptions (checked against the bytes)
        msg_desc, ctx_desc = [], []
        for hx in mitems:
            msg_desc.append((hx, describe_pool_entry(hx, msg_desc, MSG_LABELS)))
        for hx in citems:
            ctx_desc.append((hx, describe_pool_entry(hx, ctx_desc, CTX_LABELS)))
        return ({"msgs": [up(x) for x in mitems], "ctxs": [up(x) for x in citems], "test_groups": out_groups},
                msg_desc, ctx_desc)

    main_groups = [g for g in groups.values() if g["tg_id"] not in large_keys] + [synthetic, chosen]
    big_groups = [g for g in groups.values() if g["tg_id"] in large_keys]
    for g in big_groups:
        require(not g["sign_error_tests"], "sign error cases in a large group")
    sv_out, msg_desc, ctx_desc = build_file(main_groups)
    sv_large_out, msg_desc_l, ctx_desc_l = build_file(big_groups)

    # the valid signature each group's verify failure cases start from
    fail_bases = []
    for g in groups.values():
        if not g["verify_fail_tests"]:
            continue
        sigs = {c["signature"] for c in g["verify_fail_tests"] if not c["tc_name"].startswith(FAIL_PREFIXES)}
        if not sigs:
            continue
        base = [v["tc_name"] for v in g["valid_tests"] if v["expected"] in sigs]
        base_sigs = {v["expected"] for v in g["valid_tests"] if v["expected"] in sigs}
        require(len(base_sigs) == 1, "verify failures of %s start from several signatures" % g["tg_id"])
        fail_bases.append((g["tg_id"], base[0]))

    positions = []
    for c in synthetic["verify_pass_tests"]:
        sig = bytes.fromhex(c["signature"])
        height = sig[0]
        wd = index_width(FXMSS_HEIGHT - height)
        positions.append("[%d, %d]" % (int.from_bytes(sig[17:17 + wd], "big"), height))
    info_positions = ", ".join(positions)

    info = {"synthetic_positions": info_positions, "msg_desc": msg_desc, "ctx_desc": ctx_desc,
            "msg_desc_large": msg_desc_l, "ctx_desc_large": ctx_desc_l, "key_desc": key_desc,
            "fail_bases": fail_bases, "large_keys": large_keys}
    return keygen_out, leaf_out, sv_out, prim_out, keygen_large_out, sv_large_out, info


# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------


def count_rows(obj, arrays):
    if "test_groups" in obj:
        return [(a, sum(len(g.get(a, [])) for g in obj["test_groups"])) for a in arrays]
    return [(a, len(obj[a])) for a in arrays]


SV_ARRAYS = ["valid_tests", "sign_error_tests", "verify_pass_tests", "verify_fail_tests"]


def big_int_tc_ids(out_file):
    """tc_ids of the cases of a leaf_select or sign_verify file holding integers above 2**53."""
    out = []
    for g in out_file["test_groups"]:
        for arr in SV_ARRAYS:
            for c in g.get(arr, []):
                vals = [c.get("state_ctr")] + (c.get("expected") if isinstance(c.get("expected"), list) else [])
                if any(isinstance(v, int) and v > 2**53 for v in vals):
                    out.append(c["tc_id"])
    return out


def render_summary(keygen_out, leaf_out, sv_out, prim_out, kg_large, sv_large, info, input_sha):
    kg = count_rows(keygen_out, ["valid_tests", "error_tests"])
    ls = count_rows(leaf_out, ["valid_tests"])
    sv = count_rows(sv_out, SV_ARRAYS)
    pr = count_rows(prim_out, ["valid_tests"])
    kgl = count_rows(kg_large, ["valid_tests", "error_tests"])
    svl = count_rows(sv_large, SV_ARRAYS)

    def arrays(rows):
        return ", ".join("`%s` (%d)" % r for r in rows)

    def checks(rows_list, valid_rows):
        return sum(n for rows in rows_list for _, n in rows) + sum(r[0][1] for r in valid_rows)

    main_checks = checks([kg, ls, pr, sv], [sv])
    large_checks = checks([kgl, svl], [svl])
    v2_fail = sum(1 for g in sv_out["test_groups"] + sv_large["test_groups"]
                  for c in g.get("verify_fail_tests", []) if c["tc_name"].startswith(V2_FAIL_PREFIX))
    v3_fail = sum(1 for g in sv_out["test_groups"] + sv_large["test_groups"]
                  for c in g.get("verify_fail_tests", []) if c["tc_name"].startswith(V3_FAIL_PREFIX))

    lines = []
    w = lines.append
    w("# SHRINCS Test Vectors")
    w("")
    w("This folder holds the JSON test vectors for SHRINCS (BIP-363, version 0.2.0,")
    w("bitcoin/bips#2407 at commit 0e04c85, with the 32-bit FXMSS index), laid out like")
    w("the BIP-445 (FROST) vectors:")
    w("one file per API, shared inputs referenced by index, and one array per kind of")
    w("case. The files are generated by `convert.py` from `vectors.json`, the output of")
    w("an independent implementation written from the specification text, and are")
    w("checked by `tests.py`. Treat them as build output: rerun `convert.py` instead of")
    w("editing them by hand. `roundtrip.py` rebuilds every case of `vectors.json`")
    w("(sha256 `%s`) from these files" % input_sha)
    w("and compares them one by one.")
    w("")
    w("This is version 3.4 of the collection. Version 3 follows the change of 2026-12-15")
    w("that cut the FXMSS index of BIP-363 from 64 to 32 bits: the leaf index of a leaf")
    w("deeper than 32 now takes 4 bytes. The cases of version 2 that this changes are")
    w("listed in `CHANGELOG.md`, and `tools/version_diff.py` checks that nothing else")
    w("changed. Versions 3.3 and 3.4 add cases and change none of the version before,")
    w("which `tools/version_diff.py --appended` checks too.")
    w("")
    w("## Two sets")
    w("")
    w("The cases are split in two sets with the same layout:")
    w("")
    w("- the main set, in this folder: %d checks;" % main_checks)
    w("- the large set, in `large/`: %d checks on the keys %s, real BXMSS trees of depth"
      % (large_checks, " and ".join("`%s`" % k for k in info["large_keys"])))
    w("  16 and 20. Their key generation, and every stateful signature on them, has to")
    w("  compute the whole tree (`2**16` and `2**20` WOTS+C keys), which takes minutes in")
    w("  a straightforward implementation, so the set is kept apart: run it when there")
    w("  is time (`tests.py --large`).")
    w("")
    w("| File | API tested | Specification section | Test case arrays |")
    w("|---|---|---|---|")
    w("| `keygen_vectors.json` | `shrincs_keygen` | SHRINCS Algorithms: `shrincs_keygen(...)`; SHRINCS Keys; FXMSS: Tree Shapes | %s |" % arrays(kg))
    w("| `leaf_select_vectors.json` | `shrincs_sf_leaf_select` | SHRINCS Algorithms: `shrincs_sf_leaf_select(...)`; FXMSS: Tree Shapes | %s |" % arrays(ls))
    w("| `sign_verify_vectors.json` | `shrincs_sign`, `shrincs_verify` | SHRINCS Algorithms: `shrincs_sign(...)`, `shrincs_verify(...)`; Contexts; On Managing State | %s |" % arrays(sv))
    w("| `primitives_vectors.json` | `wots_tw_message_to_indexes`, `F`, `PRF`, `H_grind`, `PRF_msg_sf`, `PRF_msg_sl`, `H_msg_sf`, `H_msg_sl` | WOTS-TW: `wots_tw_message_to_indexes(...)` and its Example; Hash and Pseudorandom Functions | %s |" % arrays(pr))
    w("| `large/keygen_vectors.json` | `shrincs_keygen` | as above | %s |" % arrays(kgl))
    w("| `large/sign_verify_vectors.json` | `shrincs_sign`, `shrincs_verify` | as above | %s |" % arrays(svl))
    w("")
    w("Each valid case of a `sign_verify_vectors.json` holds two checks: signing must")
    w("give `expected`, and verifying `expected` must return true. Counted that way, the")
    w("six files hold %d checks, one per case of `vectors.json`." % (main_checks + large_checks))
    w("")
    w("## Where the cases of vectors.json went")
    w("")
    w("| `vectors.json` | Cases | Here |")
    w("|---|---|---|")
    w("| `keygen` | %d | `keygen_vectors.json`: `valid_tests` (%d), `error_tests` (%d); `large/keygen_vectors.json`: `valid_tests` (%d) |"
      % (kg[0][1] + kg[1][1] + kgl[0][1], kg[0][1], kg[1][1], kgl[0][1]))
    w("| `leaf_select` | %d | `leaf_select_vectors.json`: `valid_tests` |" % ls[0][1])
    w("| `primitives` | %d | `primitives_vectors.json`: `valid_tests` |" % pr[0][1])
    w("| `sign` | %d | `sign_verify_vectors.json`: `valid_tests` (%d), `sign_error_tests` (%d); `large/sign_verify_vectors.json`: `valid_tests` (%d) |"
      % (sv[0][1] + sv[1][1] + svl[0][1], sv[0][1], sv[1][1], svl[0][1]))
    w("| `verify` | %d | the verification step of every `valid_tests` case (%d), `verify_pass_tests` (%d), `verify_fail_tests` (%d + %d in `large/`) |"
      % (sv[0][1] + sv[2][1] + sv[3][1] + svl[0][1] + svl[3][1], sv[0][1] + svl[0][1], sv[2][1], sv[3][1], svl[3][1]))
    w("")
    w("The messages and contexts of every case (named in `meta.messages`/`meta.contexts`")
    w("or given inline) became the `msgs` and `ctxs` lists of each `sign_verify` file.")
    w("No case was added, removed or changed by the conversion; `opt_rand_label` is")
    w("`null` in every valid case that had no label. The `comment` of every case that had")
    w("one is kept verbatim; cases without one got a new `comment`.")
    w("")
    w("## How test cases are laid out")
    w("")
    w("`leaf_select`, `sign_verify` and `primitives` group their cases under a")
    w("`test_groups` array. A group carries the inputs its cases share, and a case")
    w("points into those shared inputs by index: a field named `<thing>_index` picks one")
    w("entry of the list `<thing>s`. To run a case, read its group's shared inputs (and,")
    w("in `sign_verify`, the file-level `msgs` and `ctxs` lists), look up the case's")
    w("indices, and call the function with the values you get back.")
    w("")
    w("- `keygen` has no `test_groups` wrapper: every case has its own seed and")
    w("  structure, so each case inlines its inputs (like `nonce_gen` in BIP-445).")
    w("- `leaf_select` has one group per `sf_structure`. The structure is the only shared")
    w("  input; each case inlines its `state_ctr`.")
    w("- `primitives` has one group per function (`tg_id` is the function name). Inputs")
    w("  are inlined, since they are short and each function takes different arguments.")
    w("- `sign_verify` keeps its messages and contexts in two file-level lists, `msgs`")
    w("  and `ctxs`, because the same 1000-byte message and 255-byte context are used by")
    w("  many cases in many groups. (BIP-445 inlines `msg`; its messages are short.)")
    w("  Cases select them with `msg_index` and `ctx_index`. Keys live in the groups.")
    w("  Each file has its own lists.")
    w("")
    w("## The key setups")
    w("")
    w("`sign_verify` has one group per key from `keygen_vectors.json` (or")
    w("`large/keygen_vectors.json`), named after its structure (`tg_id` `U<d>` for UXMSS")
    w("depth d, `B<d>` for BXMSS depth d), plus two groups, `synthetic` and")
    w("`%s`, that hold only public keys." % CHOSEN_GROUP)
    w("")
    w("In a key group, `seckeys[0]` and `pubkeys[0]` are the key pair produced by the")
    w("keygen case whose `tc_name` is `keygen-<tg_id>`, and `sf_structure` is the")
    w("structure inside `seckeys[0]`. Valid cases always use entry 0. A few deliberately")
    w("bad keys are appended after it, and only error and failure cases select them, so")
    w("don't treat them as usable keys:")
    w("")
    w("| Group | List | Index | Value |")
    w("|---|---|---|---|")
    for g in sv_out["test_groups"] + sv_large["test_groups"]:
        if g["tg_id"] in ("synthetic", CHOSEN_GROUP):
            continue
        for lst in ("seckeys", "pubkeys"):
            for i in range(1, len(g.get(lst, []))):
                w("| `%s` | `%s` | %d | %s |" % (g["tg_id"], lst, i, info["key_desc"][(g["tg_id"], lst, i)]))
    w("")
    w("The `synthetic` group has no secret key and no structure, only public keys. Its")
    w("cases are stateful signatures from a custom tree shape (see Custom Shapes in the")
    w("FXMSS section) with a chosen authentication path, which the verifier cannot tell")
    w("apart from a real tree; each case's `comment` says how it was made. The")
    w("`verify_pass_tests` use the leaf positions `[leaf_index, leaf_height]` %s," % info["synthetic_positions"])
    w("which include the largest leaf index, `2**32 - 1`, and depths above `BXMSS_MAX_DEPTH`. Each case")
    w("has its own `sf_root`, so `pubkeys` holds one public key per case, selected by")
    w("`pubkey_index`; all of them share `pk_seed` and `sl_root`. These cases follow the verification")
    w("algorithm of `shrincs_verify`, which accepts any leaf index below `2**min(leaf_depth, 32)`.")
    w("They check that a verifier adds no restriction of its own.")
    w("")
    w("In the `%s` group (version 3.4)," % CHOSEN_GROUP)
    w("the `sf_root` or the `sl_root` of each public key was chosen by the holder of the secret")
    w("key, who then signed for that public key. Both roots are inputs of the message digest,")
    w("but the root recomputed from a signature of that digest does not depend on them, so")
    w("such a signature passes every check up to the comparison of the roots. The cases test")
    w("that this comparison leaves out neither the first nor the last byte, does not stop at a")
    w("zero byte, does not fold the halves and uses the right root, that a failed check rejects")
    w("instead of going on with an all-zero root, and that a root of `zeros(16)`, which BIP-363")
    w("allows to disable a component, gets no special treatment. `ci/fault_check.py` plants the")
    w("faults that each case catches. All the public keys share `pk_seed` with the `synthetic` ones.")
    w("")
    pass_bases = [(g["tg_id"], c["tc_name"]) for g in sv_out["test_groups"] + sv_large["test_groups"]
                  if g["tg_id"] not in ("synthetic", CHOSEN_GROUP) for c in g.get("verify_pass_tests", [])]
    w("A key group holds `verify_pass_tests` only since version 3.3, and only if it has")
    w("some: valid signatures that a signer must not produce, made by changing a valid")
    w("signature of the group. Their `comment` has the form")
    w("`From <tc_name of the valid case>: <what was changed>; accepted: <why>`, and")
    w("`convert.py` checks that the base signature is in the same group, with the same")
    w("key, message and context. The case%s: %s."
      % ("" if len(pass_bases) == 1 else "s",
         ", ".join("`%s` (group `%s`)" % (n, t) for t, n in pass_bases)))
    w("")
    w("| File | Group | `sf_structure` | `seckeys` | `pubkeys` | `valid_tests` | `sign_error_tests` | `verify_pass_tests` | `verify_fail_tests` |")
    w("|---|---|---|---|---|---|---|---|---|")
    for fname, out in (("main", sv_out), ("large", sv_large)):
        for g in out["test_groups"]:
            w("| %s | `%s` | %s | %d | %d | %d | %d | %d | %d |" % (
                fname, g["tg_id"], ("`%s`" % g["sf_structure"]) if "sf_structure" in g else "-",
                len(g.get("seckeys", [])), len(g["pubkeys"]), len(g.get("valid_tests", [])),
                len(g.get("sign_error_tests", [])), len(g.get("verify_pass_tests", [])),
                len(g.get("verify_fail_tests", []))))
    w("")
    w("## Messages and contexts")
    w("")
    w("`bytes_n(label, n)` is defined in [Input derivation](#input-derivation).")
    w("")
    w("| File | List | Index | Length | Value |")
    w("|---|---|---|---|---|")
    for fname, md, cd in (("main", info["msg_desc"], info["ctx_desc"]),
                          ("large", info["msg_desc_large"], info["ctx_desc_large"])):
        for lst, desc in (("msgs", md), ("ctxs", cd)):
            for i, (hx, d) in enumerate(desc):
                w("| %s | `%s` | %d | %d | %s |" % (fname, lst, i, len(hx) // 2, d))
    w("")
    long_ctxs = [str(i) for i, (hx, _) in enumerate(info["ctx_desc"]) if len(hx) // 2 > 255]
    w("In the main file, `ctxs` entries %s are longer than the 255 bytes a context may have."
      % ", ".join(long_ctxs))
    w("")
    w("## Case kinds")
    w("")
    w("Each case array has its own contract:")
    w("")
    w("- `valid_tests` must succeed and return exactly `expected`. In `keygen`,")
    w("  `expected` is the pair `[seckey, pubkey]`; in `leaf_select` it is")
    w("  `[leaf_index, leaf_height]` or `null` (the function returns `None`); in")
    w("  `primitives` it is the function's output (bytes, or the list of chain indexes")
    w("  for `wots_tw_message_to_indexes`). In `sign_verify`, `expected` is the")
    w("  signature, and `shrincs_verify` on it, with the same message, context and")
    w("  `pubkeys[pubkey_index]`, must return true.")
    w("- `error_tests` and `sign_error_tests` must return the error named in the case's")
    w("  `error` object.")
    w("- `verify_pass_tests` must make `shrincs_verify` return true.")
    w("- `verify_fail_tests` must make `shrincs_verify` return false.")
    w("")
    w("SHRINCS errors are values (`Err(...)`, see Value Types), not exceptions, and they")
    w("carry no fields, so the `error` object has a single member:")
    w("")
    w("```json")
    w('{ "type": "InvalidFxmssStructure" }')
    w("```")
    w("")
    w("`type` is `InvalidFxmssStructure` or `ContextTooLong`. `shrincs_verify` has no")
    w("error results: every bad input makes it return false, so there is no")
    w("`verify_error_tests` array.")
    w("")
    w("## Invalid signatures added in versions 2 and 3")
    w("")
    w("The %d `verify_fail_tests` cases whose `tc_name` starts with `%s`, and the %d"
      % (v2_fail, V2_FAIL_PREFIX, v3_fail))
    w("whose `tc_name` starts with `%s`, were made" % V3_FAIL_PREFIX)
    w("by changing one valid signature of the same group (or the inputs it is checked")
    w("with). Their `comment` has a fixed form:")
    w("")
    w("```")
    w("From <tc_name of the valid case>: <what was changed>; rejected at <stage>: <why>")
    w("```")
    w("")
    w("`<stage>` is the first check of the specification's `shrincs_verify` that fails,")
    w("in the order the function runs them; `convert.py` checks that the base signature")
    w("exists and is in the same group, and the generator checked the stage by running")
    w("the checks one by one. An implementation only has to return false; the stage")
    w("helps to find where a wrong `true` comes from.")
    w("")
    w("| Stage | Meaning |")
    w("|---|---|")
    for k, v in info["stages"].items():
        w("| `%s` | %s |" % (k, v))
    w("")
    iso = info["isolation"]
    w("### Isolation: cases that only one check rejects")
    w("")
    w("A case isolates a check when it is rejected by that check and by no other: the")
    w("verification with that one check removed (in the lenient form below) returns")
    w("true. The generator tried this for every failure case of every version, and")
    w("requires at least one isolating case in the main set for every check that can")
    w("be isolated; version 2 and 3 cases that isolate their check end their `comment` with")
    w("`isolated: it verifies if this check alone is removed`.")
    w("")
    large_ids = {c["tc_name"] for g in sv_large["test_groups"] for c in g.get("verify_fail_tests", [])}
    w("| Stage | The check removed | Isolating cases, main set | With `large/` | For example |")
    w("|---|---|---|---|---|")
    for st, ids in iso["isolating_cases"].items():
        main_n = sum(1 for i in ids if i not in large_ids)
        w("| `%s` | %s | %d | %d | `%s` |" % (st, iso["lenient_forms"][st], main_n, len(ids), ids[0] if ids else "-"))
    for st, why in iso["not_isolable"].items():
        w("| `%s` | cannot be isolated: %s | 0 | 0 | - |" % (st, why))
    w("")
    w("The root stages (`sf-root`, `sl-root`) are isolated trivially: every case rejected at the final")
    w("comparison verifies once that comparison is removed, so their counts are simply the numbers of")
    w("cases rejected there.")
    w("")
    w("They cover the categories of the SHRINCS authors' negative vector generator")
    w("(message, `sl_root` and `sf_root` flips, empty public key, randomizer flip,")
    w("signature body flip, appended bytes, empty signature, missing and extra")
    w("context, incorrect indicator, incorrect WOTS+C counter, WOTS+C counter whose")
    w("indexes miss the constant sum, invalid FXMSS node index, and WOTS+C and WOTS-TW")
    w("signatures whose chains were not iterated correctly; revision `eec73d1` of the")
    w("authors' `negative-test-vectors` branch), on UXMSS and BXMSS keys, stateful and")
    w("stateless signatures, plus these constructions:")
    w("")
    w("- `wots-c-constsum`: the chains signed for the first counter whose indexes do")
    w("  not sum to `WOTS_C_CONSTANT_SUM`; only the constant-sum check rejects it.")
    w("- `ctx256-aliased`: a signature made with the empty context on")
    w("  `X || root || message`, checked with the 256-byte context `root || X`; only the")
    w("  context length check rejects it (a verifier that wrote the length byte modulo")
    w("  256 would hash the same bytes).")
    w("- `pk-plus-00`: the public key followed by one zero byte; only the public key")
    w("  length check rejects it.")
    w("- `chains-sum-preserving` (WOTS+C) and `wots-tw-sum-preserving-l<layer>`: one")
    w("  chain signed one step further and another one step back, so the chain")
    w("  positions keep the required sum (WOTS+C) or checksum (WOTS-TW), and the")
    w("  counter or checksum chains in the signature are still valid. Only the secret")
    w("  key can move a chain back, so these were signed with it.")
    w("- `chains-over-incremented` and `wots-tw-over-incremented`: every chain one step")
    w("  further (capped at the last index), as in the authors' generator.")
    w("- `counter-next-valid` and `chains-for-next-counter`: the counter, or the chains,")
    w("  replaced by those of the next counter that also reaches the constant sum.")
    w("- `index-other-regrind` and `indicator-depth-regrind`: a changed leaf index or")
    w("  leaf height, with the counter ground again for the changed position.")
    w("- `fors-neighbour-leaf`: a FORS secret of the leaf next to the selected one, with")
    w("  the authentication path made consistent for it.")
    w("- `index-width-64bit` (version 3): a valid stateful signature at a leaf deeper")
    w("  than 32 with its leaf index written in `ceildiv(min(depth, 64), 8)` bytes, the")
    w("  width of the 64-bit FXMSS index used before BIP-363. A verifier that still")
    w("  follows that rule accepts it; BIP-363 rejects it by its length.")
    w("")
    w("## Fields")
    w("")
    bigs = big_int_tc_ids(leaf_out)
    sv_bigs = big_int_tc_ids(sv_out)
    w("All byte strings are uppercase hex, as in BIP-445. Integers are JSON numbers.")
    if bigs or sv_bigs:
        where = ["the case%s with `tc_id` %s in `%s`" % ("" if len(ids) == 1 else "s", ", ".join(str(t) for t in ids), f)
                 for ids, f in ((bigs, "leaf_select_vectors.json"), (sv_bigs, "sign_verify_vectors.json")) if ids]
        text = " and ".join(where)
        w("%s %s above `2**53`," % (text[0].upper() + text[1:], "holds an integer" if len(bigs) + len(sv_bigs) == 1
                                     else "hold integers"))
        w("past the exact integer range of IEEE-754 doubles, so parse integers as exact")
        w("64-bit values.")
    else:
        w("No integer is above `2**53`, but `state_ctr` is a 64-bit value in the")
        w("specification, so parse integers as exact 64-bit values.")
    w("")
    w("Common to every case:")
    w("")
    w("| Field | Meaning |")
    w("|---|---|")
    w("| `tc_id` | Case number, 1, 2, ... across the whole file, in file order. |")
    w("| `tc_name` | The case's id in `vectors.json` (`keygen`, `sign_verify`). It also names the case in reports. |")
    w("| `comment` | One line saying what the case is for. Not tested. |")
    w("| `tg_id` | Group name (group level, not part of the index scheme). |")
    w("")
    w("`keygen_vectors.json`, arguments of `shrincs_keygen(seed, sf_structure)`:")
    w("")
    w("| Field | Meaning |")
    w("|---|---|")
    w("| `seed` | The 48-byte seed (`sk_seed`, `sk_prf`, `pk_seed`). |")
    w("| `seed_label` | How `seed` was made: `seed = bytes_n(seed_label, 48)`. Informational. |")
    w("| `sf_structure` | The 2-byte FXMSS structure: shape byte, then depth byte. |")
    w("| `expected` | `[seckey, pubkey]`: the 82-byte secret key and 48-byte public key. |")
    w("| `error` | See [Case kinds](#case-kinds). |")
    w("")
    w("`leaf_select_vectors.json`, arguments of `shrincs_sf_leaf_select(sf_structure, state_ctr)`:")
    w("")
    w("| Field | Meaning |")
    w("|---|---|")
    w("| `sf_structure` | Group level: the 2-byte FXMSS structure. Always a valid one. |")
    w("| `state_ctr` | The counter, or `null` for `None`. |")
    w("| `expected` | `[leaf_index, leaf_height]`, or `null` for `None`. |")
    w("")
    w("`sign_verify_vectors.json`. `shrincs_sign(message, ctx, seckey, state_ctr, opt_rand)`")
    w("and `shrincs_verify(message, signature, ctx, pubkey)`:")
    w("")
    w("| Field | Where | Meaning |")
    w("|---|---|---|")
    w("| `msgs`, `ctxs` | file | Messages and contexts, selected by `msg_index` and `ctx_index`. |")
    w("| `sf_structure` | key groups | The structure inside `seckeys[0]`. Informational. |")
    w("| `seckeys` | key groups | Secret keys, selected by `seckey_index`. |")
    w("| `pubkeys` | all groups | Public keys, selected by `pubkey_index`. |")
    w("| `seckey_index` | `valid_tests`, `sign_error_tests` | The secret key to sign with. |")
    w("| `pubkey_index` | `valid_tests`, `verify_*_tests` | The public key to verify with. |")
    w("| `msg_index`, `ctx_index` | every case | The message and the context. |")
    w("| `state_ctr` | `valid_tests`, `sign_error_tests` | The state counter, or `null` to sign statelessly. |")
    w("| `opt_rand` | `valid_tests`, `sign_error_tests` | 16 bytes of extra randomness, or `null` (deterministic). The stateful path ignores it. |")
    w("| `opt_rand_label` | `valid_tests` | How `opt_rand` was made: `null` (no `opt_rand`), `pk_seed` (equal to the key's `pk_seed`), or a label `L` with `opt_rand = bytes_n(L, 16)`. Informational. |")
    w("| `expected` | `valid_tests` | The signature. |")
    w("| `leaf` | `valid_tests` | `[leaf_index, leaf_height]` chosen by `shrincs_sf_leaf_select`, or `null` for a stateless signature. |")
    w("| `intermediates` | `valid_tests` | Values computed while signing, to help find where an implementation diverges. See below. |")
    w("| `signature` | `verify_*_tests` | The candidate signature. |")
    w("| `error` | `sign_error_tests` | See [Case kinds](#case-kinds). |")
    w("")
    w("`intermediates` of a stateful signature (`leaf` is not `null`), where")
    w("`M = 0x00 || len(ctx) || ctx || sl_root || message` (see `shrincs_sign(...)`):")
    w("")
    w("| Field | Meaning |")
    w("|---|---|")
    w("| `R` | `PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, M)`, also bytes 1..16 of the signature. |")
    w("| `message_digest` | `H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M)`. |")
    w("| `wots_c_counter` | The grinding counter found by `wots_c_grind_to_constant_sum(...)`, also the 2 bytes after the leaf index in the signature. |")
    w("| `wots_c_indexes` | The 32 WOTS+C chain indexes for that counter (they sum to `WOTS_C_CONSTANT_SUM`). |")
    w("")
    w("`intermediates` of a stateless signature (`leaf` is `null`), where")
    w("`M = 0x00 || len(ctx) || ctx || sf_root || message`:")
    w("")
    w("| Field | Meaning |")
    w("|---|---|")
    w("| `R` | `PRF_msg_sl(sk_prf, opt_rand, M)`, with `opt_rand = pk_seed` when it is `null`; also bytes 1..16 of the signature. |")
    w("| `fors_digest`, `tree_index`, `leaf_index` | The three outputs of `slh_dsa_digest_message(R, pk_seed, sl_root, M)`. |")
    w("")
    w("`primitives_vectors.json`: every case inlines the arguments of its group's")
    w("function, under the argument names of the specification (`adrs` is the")
    w("serialized 22-byte ADRS, `input` is `M_1` of `F`, `M` is the message), followed by")
    w("`expected`. For `H_grind`, `adrs` is the full 22-byte serialization; the function")
    w("hashes only its first 10 bytes.")
    w("")
    w("## Input derivation")
    w("")
    w("Inputs were derived from labels, so they can be regenerated:")
    w("")
    w("```")
    w("bytes_n(label, n) = first n bytes of SHA256(P || label || 0x00) || SHA256(P || label || 0x01) || ...")
    w('P = "SHRINCS-indep-vectors/v1/"   (label and P as ASCII; the counter is one byte)')
    w("```")
    w("")
    w("(Versions 2, 3, 3.3 and 3.4 keep the same `P`, so every earlier input is unchanged.)")
    w("Seeds are `bytes_n(seed_label, 48)`. In `primitives`, the inputs are")
    w("`bytes_n('prim/pk_seed', 16)`, `bytes_n('prim/sk_seed', 16)` and")
    w("`bytes_n('prim/digest', 32)`, as each case's `comment` says. The version 1 verify")
    bases = ["`%s` (group `%s`)" % (b, t) for t, b in info["fail_bases"]]
    w("failure cases of the key groups take one valid signature of their group, %s," % " and ".join(bases))
    w("and change one thing (the signature, the message, the context or the public key),")
    w("as each `comment` says; the version 2 and 3 ones name their base signature in the")
    w("`comment`. `convert.py` checks every label against the bytes it describes. The")
    w("synthetic key uses seed `bytes_n('seed/synthetic', 48)` (shape byte 2, depth byte 7")
    w("in the PRF ADRS); the failing synthetic cases sign at leaf [1024, 245] with path")
    w("nodes `bytes_n('synthetic/badpath/j', 16)` (version 1), and at [2**20, 235] and")
    w("[2**31, 224] with path nodes `bytes_n('v2/synthetic/badpath/<depth>/j', 16)`. The")
    w("`%s` cases use the same seed and shape bytes; `impl/gen_vectors_v3_4.py` lists" % CHOSEN_GROUP)
    w("their other labels, which start with `v3.4/`.")
    w("")
    w("## Comments")
    w("")
    w("Every case has a one-line `comment`. The JSON fields are what's actually tested.")
    w("")
    text = "\n".join(lines)
    text.encode("ascii")
    return text


# --------------------------------------------------------------------------

def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    in_path = argv[1]
    out_dir = argv[2] if len(argv) == 3 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
    try:
        with open(in_path, "rb") as f:
            raw = f.read()
    except OSError as e:
        print("convert.py: cannot read %s: %s" % (in_path, e.strerror), file=sys.stderr)
        return 2
    input_sha = hashlib.sha256(raw).hexdigest()
    V = json.loads(raw)
    try:
        keygen_out, leaf_out, sv_out, prim_out, kg_large, sv_large, info = convert(V)
        info["stages"] = V["meta"]["v2_reject_stages"]
        info["isolation"] = V["meta"]["v2_isolation"]
        summary = render_summary(keygen_out, leaf_out, sv_out, prim_out, kg_large, sv_large, info, input_sha)
        outputs = [
            ("keygen_vectors.json", render_json(keygen_out)),
            ("leaf_select_vectors.json", render_json(leaf_out)),
            ("sign_verify_vectors.json", render_json(sv_out)),
            ("primitives_vectors.json", render_json(prim_out)),
            ("test_vectors_summary.md", summary),
            (os.path.join("large", "keygen_vectors.json"), render_json(kg_large)),
            (os.path.join("large", "sign_verify_vectors.json"), render_json(sv_large)),
        ]
    except ConversionError as e:
        print("convert.py: %s" % e, file=sys.stderr)
        return 1
    os.makedirs(os.path.join(out_dir, "large"), exist_ok=True)
    print("input %s sha256 %s" % (in_path, input_sha))
    for name, text in outputs:
        digest = write_file(os.path.join(out_dir, name), text)
        print("wrote %-34s sha256 %s" % (name, digest))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
